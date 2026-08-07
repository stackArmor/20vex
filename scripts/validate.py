#!/usr/bin/env python3
"""Validate CycloneDX 1.7 documents against the 20VeX draft profile."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
PROFILE_SCHEMA = ROOT / "schema" / "20vex-profile-0.1.schema.json"
ACTIVE_STATES = {"exploitable", "in_triage"}
RESOLVED_STATES = {"resolved", "resolved_with_pedigree"}
SUBJECT_SCOPES = {"artifact", "release", "deployment", "occurrence", "resource-group"}
SUBJECT_CLASSES = {
    "software-component",
    "container-image",
    "kubernetes-workload",
    "virtual-machine",
    "managed-service",
    "cloud-resource",
    "application-service",
    "device",
    "other",
}
KUBERNETES_SEGMENT = re.compile(r"^(?:[^.%]|%2E|%25)+$")


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("document root must be an object")
    return value


def property_map(properties: Any, location: str, errors: list[str]) -> dict[str, str]:
    if not isinstance(properties, list):
        errors.append(f"{location}: properties must be an array")
        return {}
    names = [item.get("name") for item in properties if isinstance(item, dict)]
    duplicate_names = sorted(name for name, count in Counter(names).items() if name and name.startswith("20vex:") and count > 1)
    for name in duplicate_names:
        errors.append(f"{location}: duplicate singleton property {name!r}")
    return {
        item["name"]: item.get("value", "")
        for item in properties
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }


def collect_subjects(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    subjects: dict[str, dict[str, Any]] = {}

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            bom_ref = value.get("bom-ref")
            if isinstance(bom_ref, str):
                subjects[bom_ref] = value
            for key in ("components", "services"):
                walk(value.get(key, []))
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(document.get("components", []))
    walk(document.get("services", []))
    metadata_component = document.get("metadata", {}).get("component")
    if metadata_component:
        walk(metadata_component)
    return subjects


def parse_datetime(value: str, location: str, errors: list[str]) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        errors.append(f"{location}: expected an RFC 3339 date-time, got {value!r}")
        return None


def validate_kubernetes_subject(ref: str, properties: dict[str, str], errors: list[str]) -> None:
    location = f"subject {ref!r}"
    resource_id = properties.get("20vex:subject:resource-id", "")
    segments = resource_id.split(".")
    if len(segments) != 6 or any(not KUBERNETES_SEGMENT.fullmatch(segment) for segment in segments):
        errors.append(
            f"{location}: Kubernetes resource ID must be "
            "cluster.namespace.kind.name.containerType.containerName with dots/percent signs encoded"
        )
        return

    _cluster, _namespace, _kind, _name, container_type, _container_name = segments
    if container_type not in {"container", "initContainer"}:
        errors.append(f"{location}: Kubernetes containerType must be container or initContainer")


def validate_semantics(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    root_properties = property_map(document.get("properties"), "$", errors)
    if root_properties.get("20vex:profile") != "urn:20vex:profile:0.1.0-draft":
        errors.append("$: missing or invalid 20vex:profile")
    if root_properties.get("20vex:document:kind") != "current-state":
        errors.append("$: missing or invalid 20vex:document:kind")

    subjects = collect_subjects(document)
    vulnerabilities = document.get("vulnerabilities", [])
    for index, vulnerability in enumerate(vulnerabilities):
        location = f"$.vulnerabilities[{index}]"
        props = property_map(vulnerability.get("properties"), location, errors)
        analysis = vulnerability.get("analysis", {})
        state = analysis.get("state")
        mitigation = props.get("20vex:mitigation:state")
        acceptance = props.get("20vex:acceptance:status")

        if state == "not_affected" and not analysis.get("justification"):
            errors.append(f"{location}: not_affected requires a CycloneDX justification")
        if state in ACTIVE_STATES:
            for name in (
                "20vex:internet-reachability",
                "20vex:likely-exploitability",
                "20vex:pain:current",
            ):
                if not props.get(name):
                    errors.append(f"{location}: active vulnerability requires {name}")

        if state in RESOLVED_STATES and mitigation != "remediated":
            errors.append(f"{location}: resolved CycloneDX state requires mitigation state remediated")
        if mitigation == "remediated" and state not in RESOLVED_STATES:
            errors.append(f"{location}: remediated requires resolved or resolved_with_pedigree")
        if mitigation in {"partial", "full"} and state in RESOLVED_STATES:
            errors.append(f"{location}: partial/full mitigation must not use a resolved CycloneDX state")

        if acceptance == "accepted":
            for name in ("20vex:acceptance:rationale", "20vex:acceptance:accepted-at"):
                if not props.get(name):
                    errors.append(f"{location}: accepted status requires {name}")
            if state not in ACTIVE_STATES:
                errors.append(f"{location}: accepted status requires exploitable or in_triage")
            if mitigation not in {"none", "partial"}:
                errors.append(f"{location}: accepted status requires mitigation state none or partial")

        observed_pain = props.get("20vex:pain:observed")
        current_pain = props.get("20vex:pain:current")
        if observed_pain and current_pain and observed_pain != current_pain and not props.get("20vex:pain:change-basis"):
            errors.append(f"{location}: changed PAIN requires 20vex:pain:change-basis")

        target_pain = props.get("20vex:reduction:target-pain")
        target_date = props.get("20vex:reduction:estimated-at")
        if bool(target_pain) != bool(target_date):
            errors.append(f"{location}: projected target PAIN and estimated date must appear together")
        if props.get("20vex:overdue:status") == "overdue" and not props.get("20vex:overdue:explanation"):
            errors.append(f"{location}: overdue status requires 20vex:overdue:explanation")

        confidence = props.get("20vex:assessment:confidence")
        if confidence:
            try:
                numeric_confidence = float(confidence)
                if not 0 <= numeric_confidence <= 1:
                    raise ValueError
            except ValueError:
                errors.append(f"{location}: confidence must be between 0 and 1")

        evaluated_at = parse_datetime(props.get("20vex:evaluation:completed-at", ""), f"{location}.evaluation", errors)
        valid_until_value = props.get("20vex:decision:valid-until")
        if valid_until_value:
            valid_until = parse_datetime(valid_until_value, f"{location}.valid-until", errors)
            if evaluated_at and valid_until and valid_until <= evaluated_at:
                errors.append(f"{location}: valid-until must be after evaluation completion")

        for affect_index, affect in enumerate(vulnerability.get("affects", [])):
            ref = affect.get("ref") if isinstance(affect, dict) else None
            if ref not in subjects:
                errors.append(f"{location}.affects[{affect_index}]: ref {ref!r} does not resolve to a component or service")
                continue
            target_props = property_map(subjects[ref].get("properties"), f"subject {ref!r}", errors)
            scope = target_props.get("20vex:subject:scope")
            if scope not in SUBJECT_SCOPES:
                errors.append(f"subject {ref!r}: missing or invalid 20vex:subject:scope")
            subject_class = target_props.get("20vex:subject:class")
            if subject_class not in SUBJECT_CLASSES:
                errors.append(f"subject {ref!r}: missing or invalid 20vex:subject:class")
            for name in ("20vex:subject:resource-type", "20vex:subject:resource-id"):
                if not target_props.get(name):
                    errors.append(f"subject {ref!r}: missing {name}")
            if subject_class == "kubernetes-workload":
                validate_kubernetes_subject(ref, target_props, errors)

    return errors


def schema_errors(validator: Any, document: dict[str, Any], label: str) -> list[str]:
    errors = []
    for error in sorted(validator.iter_errors(document), key=lambda item: list(item.absolute_path)):
        path = "$" + "".join(f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.absolute_path)
        errors.append(f"{label} {path}: {error.message}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("documents", nargs="+", type=Path)
    parser.add_argument("--cyclonedx-schema", type=Path, help="Path to the official CycloneDX 1.7 JSON Schema")
    args = parser.parse_args()

    profile_validator = Draft202012Validator(load_json(PROFILE_SCHEMA), format_checker=FormatChecker())
    cyclonedx_validator = None
    if args.cyclonedx_schema:
        cyclonedx_validator = Draft7Validator(load_json(args.cyclonedx_schema), format_checker=FormatChecker())

    failed = False
    for path in args.documents:
        try:
            document = load_json(path)
            errors = schema_errors(profile_validator, document, "20VeX")
            if cyclonedx_validator:
                errors.extend(schema_errors(cyclonedx_validator, document, "CycloneDX"))
            errors.extend(validate_semantics(document))
        except (OSError, ValueError, json.JSONDecodeError) as error:
            errors = [str(error)]

        if errors:
            failed = True
            print(f"FAIL {path}")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"PASS {path}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
