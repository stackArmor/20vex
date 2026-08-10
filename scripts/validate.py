#!/usr/bin/env python3
"""Validate CycloneDX 1.7 documents against the 20VeX draft profile."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import date, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
PROFILE_SCHEMA = ROOT / "schema" / "20vex-profile-0.2.schema.json"
ACTIVE_STATES = {"exploitable", "in_triage"}
PROTECTED_JUSTIFICATIONS = {
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}
EVALUATION_BASES = {
    "authoritative-observation",
    "attack-path-intelligence",
    "mitigating-control",
    "combined",
    "other",
}
REACHABILITY = {"irv", "nirv", "unknown"}
EXPLOITABILITY = {"lev", "nlev", "unknown"}
PAIN_TIERS = {"N1", "N2", "N3", "N4", "N5"}
IMPACT_LEVELS = {"H", "L", "N"}
REQUIREMENT_LEVELS = {"H", "M", "L"}
RESPONSE_STATUSES = {
    "unplanned",
    "planned",
    "in-progress",
    "blocked",
    "monitoring",
    "completed",
}
RESPONSE_BLOCKERS = {
    "none",
    "vendor-dependency",
    "no-fix-available",
    "end-of-life",
    "operational-constraint",
    "other",
}
FORBIDDEN_02_PROPERTIES = {
    "20vex:pain:change-basis",
    "20vex:decision:id",
    "20vex:decision:review-after",
    "20vex:decision:valid-until",
}
FORBIDDEN_02_PREFIXES = (
    "20vex:acceptance:",
    "20vex:reduction:",
    "20vex:overdue:",
)
SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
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
REPEATABLE_VULNERABILITY_PROPERTIES = {"20vex:attestation:id"}


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("document root must be an object")
    return value


def property_map(
    properties: Any,
    location: str,
    errors: list[str],
    *,
    repeatable: set[str] | None = None,
) -> dict[str, str]:
    if not isinstance(properties, list):
        errors.append(f"{location}: properties must be an array")
        return {}
    repeatable = repeatable or set()
    names = [item.get("name") for item in properties if isinstance(item, dict)]
    duplicate_names = sorted(
        name
        for name, count in Counter(names).items()
        if name and name.startswith("20vex:") and name not in repeatable and count > 1
    )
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


def parse_date(value: str, location: str, errors: list[str]) -> date | None:
    try:
        return date.fromisoformat(value)
    except (AttributeError, ValueError):
        errors.append(f"{location}: expected an RFC 3339 full-date, got {value!r}")
        return None


def validate_kubernetes_subject(
    ref: str, properties: dict[str, str], errors: list[str]
) -> None:
    location = f"subject {ref!r}"
    resource_id = properties.get("20vex:subject:resource-id", "")
    segments = resource_id.split(".")
    if len(segments) != 6 or any(
        not KUBERNETES_SEGMENT.fullmatch(segment) for segment in segments
    ):
        errors.append(
            f"{location}: Kubernetes resource ID must be "
            "cluster.namespace.kind.name.containerType.containerName with dots/percent signs encoded"
        )
        return

    _cluster, _namespace, _kind, _name, container_type, _container_name = segments
    if container_type not in {"container", "initContainer"}:
        errors.append(
            f"{location}: Kubernetes containerType must be container or initContainer"
        )


def validate_semantics(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    root_properties = property_map(document.get("properties"), "$", errors)
    if root_properties.get("20vex:profile") != "urn:20vex:profile:0.2.0-draft":
        errors.append("$: missing or invalid 20vex:profile")
    if root_properties.get("20vex:document:kind") != "current-state":
        errors.append("$: missing or invalid 20vex:document:kind")

    subjects = collect_subjects(document)
    vulnerabilities = document.get("vulnerabilities", [])
    for index, vulnerability in enumerate(vulnerabilities):
        location = f"$.vulnerabilities[{index}]"
        vulnerability_properties = vulnerability.get("properties")
        props = property_map(
            vulnerability_properties,
            location,
            errors,
            repeatable=REPEATABLE_VULNERABILITY_PROPERTIES,
        )
        for item in (
            vulnerability_properties
            if isinstance(vulnerability_properties, list)
            else []
        ):
            if (
                isinstance(item, dict)
                and item.get("name") == "20vex:attestation:id"
                and not str(item.get("value") or "").strip()
            ):
                errors.append(f"{location}: 20vex:attestation:id must not be empty")
        analysis = vulnerability.get("analysis", {})
        state = analysis.get("state")
        mitigation = props.get("20vex:mitigation:state")

        for name in props:
            if name in FORBIDDEN_02_PROPERTIES or name.startswith(
                FORBIDDEN_02_PREFIXES
            ):
                errors.append(
                    f"{location}: obsolete workflow property {name!r} is not part of 20VeX 0.2"
                )

        if state == "not_affected" and not analysis.get("justification"):
            errors.append(
                f"{location}: not_affected requires a CycloneDX justification"
            )
        if state in {"not_affected", "false_positive"} and mitigation != "none":
            errors.append(
                f"{location}: terminal applicability requires mitigation state none"
            )
        if state in ACTIVE_STATES:
            for name in (
                "20vex:internet-reachability",
                "20vex:internet-reachability:basis",
                "20vex:likely-exploitability",
                "20vex:likely-exploitability:basis",
                "20vex:pain:current",
            ):
                if not props.get(name):
                    errors.append(f"{location}: active vulnerability requires {name}")

        if (
            mitigation in {"partial", "full"}
            and analysis.get("justification") not in PROTECTED_JUSTIFICATIONS
        ):
            errors.append(
                f"{location}: partial/full mitigation requires a protected-by CycloneDX justification"
            )

        reachability = props.get("20vex:internet-reachability")
        exploitability = props.get("20vex:likely-exploitability")
        if reachability and reachability not in REACHABILITY:
            errors.append(f"{location}: invalid internet reachability {reachability!r}")
        if exploitability and exploitability not in EXPLOITABILITY:
            errors.append(
                f"{location}: invalid likely exploitability {exploitability!r}"
            )

        for name in (
            "20vex:internet-reachability:basis",
            "20vex:likely-exploitability:basis",
        ):
            basis = props.get(name)
            if basis and basis not in EVALUATION_BASES:
                errors.append(f"{location}: unsupported {name} value {basis!r}")
            if basis in {"mitigating-control", "combined"} and mitigation not in {
                "partial",
                "full",
            }:
                errors.append(
                    f"{location}: {name}={basis} requires partial or full mitigation"
                )

        current_pain = props.get("20vex:pain:current")
        observed_pain = props.get("20vex:pain:observed")
        for name, value in (
            ("20vex:pain:observed", observed_pain),
            ("20vex:pain:current", current_pain),
        ):
            if value and value not in PAIN_TIERS:
                errors.append(f"{location}: {name} must be N1 through N5")

        impact_names = [
            f"20vex:pain:impact:{dimension}:{state_name}"
            for dimension in ("confidentiality", "integrity", "availability")
            for state_name in ("observed", "current")
        ]
        requirement_names = [
            f"20vex:pain:requirement:{dimension}"
            for dimension in ("confidentiality", "integrity", "availability")
        ]
        for name in impact_names:
            if props.get(name) and props[name] not in IMPACT_LEVELS:
                errors.append(f"{location}: {name} must be H, L, or N")
        for name in requirement_names:
            if props.get(name) and props[name] not in REQUIREMENT_LEVELS:
                errors.append(f"{location}: {name} must be H, M, or L")

        pain_changed = bool(
            observed_pain and current_pain and observed_pain != current_pain
        )
        has_impact_properties = any(props.get(name) for name in impact_names)
        has_adjustment_claim = bool(props.get("20vex:pain:adjustment-claim"))
        if pain_changed or has_impact_properties or has_adjustment_claim:
            required_calculation = [
                "20vex:pain:observed",
                "20vex:pain:current",
                *impact_names,
                *requirement_names,
                "20vex:pain:policy-digest",
            ]
            for name in required_calculation:
                if not props.get(name):
                    errors.append(
                        f"{location}: PAIN impact calculation requires {name}"
                    )

        if all(props.get(name) for name in impact_names):
            impact_rank = {"H": 2, "L": 1, "N": 0}
            reductions = []
            for dimension in ("confidentiality", "integrity", "availability"):
                observed = props[f"20vex:pain:impact:{dimension}:observed"]
                current = props[f"20vex:pain:impact:{dimension}:current"]
                if impact_rank[current] > impact_rank[observed]:
                    errors.append(
                        f"{location}: current {dimension} impact cannot exceed observed impact"
                    )
                reductions.append(impact_rank[current] < impact_rank[observed])
            if (pain_changed or any(reductions)) and not has_adjustment_claim:
                errors.append(
                    f"{location}: modified C/I/A impacts require 20vex:pain:adjustment-claim"
                )
            if pain_changed and not any(reductions):
                errors.append(
                    f"{location}: changed PAIN requires at least one reduced C/I/A impact"
                )

        for name in ("20vex:pain:policy-digest", "20vex:evidence:fingerprint"):
            digest = props.get(name)
            if digest and not SHA256.fullmatch(digest):
                errors.append(f"{location}: {name} must be a lowercase sha256 digest")

        if not analysis.get("detail") and not props.get("20vex:pain:adjustment-claim"):
            errors.append(
                f"{location}: analysis.detail or a PAIN adjustment claim is required"
            )

        response_status = props.get("20vex:response:plan-status")
        response_blocker = props.get("20vex:response:blocker")
        if response_status and response_status not in RESPONSE_STATUSES:
            errors.append(
                f"{location}: invalid response plan status {response_status!r}"
            )
        if response_blocker and response_blocker not in RESPONSE_BLOCKERS:
            errors.append(f"{location}: invalid response blocker {response_blocker!r}")
        if response_blocker == "vendor-dependency" and not props.get(
            "20vex:response:vendor-product"
        ):
            errors.append(
                f"{location}: vendor dependency requires 20vex:response:vendor-product"
            )
        for name in ("20vex:response:target-date", "20vex:evaluation:review-after"):
            if props.get(name):
                parse_date(props[name], f"{location}.{name}", errors)

        confidence = props.get("20vex:assessment:confidence")
        if confidence:
            try:
                numeric_confidence = float(confidence)
                if not 0 <= numeric_confidence <= 1:
                    raise ValueError
            except ValueError:
                errors.append(f"{location}: confidence must be between 0 and 1")

        parse_datetime(
            props.get("20vex:evaluation:completed-at", ""),
            f"{location}.evaluation",
            errors,
        )

        for affect_index, affect in enumerate(vulnerability.get("affects", [])):
            ref = affect.get("ref") if isinstance(affect, dict) else None
            if ref not in subjects:
                errors.append(
                    f"{location}.affects[{affect_index}]: ref {ref!r} does not resolve to a component or service"
                )
                continue
            target_props = property_map(
                subjects[ref].get("properties"), f"subject {ref!r}", errors
            )
            scope = target_props.get("20vex:subject:scope")
            if scope not in SUBJECT_SCOPES:
                errors.append(
                    f"subject {ref!r}: missing or invalid 20vex:subject:scope"
                )
            subject_class = target_props.get("20vex:subject:class")
            if subject_class not in SUBJECT_CLASSES:
                errors.append(
                    f"subject {ref!r}: missing or invalid 20vex:subject:class"
                )
            for name in ("20vex:subject:resource-type", "20vex:subject:resource-id"):
                if not target_props.get(name):
                    errors.append(f"subject {ref!r}: missing {name}")
            if subject_class == "kubernetes-workload":
                validate_kubernetes_subject(ref, target_props, errors)

    return errors


def schema_errors(validator: Any, document: dict[str, Any], label: str) -> list[str]:
    errors = []
    for error in sorted(
        validator.iter_errors(document), key=lambda item: list(item.absolute_path)
    ):
        path = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}"
            for part in error.absolute_path
        )
        errors.append(f"{label} {path}: {error.message}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("documents", nargs="+", type=Path)
    parser.add_argument(
        "--cyclonedx-schema",
        type=Path,
        help="Path to the official CycloneDX 1.7 JSON Schema",
    )
    args = parser.parse_args()

    profile_validator = Draft202012Validator(
        load_json(PROFILE_SCHEMA), format_checker=FormatChecker()
    )
    cyclonedx_validator = None
    if args.cyclonedx_schema:
        cyclonedx_validator = Draft7Validator(
            load_json(args.cyclonedx_schema), format_checker=FormatChecker()
        )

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
