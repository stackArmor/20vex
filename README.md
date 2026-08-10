# 20VeX

**20VeX is a proposed FedRAMP Vulnerability Evaluation and Reporting (VER) profile for CycloneDX VEX.**

20VeX adds information-resource and deployment-context evaluation to standard CycloneDX vulnerability analysis without replacing the CycloneDX data model. A conforming 20VeX document is a valid CycloneDX 1.7 JSON document with a defined set of namespaced properties and semantic constraints.

The profile covers:

- internet reachability (IRV/NIRV);
- likely exploitability (LEV/NLEV);
- Potential Agency Impact N-ratings (PAIN N1-N5) derived from explicit C/I/A inputs;
- progressive partial and full mitigation while the vulnerable condition remains;
- intelligence-derived and mitigation-derived IRV/LEV conclusions;
- response blockers such as vendor dependency;
- optional non-expiring review reminders and evidence references; and
- publication as a TSW-hosted document or OCI artifact.

20VeX subjects are not limited to software packages or container images. They may be managed databases, cloud resources, Kubernetes workloads, virtual machines, application services, devices, releases, or explicitly resolved groups of information resources.

Packages and images identify vulnerable content. Deployed information resources supply the context needed to evaluate internet reachability, likely exploitability, and potential agency impact.

## Status

Version `0.2.0-draft` is a proposed draft. It is not a FedRAMP, GSA, OWASP, CycloneDX, or OCI standard and has not been endorsed by those organizations.

## Design goals

1. Remain valid CycloneDX 1.7 so existing consumers retain the standard VEX meaning.
2. Represent FedRAMP evaluation dimensions independently instead of collapsing them into one disposition.
3. Preserve observed and current evaluated risk without rewriting scanner evidence.
4. Support signed, immutable snapshots with current and historical retrieval.
5. Support packages, images, managed services, Kubernetes workloads, VMs, other cloud resources, and resource groups.
6. Map deterministically to current FedRAMP VER reporting schemas.
7. Keep proposal, approval, accepted-vulnerability governance, and scanner-confirmed remediation outside the portable technical statement.

## Repository layout

- [`SPEC.md`](SPEC.md) — normative profile specification.
- [`docs/decision-model.md`](docs/decision-model.md) — conceptual state and claim model.
- [`docs/mappings.md`](docs/mappings.md) — CycloneDX and FedRAMP mappings.
- [`schema/20vex-profile-0.2.schema.json`](schema/20vex-profile-0.2.schema.json) — current JSON Schema profile overlay.
- [`examples/`](examples) — conforming examples.
- [`scripts/validate.py`](scripts/validate.py) — CycloneDX and 20VeX semantic validator.

## Validate examples

Install the development dependency and download the official CycloneDX 1.7 schema:

```console
python3 -m pip install -r requirements-dev.txt
curl -fsSL https://cyclonedx.org/schema/bom-1.7.schema.json -o /tmp/bom-1.7.schema.json
python3 scripts/validate.py --cyclonedx-schema /tmp/bom-1.7.schema.json examples/*.json
```

## References

- [CycloneDX 1.7 JSON schema](https://cyclonedx.org/schema/bom-1.7.schema.json)
- [CycloneDX vulnerability exploitability use case](https://cyclonedx.org/use-cases/vulnerability-exploitability/)
- [FedRAMP 2026 Vulnerability Detection and Response rules](https://www.fedramp.gov/2026/providers/20x/rules/vulnerability-detection-and-response/)
- [FedRAMP 2026 Vulnerability Evaluation and Reporting rules](https://www.fedramp.gov/2026/reference/rev5/d/vulnerability-evaluation-and-reporting/)
- [FedRAMP machine-readable schemas](https://www.fedramp.gov/schemas/)
- [OCI image manifest artifact guidance](https://github.com/opencontainers/image-spec/blob/main/manifest.md)
- [OCI Distribution Specification referrers API](https://github.com/opencontainers/distribution-spec/blob/main/spec.md)

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
