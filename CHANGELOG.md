# Changelog

## 0.2.0-draft — 2026-08-10

- Defined 20VeX as an approved technical current-state publication rather than an authoring or approval workflow format.
- Removed acceptance status and rationale; FedRAMP accepted-vulnerability classification remains an external governance projection.
- Removed `remediated` from mitigation. Scanner-confirmed disappearance closes the source finding instead of creating a remediation attestation.
- Added explicit reachability and exploitability basis properties to distinguish attack-path intelligence from mitigating-control effects.
- Replaced generic PAIN change basis with observed/current C/I/A impacts, CR/IR/AR requirements, an adjustment claim, and a scoring-policy digest.
- Required PAIN to be producer-derived and limited each newly accepted impact reduction to one level per dimension.
- Replaced expiring validity with a non-expiring review reminder.
- Made evidence references optional and retained comments in CycloneDX `analysis.detail`.
- Removed projected-PAIN and overdue workflow fields from the portable profile.
- Replaced the singular decision identifier with repeatable finding-attestation provenance and made review timing an evaluation-level, non-expiring reminder.

## 0.1.0-draft — 2026-08-07

- Initial proposed draft.
- Defined CycloneDX 1.7 profile conformance.
- Added IRV, LEV, PAIN, mitigation, acceptance, response blocker, and reduction properties.
- Added FedRAMP VER and OCI publication mappings.
- Added profile schema, semantic validator, and examples.
- Generalized subjects from packages and images to FedRAMP information resources.
- Added canonical subject class, resource type, resource ID, UID, and deployment context.
- Added Cloud SQL/RDS, Kubernetes workload, and VM examples.
- Clarified that deployment resources, rather than packages or images alone, carry the operational context for IRV, LEV, and PAIN evaluation.
- Standardized Kubernetes targets as `cluster.namespace.kind.name.containerType.containerName`, with distinct `container` and `initContainer` identities.
- Kept Kubernetes identity requirements limited to serialization and escaping; lifecycle metadata remains optional.
