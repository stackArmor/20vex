# Changelog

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
