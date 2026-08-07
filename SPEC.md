# 20VeX Profile Specification

Version: **0.1.0-draft**
Status: **Proposed Draft**
Date: **2026-08-07**

## 1. Scope

20VeX defines a CycloneDX 1.7 JSON profile for exchanging vulnerability evaluation and response state for information resources in a FedRAMP operational context. It adds resource identity, IRV, LEV, PAIN, mitigation, acceptance, planning, and governance semantics while retaining the standard CycloneDX VEX analysis fields.

An information resource may be a software component, container image, managed database, cloud service, Kubernetes workload, virtual machine, device, application service, infrastructure resource, release, or explicitly resolved group. 20VeX does not assume that a vulnerability is a CVE or that its subject is a package.

20VeX does not define scanner evidence, risk-approval policy, user-interface workflow, or FedRAMP authorization decisions. Producers may implement those concerns internally, but a published 20VeX document communicates only an asserted assessment snapshot and its supporting references.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

## 2. Conformance

A conforming 20VeX document:

1. MUST validate against the official CycloneDX 1.7 JSON Schema;
2. MUST validate against the 20VeX profile overlay schema;
3. MUST satisfy the semantic requirements in this specification;
4. MUST use `bomFormat: CycloneDX` and `specVersion: "1.7"`;
5. MUST contain the root property `20vex:profile` with value `urn:20vex:profile:0.1.0-draft`; and
6. MUST contain at least one vulnerability and at least one affected information-resource subject represented as a CycloneDX component or service reference.

The JSON Schema overlay cannot express every relationship between CycloneDX state and namespaced property values. Producers and consumers MUST therefore apply both schema and semantic validation.

## 3. Document model

### 3.1 Snapshot identity

The CycloneDX `serialNumber` identifies a logical assessment stream. A producer SHOULD retain the same `serialNumber` and increment the CycloneDX `version` for each replacement snapshot in that stream.

Published versions MUST be immutable. Correction or withdrawal is represented by a newer version; it MUST NOT be represented by changing or deleting an already published version.

The following root properties are defined:

| Property | Requirement | Values |
|---|---:|---|
| `20vex:profile` | MUST | `urn:20vex:profile:0.1.0-draft` |
| `20vex:document:kind` | MUST | `current-state` |
| `20vex:document:previous-digest` | MAY | digest of the prior immutable document |
| `20vex:document:issuer` | SHOULD | stable issuer identifier or URI |

`metadata.timestamp` MUST identify when the snapshot was issued.

### 3.2 Information-resource subjects

CycloneDX vulnerability `affects` references components or services. 20VeX profiles those two structures as general information-resource subjects:

20VeX uses these structures as carriers for broader information resources because the deployed resource—not the package or image alone—contains the operational context needed to evaluate internet reachability, likely exploitability, and potential agency impact. A package or image identifies vulnerable content; a workload, managed service, VM, or other deployed resource identifies how that content can be reached and what exploitation could affect.

- Producers SHOULD use a CycloneDX `component` for software, images, applications, Kubernetes workload objects, virtual machines, devices, and other identifiable machine resources.
- Producers SHOULD use a CycloneDX `service` for managed databases, provider-operated cloud services, APIs, network services, SaaS, and logical application services.
- A CycloneDX component in 20VeX MUST NOT be assumed to mean a package. Its 20VeX subject properties determine the resource semantics.

Every `affects[].ref` MUST resolve to a component or service `bom-ref` in the same document. Every referenced subject MUST declare exactly one of each of these properties:

| Property | Meaning |
|---|---|
| `20vex:subject:class` | broad interoperable resource class |
| `20vex:subject:resource-type` | specific provider, API, or ecosystem resource kind |
| `20vex:subject:resource-id` | stable canonical identifier for the evaluated resource |
| `20vex:subject:scope` | applicability scope of the assertion |

Allowed subject classes are:

- `software-component`;
- `container-image`;
- `kubernetes-workload`;
- `virtual-machine`;
- `managed-service`;
- `cloud-resource`;
- `application-service`;
- `device`; and
- `other`.

`20vex:subject:resource-type` is an extensible identifier. Producers SHOULD use a stable provider-native or API-qualified kind, for example:

- `purl`;
- `oci:image`;
- `k8s:apps/v1:Deployment`;
- `k8s:apps/v1:StatefulSet`;
- `k8s:batch/v1:CronJob`;
- `gcp:sqladmin.googleapis.com:Instance`;
- `aws:rds:DBInstance`; or
- `gcp:compute.googleapis.com:Instance`.

The resource type describes kind, not identity. `20vex:subject:resource-id` MUST contain the canonical provider or ecosystem identifier where one exists, such as an ARN, GCP full resource name, Azure resource ID, Kubernetes URI plus object UID, package URL, or OCI digest URI. Display names alone SHOULD NOT be used as resource IDs when names can be reused.

#### 3.2.1 Kubernetes workload-container identity

A `kubernetes-workload` subject represents one regular or init container declared by a workload controller. Its `20vex:subject:resource-id` MUST use this six-segment form:

```text
cluster.namespace.kind.name.containerType.containerName
```

The segments are:

1. `cluster` — stable cluster identifier within the provider account;
2. `namespace` — Kubernetes namespace;
3. `kind` — case-sensitive Kubernetes Kind, such as `Deployment`, `StatefulSet`, or `CronJob`;
4. `name` — workload object name;
5. `containerType` — exactly `container` or `initContainer`; and
6. `containerName` — container name from the workload pod template.

Examples:

```text
cluster-a.payments.Deployment.worker-api.container.api
cluster-a.payments.StatefulSet.ledger.initContainer.migrate-schema
cluster-a.payments.CronJob.reconcile.container.reconcile
```

Segments MUST be non-empty. A literal `.` or `%` within a segment MUST be percent-encoded exactly once as `%2E` or `%25` before serialization so the six-segment form remains unambiguous. `containerType` is never encoded.

Allowed scopes are:

- `artifact` — a content-addressed artifact such as a package or image;
- `release` — a named product or service release;
- `deployment` — a deployed application or service context;
- `occurrence` — one concrete information-resource occurrence; or
- `resource-group` — an explicitly resolved set of substantially identical resources.

Artifact-scoped assertions SHOULD use immutable digests. Managed services, Kubernetes workload objects, VMs, and other deployed resources SHOULD normally use `occurrence` or `resource-group`. Environment-dependent assertions such as NIRV SHOULD use `deployment`, `occurrence`, or `resource-group` unless the environment is fully and unambiguously identified in the subject.

The optional `20vex:subject:resource-uid` records a provider-generated immutable UID distinct from a human-readable path. The optional `20vex:subject:environment`, `20vex:subject:provider`, `20vex:subject:account`, `20vex:subject:region`, `20vex:subject:cluster`, and `20vex:subject:namespace` properties provide resource context.

A vulnerability object MAY affect multiple subjects. When one assessment covers a resource group, every member SHOULD appear as an individual `affects[].ref` unless scale or disclosure constraints require a synthetic group subject. Selectors MAY accompany a publication, but the producing system MUST retain the resolved membership at approval time.

## 4. Vulnerability evaluation properties

All properties in this section appear in the CycloneDX vulnerability object's `properties` array. Unless explicitly stated otherwise, each property name is a singleton for one vulnerability object.

### 4.1 Required properties

| Property | Allowed value |
|---|---|
| `20vex:tracking-id` | non-empty provider identifier |
| `20vex:evaluation:completed-at` | RFC 3339 date-time |
| `20vex:mitigation:state` | `none`, `partial`, `full`, `remediated` |
| `20vex:acceptance:status` | `not-accepted`, `pending`, `accepted`, `rejected`, `expired`, `revoked` |

For an active affected vulnerability (`analysis.state` of `in_triage` or `exploitable`), these properties are also REQUIRED:

| Property | Allowed value |
|---|---|
| `20vex:internet-reachability` | `irv`, `nirv`, `unknown` |
| `20vex:likely-exploitability` | `lev`, `nlev`, `unknown` |
| `20vex:pain:current` | `N1`, `N2`, `N3`, `N4`, `N5` |

### 4.2 Optional evaluation properties

| Property | Allowed value or format |
|---|---|
| `20vex:pain:observed` | `N1` through `N5` |
| `20vex:pain:change-basis` | `initial-evaluation`, `reassessment`, `mitigation` |
| `20vex:automation` | `assumed-automatable`, `not-automatable`, `unknown` |
| `20vex:decision:id` | stable identifier or URI |
| `20vex:decision:valid-until` | RFC 3339 date-time |
| `20vex:response:plan-status` | `unplanned`, `planned`, `in-progress`, `blocked`, `monitoring`, `completed` |
| `20vex:response:blocker` | `none`, `vendor-dependency`, `no-fix-available`, `end-of-life`, `operational-constraint`, `other` |
| `20vex:response:vendor-product` | non-empty product identifier |
| `20vex:reduction:target-pain` | `N1` through `N5` |
| `20vex:reduction:estimated-at` | RFC 3339 date-time |
| `20vex:overdue:status` | `not-overdue`, `at-risk`, `overdue` |
| `20vex:overdue:explanation` | non-empty text |
| `20vex:acceptance:accepted-at` | RFC 3339 date-time |
| `20vex:acceptance:rationale` | non-empty text |
| `20vex:assessment:confidence` | decimal string from `0` through `1` |
| `20vex:evidence:fingerprint` | `sha256:` digest |

`20vex:pain:observed` records the scanner-derived, policy-derived, or initial evaluated PAIN retained for provenance. `20vex:pain:current` is the currently approved PAIN used for operational prioritization. A reduction MUST NOT erase the observed value or prior immutable snapshots.

When `20vex:pain:observed` and `20vex:pain:current` differ, `20vex:pain:change-basis` is REQUIRED.

## 5. CycloneDX analysis mapping

### 5.1 Applicability

- A component that is not affected MUST use `analysis.state: not_affected` and MUST provide a CycloneDX justification.
- A finding incorrectly associated with the subject MUST use `analysis.state: false_positive`.
- A vulnerability under evaluation SHOULD use `analysis.state: in_triage`.
- An affected vulnerability that may be directly or indirectly exploitable MUST use `analysis.state: exploitable`.
- A remediated vulnerability MUST use `resolved` or `resolved_with_pedigree`.

NIRV MUST NOT be represented solely as `code_not_reachable`. CycloneDX `code_not_reachable` means the vulnerable code is not invoked at runtime; NIRV means an internet-originating triggering payload cannot reach the vulnerable resource in the evaluated CSO context.

NLEV MUST NOT be interpreted as `not_affected`. A technically affected vulnerability can be NLEV.

### 5.2 Mitigation and remediation

- `mitigation:state=partial` means one or more validated measures reduce likelihood or impact but further response remains appropriate.
- `mitigation:state=full` means validated measures reduce remaining risk to negligible levels while the vulnerable condition still exists.
- `mitigation:state=remediated` means the vulnerable condition has been eliminated.
- `partial` and `full` MUST NOT use CycloneDX `resolved` merely because risk was reduced.
- `remediated` MUST use CycloneDX `resolved` or `resolved_with_pedigree`.
- A protected-by CycloneDX justification SHOULD be supplied when a mitigation control is central to the asserted state.

A profile producer MUST permit progressive mitigation. Each newly evaluated reduction is published as a new immutable version and does not erase evidence of prior mitigation steps.

### 5.3 Response and blockers

Standard CycloneDX responses MUST be used wherever applicable:

- `update` for a planned or completed update;
- `rollback` for a rollback response;
- `workaround_available` for an available workaround or mitigation;
- `can_not_fix` when the producer cannot directly fix the vulnerable dependency; and
- `will_not_fix` when the producer has decided not to remediate.

`vendor-dependency` is a blocker, not a vulnerability state. It MUST NOT by itself imply NIRV, NLEV, a PAIN reduction, mitigation, or acceptance.

## 6. Accepted vulnerabilities

Acceptance is a governance and reporting classification. It is independent of applicability, IRV, LEV, PAIN, mitigation, and the intended response.

When `20vex:acceptance:status=accepted`:

1. `20vex:acceptance:rationale` and `20vex:acceptance:accepted-at` are REQUIRED;
2. `analysis.state` MUST be `exploitable` or `in_triage`;
3. `20vex:mitigation:state` MUST be `none` or `partial`; and
4. the vulnerability MUST retain current IRV, LEV, and PAIN values.

Acceptance MUST NOT be represented as CycloneDX `resolved`, `not_affected`, or `false_positive`. A planned remediation after the FedRAMP acceptance threshold MAY coexist with accepted status. Vendor dependency MAY be recorded as the response blocker but does not automatically create acceptance.

## 7. Evidence, approval, and freshness

Evidence SHOULD be represented through CycloneDX external references of type `evidence`, `runtime-analysis-report`, `configuration`, `poam`, or another appropriate standard reference type. Evidence references SHOULD include cryptographic hashes when the referenced material is immutable or retrievable.

A published decision SHOULD identify its stable decision ID, validity limit, evidence fingerprint, and issuer. Sensitive exploit details MUST be disclosed only to appropriate recipients; the profile does not override FedRAMP responsible-disclosure requirements.

A consumer SHOULD mark an assertion stale when a material input changes, including:

- subject artifact, package version, workload UID, managed-service configuration, or VM identity;
- deployment route or exposure graph;
- mitigating-control configuration;
- runtime reachability evidence;
- threat evidence material to LEV; or
- decision validity time.

Staleness affects only assertions dependent on the changed input. It does not require blanket revocation of unrelated claims.

## 8. Current state and history

A 20VeX snapshot communicates current evaluated state. History is communicated through immutable prior versions, not an unbounded mutable event array inside the current document.

Consumers MUST use the highest valid `version` for an identical `serialNumber`, subject to issuer trust, signature verification, issuance time, and withdrawal policy. A conflicting assertion from a different issuer MUST NOT be silently discarded; consumers SHOULD expose the conflict and apply an explicit trust policy.

## 9. FedRAMP VER export

20VeX is not a replacement for the official FedRAMP reporting schemas. A conforming implementation SHOULD provide deterministic exports to:

- FedRAMP Vulnerability Detail Report;
- FedRAMP Accepted Vulnerability Info; and
- FedRAMP Historical VER Activity.

The exporter maps:

- `internet-reachability=irv` to `isInternetReachable=true`;
- `internet-reachability=nirv` to `isInternetReachable=false`;
- `likely-exploitability=lev` to `isLikelyExploitable=true`;
- `likely-exploitability=nlev` to `isLikelyExploitable=false`;
- `pain:current=Nx` to integer `currentRating=x`; and
- accepted status and rationale to Accepted Vulnerability Info.

The exporter MUST NOT infer FedRAMP `finalDisposition` solely from an active current mitigation. It sets final disposition only when the producing system determines the vulnerability reporting lifecycle has reached an applicable final outcome. See `docs/mappings.md`.

## 10. OCI publication

A 20VeX CycloneDX document MAY be published as an OCI artifact.

Recommended values:

| OCI field | Value |
|---|---|
| Manifest `mediaType` | `application/vnd.oci.image.manifest.v1+json` |
| Manifest `artifactType` | `application/vnd.20vex.cyclonedx+json` |
| Empty config `mediaType` | `application/vnd.oci.empty.v1+json` |
| Payload layer `mediaType` | `application/vnd.cyclonedx+json` |

When the assessment is artifact scoped, the OCI manifest SHOULD set `subject` to the assessed image or artifact digest. Registry consumers SHOULD discover documents using the OCI Distribution Specification referrers API and filter by `artifactType`.

Recommended annotations:

- `org.opencontainers.image.created`;
- `org.opencontainers.image.title`;
- `org.opencontainers.image.source`;
- `org.20vex.profile.version`;
- `org.20vex.document.serial`; and
- `org.20vex.document.version`.

An environment-specific assessment MUST identify its deployment or occurrence target inside the CycloneDX payload. Attachment to an image digest does not turn a deployment-specific assertion into a universal property of that image.

## 11. Signatures and trust

Documents MAY use the CycloneDX signature field, an OCI signature mechanism, or both. Signature presence alone does not establish authority. Consumers MUST apply an issuer trust policy that considers subject scope, tenant, evidence, decision authority, validity, and supersession.

Scanner, vendor, provider, assessor, and tenant assertions are all claims from identifiable issuers. A consumer MUST NOT treat scanner suppression as unconditionally authoritative when contradictory or more specifically scoped approved evidence exists.

## 12. Extension policy

Unknown `20vex:*` properties MUST be preserved when a document is round-tripped and MUST NOT change the meaning of known properties. Producers MUST NOT assign new semantics to a property defined by an earlier profile version.

Producer-defined properties SHOULD use a producer-controlled namespace rather than `20vex:*`. New generally useful properties require a profile revision and conformance examples.

## Appendix A — Minimum active record

An active vulnerability minimally contains:

```text
CycloneDX id, analysis, and affects
20vex:tracking-id
20vex:evaluation:completed-at
20vex:internet-reachability
20vex:likely-exploitability
20vex:pain:current
20vex:mitigation:state
20vex:acceptance:status
```

## Appendix B — Open issues for 0.2

1. Whether profile properties should be registered in the CycloneDX Property Taxonomy.
2. Whether PAIN history should additionally use CycloneDX declarations and claims.
3. Registration or adoption of a shared vocabulary for provider-specific resource types.
4. A standard withdrawal/supersession reference.
5. A formal confidence and evidence sufficiency vocabulary.
6. Whether `application/vnd.20vex.cyclonedx+json` should be registered as a standard media type.
