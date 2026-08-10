# 20VeX Profile Specification

Version: **0.2.0-draft**
Status: **Proposed Draft**
Date: **2026-08-10**

## 1. Scope

20VeX defines a CycloneDX 1.7 JSON profile for exchanging approved vulnerability evaluation and response state for information resources in a FedRAMP operational context. It adds resource identity, IRV, LEV, derived PAIN, mitigation, and response semantics while retaining the standard CycloneDX VEX analysis fields.

An information resource may be a software component, container image, managed database, cloud service, Kubernetes workload, virtual machine, device, application service, infrastructure resource, release, or explicitly resolved group. 20VeX does not assume that a vulnerability is a CVE or that its subject is a package.

20VeX does not define scanner evidence, proposal or approval workflow, accepted-vulnerability governance, user-interface workflow, or FedRAMP authorization decisions. Producers implement those concerns internally. A published 20VeX document communicates the issuer's approved technical current-state snapshot; publication status MUST NOT be inferred from a workflow property inside the document.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

## 2. Conformance

A conforming 20VeX document:

1. MUST validate against the official CycloneDX 1.7 JSON Schema;
2. MUST validate against the 20VeX profile overlay schema;
3. MUST satisfy the semantic requirements in this specification;
4. MUST use `bomFormat: CycloneDX` and `specVersion: "1.7"`;
5. MUST contain the root property `20vex:profile` with value `urn:20vex:profile:0.2.0-draft`; and
6. MUST contain at least one vulnerability and at least one affected information-resource subject represented as a CycloneDX component or service reference.

The JSON Schema overlay cannot express every relationship between CycloneDX state and namespaced property values. Producers and consumers MUST therefore apply both schema and semantic validation.

## 3. Document model

### 3.1 Snapshot identity

The CycloneDX `serialNumber` identifies a logical assessment stream. A producer SHOULD retain the same `serialNumber` and increment the CycloneDX `version` for each replacement snapshot in that stream.

Published versions MUST be immutable. Correction or withdrawal is represented by a newer version; it MUST NOT be represented by changing or deleting an already published version.

The following root properties are defined:

| Property | Requirement | Values |
|---|---:|---|
| `20vex:profile` | MUST | `urn:20vex:profile:0.2.0-draft` |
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
| `20vex:mitigation:state` | `none`, `partial`, `full` |

For an active affected vulnerability (`analysis.state` of `in_triage` or `exploitable`), these properties are also REQUIRED:

| Property | Allowed value |
|---|---|
| `20vex:internet-reachability` | `irv`, `nirv`, `unknown` |
| `20vex:internet-reachability:basis` | `authoritative-observation`, `attack-path-intelligence`, `mitigating-control`, `combined`, `other` |
| `20vex:likely-exploitability` | `lev`, `nlev`, `unknown` |
| `20vex:likely-exploitability:basis` | `authoritative-observation`, `attack-path-intelligence`, `mitigating-control`, `combined`, `other` |
| `20vex:pain:current` | `N1`, `N2`, `N3`, `N4`, `N5` |

### 4.2 Optional evaluation properties

| Property | Allowed value or format |
|---|---|
| `20vex:pain:observed` | `N1` through `N5` |
| `20vex:pain:impact:confidentiality:observed` | `H`, `L`, `N` |
| `20vex:pain:impact:confidentiality:current` | `H`, `L`, `N` |
| `20vex:pain:impact:integrity:observed` | `H`, `L`, `N` |
| `20vex:pain:impact:integrity:current` | `H`, `L`, `N` |
| `20vex:pain:impact:availability:observed` | `H`, `L`, `N` |
| `20vex:pain:impact:availability:current` | `H`, `L`, `N` |
| `20vex:pain:requirement:confidentiality` | `H`, `M`, `L` |
| `20vex:pain:requirement:integrity` | `H`, `M`, `L` |
| `20vex:pain:requirement:availability` | `H`, `M`, `L` |
| `20vex:pain:adjustment-claim` | non-empty text |
| `20vex:pain:policy-digest` | `sha256:` digest |
| `20vex:automation` | `assumed-automatable`, `not-automatable`, `unknown` |
| `20vex:attestation:id` | stable identifier or URI of a contributing accepted finding attestation; MAY repeat |
| `20vex:evaluation:review-after` | RFC 3339 full-date |
| `20vex:response:plan-status` | `unplanned`, `planned`, `in-progress`, `blocked`, `monitoring`, `completed` |
| `20vex:response:blocker` | `none`, `vendor-dependency`, `no-fix-available`, `end-of-life`, `operational-constraint`, `other` |
| `20vex:response:vendor-product` | non-empty product identifier |
| `20vex:response:target-date` | RFC 3339 full-date |
| `20vex:response:schedule-explanation` | non-empty text |
| `20vex:assessment:confidence` | decimal string from `0` through `1` |
| `20vex:evidence:fingerprint` | `sha256:` digest |

`20vex:pain:observed` records the scanner-derived or initial policy-derived PAIN retained for provenance. `20vex:pain:current` is the currently approved PAIN used for operational prioritization. A producer MUST derive PAIN from the applicable CVSS C/I/A impacts, the subject's CR/IR/AR requirements, and a pinned scoring policy. A human-authored attestation MUST NOT directly select a target PAIN tier.

Whenever a snapshot reports any modified impact, all observed/current C/I/A impact properties, observed and current PAIN, all CR/IR/AR requirement properties, `20vex:pain:adjustment-claim`, and `20vex:pain:policy-digest` are REQUIRED. The same inputs are required whenever observed and current PAIN differ. At least one current impact MUST be lower than its observed counterpart. Each newly accepted attestation may reduce each changed impact by only one level (`H` to `L` or `L` to `N`). A current-state snapshot MAY show a cumulative `H` to `N` difference only when immutable intermediate versions demonstrate the separately accepted steps. A legitimate impact reduction may leave `pain:current` unchanged when the calculation does not cross a PAIN tier boundary; the impact inputs and claim are still retained.

IRV, LEV, mitigation, and PAIN are independent dimensions. NIRV, NLEV, partial mitigation, or full mitigation MUST NOT directly lower PAIN. They may coexist with a PAIN change only when the attestation also supplies explicit modified-impact inputs.

The reachability and exploitability basis properties distinguish conclusions derived from existing vulnerability or threat intelligence from effects produced by an environmental mitigating control. `mitigating-control` and `combined` require `mitigation:state` to be `partial` or `full`.

## 5. CycloneDX analysis mapping

### 5.1 Applicability

- A component that is not affected MUST use `analysis.state: not_affected` and MUST provide a CycloneDX justification.
- A finding incorrectly associated with the subject MUST use `analysis.state: false_positive`.
- A vulnerability under evaluation SHOULD use `analysis.state: in_triage`.
- An affected vulnerability that may be directly or indirectly exploitable MUST use `analysis.state: exploitable`.

NIRV MUST NOT be represented solely as `code_not_reachable`. CycloneDX `code_not_reachable` means the vulnerable code is not invoked at runtime; NIRV means an internet-originating triggering payload cannot reach the vulnerable resource in the evaluated CSO context.

NLEV MUST NOT be interpreted as `not_affected`. A technically affected vulnerability can be NLEV.

### 5.2 Mitigation and remediation

- `mitigation:state=partial` means one or more validated measures reduce likelihood or impact but further response remains appropriate.
- `mitigation:state=full` means validated measures reduce remaining risk to negligible levels while the vulnerable condition still exists.
- `partial` and `full` MUST NOT use CycloneDX `resolved` merely because risk was reduced.
- A protected-by CycloneDX justification MUST be supplied for partial or full mitigation.

Remediation is not an attested mitigation state. Once an authoritative observation with equivalent coverage shows that the vulnerable condition has disappeared, the producer removes the finding from its active current-state projection. Historical 20VeX versions preserve the earlier affected state. A producer MAY separately publish standard CycloneDX `resolved` lifecycle information, but it MUST NOT encode remediation as a 20VeX mitigation assertion.

A profile producer MUST permit progressive mitigation. Each newly evaluated reduction is published as a new immutable version and does not erase evidence of prior mitigation steps.

### 5.3 Response and blockers

Standard CycloneDX responses MUST be used wherever applicable:

- `update` for a planned or completed update;
- `rollback` for a rollback response;
- `workaround_available` for an available workaround or mitigation;
- `can_not_fix` when the producer cannot directly fix the vulnerable dependency; and
- `will_not_fix` when the producer has decided not to remediate.

`vendor-dependency` is a blocker, not a vulnerability state. It MUST NOT by itself imply NIRV, NLEV, a PAIN reduction, or mitigation.

## 6. Authoring, approval, and FedRAMP governance boundary

Proposal, review, approval, rejection, assignment, and FedRAMP accepted-vulnerability classification belong to the producer's workflow, not to the portable 20VeX technical statement. A conforming producer MUST publish only conclusions authorized by its issuer policy.

An implementation MAY call the authoring object a finding attestation. One attestation MAY atomically change applicability, IRV, LEV, mitigation, response, and explicit C/I/A impacts for multiple frozen subjects that share one vulnerability. Approval applies those changes to the producer's effective-state projection before a new 20VeX snapshot is published.

20VeX MUST NOT encode draft, submitted, accepted, rejected, expired, or revoked workflow states as vulnerability evaluation properties. A signature and issuer identify the published claim but do not expose the producer's internal approval state.

FedRAMP Accepted Vulnerability Info is a separate governance/reporting projection. A producer MAY combine an approved 20VeX technical snapshot with an external accepted-vulnerability record, but acceptance MUST NOT be inferred from applicability, IRV, LEV, PAIN, mitigation, response blocker, or the mere presence of a 20VeX document.

## 7. Evidence, review, and freshness

Evidence MAY be represented through CycloneDX external references of type `evidence`, `runtime-analysis-report`, `configuration`, `poam`, or another appropriate standard reference type. Evidence references SHOULD include cryptographic hashes when the referenced material is immutable or retrievable. Evidence links are optional; a producer MUST NOT invent a reference merely to satisfy publication structure.

A published evaluation SHOULD identify the accepted finding attestations that contribute to its effective state and the document issuer. `20vex:attestation:id` MAY repeat because independent dimensions can come from different accepted attestations. The referenced records determine which statements each attestation supplied. `analysis.detail` carries the current-state comments. A document MUST contain either non-empty `analysis.detail` or `20vex:pain:adjustment-claim`; ordinary non-impact conclusions SHOULD include comments even when evidence links are present. Sensitive exploit details MUST be disclosed only to appropriate recipients; the profile does not override FedRAMP responsible-disclosure requirements.

`20vex:evaluation:review-after` is a non-expiring review reminder for the composed evaluation. When contributing attestations have different reminders, the producer SHOULD publish the earliest applicable date. Passing the date marks the assertion as review-due but MUST NOT automatically invalidate, revoke, or remove its effective state. Supersession, authoritative input changes, or explicit withdrawal are separate events.

A consumer SHOULD mark an assertion stale when a material input changes, including:

- subject artifact, package version, workload UID, managed-service configuration, or VM identity;
- deployment route or exposure graph;
- mitigating-control configuration;
- runtime reachability evidence;
- threat evidence material to LEV; or
- scoring-policy or subject security-requirement inputs used for PAIN.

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
- the producer's separate governance record to Accepted Vulnerability Info.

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

Documents MAY use the CycloneDX signature field, an OCI signature mechanism, or both. Signature presence alone does not establish authority. Consumers MUST apply an issuer trust policy that considers subject scope, tenant, evidence, decision authority, review status, and supersession.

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
20vex:internet-reachability:basis
20vex:likely-exploitability
20vex:likely-exploitability:basis
20vex:pain:current
20vex:mitigation:state
```

## Appendix B — Open issues beyond 0.2

1. Whether profile properties should be registered in the CycloneDX Property Taxonomy.
2. Whether PAIN calculation inputs should additionally use CycloneDX declarations and claims.
3. Registration or adoption of a shared vocabulary for provider-specific resource types.
4. A standard withdrawal/supersession reference.
5. A formal confidence and evidence-sufficiency vocabulary beyond issuer policy.
6. Whether `application/vnd.20vex.cyclonedx+json` should be registered as a standard media type.
