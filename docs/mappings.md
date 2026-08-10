# Standards mappings

This document is informative. The normative requirements are in `SPEC.md`.

## Information-resource subjects

CycloneDX limits vulnerability `affects` references to components and services. 20VeX uses those as carrier structures for broader information resources because the deployed resource—not the package or image alone—contains the context for internet reachability, likely exploitability, and potential agency impact. The package or image identifies vulnerable content; the information resource identifies its operational and business consequences.

| Information resource | CycloneDX carrier | Example `20vex:subject:resource-type` |
|---|---|---|
| Package | component | `purl` |
| Container image | component (`type=container`) | `oci:image` |
| Kubernetes Deployment | component (`type=application`) | `k8s:apps/v1:Deployment` |
| Kubernetes StatefulSet | component (`type=application`) | `k8s:apps/v1:StatefulSet` |
| Kubernetes CronJob | component (`type=application`) | `k8s:batch/v1:CronJob` |
| VM | component (`type=device` or `platform`) | `aws:ec2:Instance`, `gcp:compute.googleapis.com:Instance` |
| Cloud SQL instance | service | `gcp:sqladmin.googleapis.com:Instance` |
| Amazon RDS instance | service | `aws:rds:DBInstance` |
| API/application service | service | producer-defined API-qualified type |
| Other cloud resource | component or service according to resource semantics | provider-native API type |

The CycloneDX carrier does not determine 20VeX identity or scope. Consumers use the required `20vex:subject:*` properties. A vulnerability ID may identify a CVE, misconfiguration, exposure, control failure, or other provider-tracked weakness.

For every Kubernetes workload kind, `20vex:subject:resource-id` uses `cluster.namespace.kind.name.containerType.containerName`. The resource type records the Kubernetes API and Kind, while the resource ID identifies the exact workload-container target.

## CycloneDX

| 20VeX condition | CycloneDX representation |
|---|---|
| Under investigation | `analysis.state=in_triage` |
| Affected | `analysis.state=exploitable` |
| Not affected | `analysis.state=not_affected` plus justification |
| False positive association | `analysis.state=false_positive` |
| Partial/full mitigation while vulnerability remains | Usually `exploitable` plus a protected-by justification and/or `workaround_available` |
| Planned upgrade | response contains `update` |
| Vendor dependency | `20vex:response:blocker=vendor-dependency`; often response contains `can_not_fix` and/or `update` |
| Remediated | Removed from the active 20VeX current-state projection after authoritative scanner confirmation; standard CycloneDX may separately publish resolved lifecycle information |
| Risk accepted | External producer/FedRAMP governance state combined with the approved 20VeX technical snapshot |

There is intentionally no direct CycloneDX state mapping for IRV, NIRV, LEV, NLEV, PAIN, or FedRAMP accepted-vulnerability status.

The IRV and LEV basis properties preserve why the effective value changed:

| Basis | Meaning |
|---|---|
| `authoritative-observation` | Direct scanner, inventory, or runtime observation |
| `attack-path-intelligence` | Existing CVE, protocol, or threat intelligence about exploitation mechanics |
| `mitigating-control` | An environmental control changes the effective path or likelihood |
| `combined` | Both intelligence and a mitigating control support the conclusion |
| `other` | A documented issuer-defined basis |

PAIN is not derived from IRV, LEV, or mitigation state. When PAIN differs from its observed value, the 20VeX snapshot carries the observed/current C/I/A impacts, the subject's CR/IR/AR requirements, the analyst's impact claim, and the scoring-policy digest. The producer calculates the PAIN tier from those inputs.

## FedRAMP Vulnerability Detail Report

| FedRAMP field | 20VeX source |
|---|---|
| `providerTrackingId` | `20vex:tracking-id` |
| `evaluationCompletedAt` | `20vex:evaluation:completed-at` |
| `isInternetReachable` | `internet-reachability` IRV=true, NIRV=false |
| `isLikelyExploitable` | `likely-exploitability` LEV=true, NLEV=false |
| `currentRating` | numeric part of `20vex:pain:current` |
| `projectedNextReduction.*` | Producer response-plan projection; not inferred from the current PAIN value |
| `overdueStatus.*` | Producer deadline/workflow calculation; not a portable attestation assertion |
| `supplementaryRiskInformation` | generated narrative containing VEX, mitigation, blocker, impact claim, and provenance details |

`unknown` IRV or LEV cannot be emitted into the boolean FedRAMP fields. An exporter must either omit the optional field, fail according to local completeness policy, or complete the evaluation before export.

PAIN reduction history is derived from immutable 20VeX versions or the producer's underlying decision event history. It must not be inferred solely from the current snapshot.

## FedRAMP Accepted Vulnerability Info

A producer emits Accepted Vulnerability Info only when its separate governance record classifies the vulnerability as accepted. The exporter combines:

- the current technical vulnerability detail from the same 20VeX fields above; and
- `acceptanceRationale` and acceptance metadata from the producer's governance record.

No 20VeX technical property implies acceptance. Acceptance does not erase the current IRV, LEV, PAIN, response plan, or mitigation state.

## FedRAMP final disposition

The official 2026 common schema permits:

- `Fully Mitigated`;
- `Partially Mitigated`; and
- `False Positive`.

Suggested mapping when the producer has determined that a final disposition is applicable:

| 20VeX state | FedRAMP final disposition |
|---|---|
| `analysis.state=false_positive` | `False Positive` |
| `mitigation:state=partial` | `Partially Mitigated` |
| `mitigation:state=full` | `Fully Mitigated` |
| `analysis.state=not_affected` | No lossless enum; local policy may use `False Positive` only if supplementary information preserves the exact VEX state and justification |

An active partial mitigation is not automatically a final disposition. The exporter must apply the producer's reporting-lifecycle policy.
