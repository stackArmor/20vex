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
| Remediated | `analysis.state=resolved` or `resolved_with_pedigree` |
| Partial/full mitigation while vulnerability remains | Usually `exploitable` plus a protected-by justification and/or `workaround_available` |
| Planned upgrade | response contains `update` |
| Vendor dependency | `20vex:response:blocker=vendor-dependency`; often response contains `can_not_fix` and/or `update` |
| Risk accepted | remains `exploitable` or `in_triage`; response may contain `will_not_fix`, `can_not_fix`, or `update` depending on actual intent |

There is intentionally no direct CycloneDX state mapping for IRV, NIRV, LEV, NLEV, PAIN, or FedRAMP accepted-vulnerability status.

## FedRAMP Vulnerability Detail Report

| FedRAMP field | 20VeX source |
|---|---|
| `providerTrackingId` | `20vex:tracking-id` |
| `evaluationCompletedAt` | `20vex:evaluation:completed-at` |
| `isInternetReachable` | `internet-reachability` IRV=true, NIRV=false |
| `isLikelyExploitable` | `likely-exploitability` LEV=true, NLEV=false |
| `currentRating` | numeric part of `20vex:pain:current` |
| `projectedNextReduction.estimatedAt` | `20vex:reduction:estimated-at` |
| `projectedNextReduction.targetRating` | numeric part of `20vex:reduction:target-pain` |
| `overdueStatus.isOverdue` | true only for `20vex:overdue:status=overdue` |
| `overdueStatus.explanation` | `20vex:overdue:explanation` |
| `supplementaryRiskInformation` | generated narrative containing VEX, mitigation, blocker, acceptance, and provenance details |

`unknown` IRV or LEV cannot be emitted into the boolean FedRAMP fields. An exporter must either omit the optional field, fail according to local completeness policy, or complete the evaluation before export.

PAIN reduction history is derived from immutable 20VeX versions or the producer's underlying decision event history. It must not be inferred solely from the current snapshot.

## FedRAMP Accepted Vulnerability Info

A vulnerability with `20vex:acceptance:status=accepted` is emitted in Accepted Vulnerability Info rather than the non-accepted Vulnerability Detail Report. The exporter maps:

- the current vulnerability detail from the same fields above; and
- `acceptanceRationale` from `20vex:acceptance:rationale`.

Acceptance does not erase the current IRV, LEV, PAIN, response plan, or mitigation state.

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
| `mitigation:state=remediated` | `Fully Mitigated`, with remediation detail in supplementary information |
| `analysis.state=not_affected` | No lossless enum; local policy may use `False Positive` only if supplementary information preserves the exact VEX state and justification |

An active partial mitigation is not automatically a final disposition. The exporter must apply the producer's reporting-lifecycle policy.
