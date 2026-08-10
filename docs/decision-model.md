# Decision model

20VeX deliberately separates resource identity, facts, approved technical state, treatment, and producer-local governance.

## Layers

1. **Observed state** is what a scanner, inventory provider, threat feed, or other detector reported. It remains immutable provenance.
2. **Evaluated current state** is the latest approved applicability, IRV, LEV, mitigation, effective C/I/A impacts, and derived PAIN assessment for a subject.
3. **Treatment state** records what the provider plans or is doing: update, rollback, workaround, monitoring, or no fix.
4. **Governance state** records proposal, approval, accepted-vulnerability classification, and related external artifacts. It remains in the producer system rather than the portable 20VeX vulnerability properties. A snapshot may separately carry the earliest non-expiring review reminder for its composed technical evaluation.
5. **History** is the immutable sequence of observations and approved or withdrawn assessments from which current state can be reconstructed.

## Information-resource identity

The evaluated subject is an information resource, not necessarily a package. The same decision model applies to:

- package and image artifacts;
- Kubernetes Deployments, StatefulSets, DaemonSets, Jobs, and CronJobs;
- managed databases such as Cloud SQL and RDS;
- VMs and other compute resources;
- load balancers, gateways, queues, buckets, and other cloud resources;
- application and managed services; and
- groups of resources evaluated from identical evidence.

Every subject has a broad class, a specific resource type, a canonical resource ID, and a scope. Provider-native immutable identifiers should be retained so a recreated Kubernetes object or cloud resource does not silently inherit an assessment made for its predecessor.

Kubernetes vulnerability subjects are workload containers rather than controller objects in the abstract. Their canonical resource ID is:

```text
cluster.namespace.kind.name.containerType.containerName
```

where `containerType` is `container` or `initContainer`.

## Independent dimensions

| Dimension | Example values | Answers |
|---|---|---|
| Applicability | affected, not affected, false positive | Is the vulnerable condition relevant to this subject? |
| Reachability | IRV, NIRV, unknown | Can an internet-originating trigger reach it? |
| Exploitability | LEV, NLEV, unknown | Is exploitation likely in context? |
| Impact | C/I/A H, L, N plus derived PAIN N1-N5 | What could exploitation do to federal customers? |
| Mitigation | none, partial, full | How far has validated risk reduction progressed while the vulnerable condition remains? |
| Response | update, rollback, workaround, cannot fix, will not fix | What response is intended? |
| Blocker | vendor dependency, no fix, EOL, constraint | Why is the response constrained? |

These dimensions may change together in one approved finding attestation, but they are not values in one disposition enumeration. Proposal and acceptance states are workflow facts, not technical evaluation dimensions.

## Implementation guidance

A system implementing 20VeX should represent a user submission as a finding attestation containing one or more atomic statements. For example, validation of a new WAF rule might assert:

```json
[
  {"dimension": "mitigation", "from": "none", "to": "partial", "basis": "protected-at-perimeter"},
  {"dimension": "internet-reachability", "from": "irv", "to": "nirv", "basis": "mitigating-control"},
  {"dimension": "likely-exploitability", "from": "lev", "to": "nlev", "basis": "mitigating-control"},
  {"dimension": "availability-impact", "from": "H", "to": "L", "claim": "The validated control limits service disruption."}
]
```

The producer derives PAIN from the effective C/I/A impacts, CR/IR/AR requirements, and pinned scoring policy; the author never chooses the resulting N-tier directly. A valid impact change may or may not cross a PAIN tier boundary.

One approval applies the statements atomically to the current-state projection and creates one immutable workflow event. The updated projection is then eligible for publication in a new 20VeX snapshot version. Publication MAY happen immediately or on a producer-defined cadence. Draft, submitted, approved, and rejected states remain in the producer workflow and are not serialized as vulnerability evaluation properties.

Lower-risk assessments should normally require independent approval. Risk-increasing corrections should take effect promptly and may follow a less restrictive policy. The approval policy is implementation-specific and is not encoded by the CycloneDX analysis state.

## Progressive mitigation

Mitigation actions accumulate:

```text
N5 / LEV / IRV
    -> ingress filter validated
N5 / LEV / NIRV
    -> vulnerable feature disabled
N4 / NLEV / NIRV
    -> dependency upgraded
authoritative scanner no longer reports the finding
```

A subsequent mitigation supersedes the current evaluation but does not revoke the existence or evidence of earlier controls. If a control is removed or contradicted, only assessment statements dependent on that control become stale. Remediation is confirmed by an authoritative observation with equivalent coverage, not selected as an attestation outcome.

## Storage guidance

For an operational system, structured attestations, approval workflow, and current state should remain in a transactional database. Large evidence objects and signed immutable exports may live in object storage. OCI and TSW-hosted VEX are publication channels generated from the same approved state, not competing sources of truth.
