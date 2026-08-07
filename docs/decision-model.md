# Decision model

20VeX deliberately separates resource identity, facts, assessments, treatment, and governance.

## Layers

1. **Observed state** is what a scanner, inventory provider, threat feed, or other detector reported. It remains immutable provenance.
2. **Evaluated current state** is the latest approved applicability, IRV, LEV, PAIN, and mitigation assessment for a subject.
3. **Treatment state** records what the provider plans or is doing: update, rollback, workaround, monitoring, or no fix.
4. **Governance state** records approval, accepted-vulnerability classification, expiration, and related external artifacts.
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
| Impact | N1-N5 | What could exploitation do to federal customers? |
| Mitigation | none, partial, full, remediated | How far has risk reduction progressed? |
| Response | update, rollback, workaround, cannot fix, will not fix | What response is intended? |
| Blocker | vendor dependency, no fix, EOL, constraint | Why is the response constrained? |
| Acceptance | pending, accepted, expired, revoked | Has ongoing exposure entered accepted-vulnerability governance? |

These dimensions may change together in one approved assessment, but they are not values in one disposition enumeration.

## Implementation guidance

A system implementing 20VeX should represent a user submission as an assessment case containing one or more atomic statements. For example, validation of a new WAF rule might assert:

```json
[
  {"dimension": "mitigation", "from": "none", "to": "partial"},
  {"dimension": "internet-reachability", "from": "irv", "to": "nirv"},
  {"dimension": "pain", "from": "N5", "to": "N3"}
]
```

One approval applies the statements atomically to the current-state projection. It also creates one immutable event and one new 20VeX snapshot version.

Lower-risk assessments should normally require independent approval. Risk-increasing corrections should take effect promptly and may follow a less restrictive policy. The approval policy is implementation-specific and is not encoded by the CycloneDX analysis state.

## Progressive mitigation

Mitigation actions accumulate:

```text
N5 / LEV / IRV
    -> ingress filter validated
N4 / LEV / NIRV
    -> vulnerable feature disabled
N3 / NLEV / NIRV
    -> dependency upgraded
remediated
```

A subsequent mitigation supersedes the current evaluation but does not revoke the existence or evidence of earlier controls. If a control is removed or contradicted, only assessment statements dependent on that control become stale.

## Storage guidance

For an operational system, structured decisions and current state should remain in a transactional database. Large evidence objects and signed immutable exports may live in object storage. OCI and TSW-hosted VEX are publication channels generated from the same approved state, not competing sources of truth.
