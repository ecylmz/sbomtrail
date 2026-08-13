# Provenance and reproduction map

The revised code and configuration in this artifact were exported from the
private research workspace through indirect-measurement commit
`b1fa06e7088bce74df03518e355297a37e88e706`. The public repository commit that
contains this document is the authoritative revision for public replay; the
private commit records its research-workspace origin.

| Scientific stage | Public implementation | Frozen contract | Expected evidence |
|---|---|---|---|
| Candidate discovery | `revision/discovery.py`, `revision/github_discovery.py`, `revision/discovery_outputs.py`, scripts 19–20 | `discovery_queries.yaml` | immutable responses, request manifests, checkpoints, recall memberships, completeness/yield/overlap Parquets |
| Repository identity | `revision/repository.py`, `revision/repository_retrieval.py`, script 21 | `methodology.yaml` | requested identity/source membership, node/database ID, canonical name, pinned default tip, unavailable state |
| Workflow evidence | `revision/workflow.py`, `revision/invocation.py`, `revision/indirect_workflow.py` | `generator_registry.yaml`, `methodology.yaml` | executable node, complete direct/local/external invocation chain, match reason, unresolved state |
| Temporal evidence | `revision/temporal.py`, `revision/local_git.py` | `methodology.yaml` | first qualifying first-parent state, commit SHA/date, completeness |
| Dependency history | `revision/dependency_history.py`, `revision/local_git.py` | `methodology.yaml` | every-state project/path evidence, pre/post state, completeness |
| Advisory evidence | `revision/advisory.py` | `methodology.yaml` | normalized affected entries, aliases, ranges/events, discrepancy class |
| Decision ledger | `revision/evidence_ledger.py` | `evidence_ledger.yaml` | typed normalized tables, provenance links, explicit decision state |
| Feasibility grid | contract only until the population run passes | `feasibility_frontier.yaml` | predeclared grid, denominators, source-local results |

The top-level two Parquet files in `data/evidence/` are outputs of the frozen-human
compatibility replay. Verify them with:

```bash
cd data/evidence
shasum -a 256 -c SHA256SUMS
```

They do not contain new human coding and do not validate the broadened revised
measurement construct. Population outputs, tables, and figures are intentionally
absent until all blocking retrieval and validation gates pass.

`data/evidence/revision_v1/repositories/` is the fresh ready-source identity
snapshot produced at research commit `a2feede8e779a56b2133c190a3384be2643f9d64`.
Its manifest separates eligible, excluded, and indeterminate states and binds
every output to a content hash.

## Source and run identity

Every live run must record the public artifact commit, all six configuration
hashes, GitHub API version, request/body hashes, retrieval timestamps, and
canonical repository tip SHAs. A live run is not a frozen replay. Replaying an
immutable response cache can be deterministic; querying a changing search index
cannot be assumed deterministic and must pass the declared drift checks.
