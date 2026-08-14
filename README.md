# SBOMTrail reproducibility artifact

This repository is the public, venue-neutral artifact for an empirical
measurement-validity study of the evidence chain required by longitudinal
operational-SBOM research. It supports verification and controlled replay of
the fixed history benchmark and complete-history repair while retaining
provenance for a broader population
application that did not satisfy its declared completeness condition. It also
exposes the measurement contract and the code that plans/retrieves candidates,
verifies search completeness, resolves reverse reusable-workflow and composite
callers, authenticates candidate labels, reconstructs complete Git histories,
normalizes advisory records, and validates repository-level ledgers.

This repository contains no manuscript, supplementary document, paper figure,
paper table, or report-generation pipeline. It is limited to executable code,
tests, frozen configuration, minimized machine-readable evidence, and source
provenance needed to verify or rerun the measurement workflow.

No treatment assignment, remediation outcome, matched cohort, or causal effect
is computed here. A generation-workflow signal is executable CI evidence, not
proof of operational adoption.

Population-application execution history: the final frozen 85-query search
reached 39 accepted query terminals before one query recorded both an exhausted
retryable GitHub HTTP 403 and start/end source drift. The controlled stop left
no checkpoint set, candidate union, saturation output, population
classification, or revised feasibility result. This repository therefore
publishes the executable fail-closed pipeline and validated stage evidence, not
a population result. These counts are execution-progress provenance, not a
scientific measurement result, and the incomplete application must not be
interpreted as candidate scarcity.

## What can be reproduced now

Requirements: Python 3.12, Git, [uv](https://docs.astral.sh/uv/), and about 2 GB
for the environment and test fixtures. Live code search requires a GitHub token;
public Git history acquisition is intentionally credentials-free. Network runs
also require storage proportional to captured response bodies and repositories.

```bash
make reproduce
```

This command validates the implementation, verifies every released evidence
hash, checks the released evidence against the study's fixed numerical
invariants, and prints a zero-network discovery plan for all frozen query
families. It does not generate manuscript or report files. The dry plan reports
the config hash, query count, result cap, and initial partitions without making
a request.

To execute live, append-only static GitHub code-search retrieval explicitly:

```bash
export GITHUB_TOKEN=YOUR_TOKEN
RUN_ID=revision-v1-search-v5 make execute-static-discovery
```

Retrieval uses the frozen API version and query manifest. It recursively
partitions capped searches, fetches every page, preserves every query/partition
membership with same-response repository identity, repeats leaf boundaries to
detect source drift, and writes raw
responses plus credential-free request manifests under the ignored cache. Each
completed query is checkpointed, so an interrupted long run resumes only from
unfinished query families. Any cap collision, missing page, failed retry, or
start/end drift remains incomplete; it is never converted into negative
evidence.

An interrupted or incomplete cache can be audited without another network
request:

```bash
RUN_ID=revision-v1-search-v5 make diagnose-discovery
```

The diagnostic inventories all 85 frozen queries and every immutable
request/body receipt. Unless every query has a valid, drift-stable checkpoint,
it reports `DISCOVERY_INCOMPLETE` and explicitly withholds candidate-union and
saturation outputs. Runtime timestamps remain in a separately labelled
non-scientific diagnostic file.

The 85-query manifest includes 23 workflow search families, each split into
anchored `.yml` and `.yaml` children restricted to direct files under
`.github/workflows/`; the remaining 39 query definitions are unchanged.

After every frozen query has a complete checkpoint, materialize the authenticated
static-search intermediate (not final candidate outputs) with:

```bash
RUN_ID=revision-v1-search-v5 make materialize-discovery
```

This command refuses partial checkpoint sets and writes `STATIC_SEARCH_COMPLETE`
evidence under `data/processed/revision_v1/static-discovery/`. Static search is
an intermediate: it does not authorize a candidate union, saturation claim, or
final frontier input.

Before reverse discovery, plan and then materialize the complete initial
repository universe. The materializer unions the authenticated ready-source
identities with static-search identities, preserves frozen ready-source branch
and tip pins, resolves the remaining identities, and creates full linked Git
worktrees. Sparse checkouts are rejected because they can omit relevant root,
nested, deleted, or moved historical paths. The execute step refuses to start
or continue below the frozen 1.5 GB free-space floor and publishes nothing
until every required batch is complete.

```bash
STATIC_RUN_ID=revision-v1-search-v5 \
RUN_ID=revision-v1-initial-v1 \
make plan-initial-repositories

export GITHUB_TOKEN=YOUR_TOKEN
STATIC_RUN_ID=revision-v1-search-v5 \
RUN_ID=revision-v1-initial-v1 \
make execute-initial-repositories
```

The plan is network-free. Execute uses the frozen ready-source tip for an
eligible ready repository rather than silently replacing it with a live head;
new static-only identities require authenticated canonicalization and pinned
acquisition. `READY_SOURCE_SNAPSHOT` can override the public snapshot path,
and the cache/output roots can be overridden with the corresponding Make
variables. The resulting `initial-repositories.json` is the exact input for
the reverse fixed-point step below.

Resolve every pinned external reusable-workflow and composite-action coordinate,
acquire and verify newly recalled callers, and repeat until the reverse fixed
point is reached:

```bash
export GITHUB_TOKEN=YOUR_TOKEN
RUN_ID=revision-v1-search-v5 \
INITIAL_REPOSITORIES=/path/to/initial-repositories.json \
READY_SOURCE_SNAPSHOT=data/evidence/revision_v1/repositories/repository_snapshot.parquet \
make reverse-composite
```

`INITIAL_REPOSITORIES` is the authenticated, deterministically sorted pinned
repository inventory for the run. The composite command remains fail-closed on
an unresolved partition, reference, acquisition, or verification step and writes
its receipt-complete bundle under
`data/processed/revision_v1/reverse-composite/`.

Only after that bundle validates, materialize final discovery outputs:

```bash
RUN_ID=revision-v1-search-v5 \
COMPOSITE_MANIFEST=data/processed/revision_v1/reverse-composite/composite.json \
COMPOSITE_EVIDENCE_ROOT=data/processed/revision_v1/reverse-composite \
make materialize-final-discovery
```

The final package contains the authenticated candidate-identity ledger. Expand
its requested, normalized, known-alias, and canonical labels, then construct the
outcome-free nominal source-label pool:

```bash
CANDIDATE_IDENTITY_LEDGER=data/processed/revision_v1/discovery/candidate_identities.parquet \
TERMINAL_DISCOVERY_COMPOSITE=data/processed/revision_v1/reverse-composite/composite.json \
FINAL_CANDIDATE_OUTPUT_MANIFEST=data/processed/revision_v1/discovery/manifest.json \
make candidate-labels

RUN_ID=revision-v1-nominal-pool-v1 \
CANDIDATE_LABEL_LEDGER=data/processed/revision_v1/candidate-labels/candidate_labels.parquet \
CANDIDATE_LABEL_MANIFEST=data/processed/revision_v1/candidate-labels/manifest.json \
TERMINAL_DISCOVERY_COMPOSITE=data/processed/revision_v1/reverse-composite/composite.json \
FINAL_CANDIDATE_OUTPUT_MANIFEST=data/processed/revision_v1/discovery/manifest.json \
make nominal-pool
```

The nominal pool is a raw, candidate-excluded abundance screen. It is not an
untreated control group, and it does not establish overlap, common support, or
historical comparability.

Given the versioned ready-source identity map, canonicalize repositories and
pin their default-branch tips with:

```bash
make retrieve-repositories
```

The GraphQL snapshot layer checkpoints every requested identity, retains the
same-response canonical node/database identifiers and tip SHA, and records
unavailable repositories as `INDETERMINATE` rather than negative.

Plan exact local-Git acquisition for those pinned tips without network access:

```bash
make plan-git-acquisition
```

The public snapshot input is
`data/evidence/revision_v1/repositories/repository_snapshot.parquet`; the
corresponding main-workspace default is under `data/processed/`.

Execute the append-only acquisition from this public checkout with the released
snapshot and an explicit run ID:

```bash
RUN_ID=revision-v1-public-v3 make execute-git-acquisition
```

The target invokes `scripts/22_revision_git_acquisition.py --execute` with
`data/evidence/revision_v1/repositories/repository_snapshot.parquet`. It accepts
only the frozen public, credentials-free transport profile; private repositories
cannot silently expand the source universe. Schema-v3 provenance records the
actual public mirror commit as executor. An optional private-origin commit is
external historical metadata and is never claimed to exist in the public clone.
Each cache is keyed by GitHub node ID, fetches the exact pinned tip into a
private ref without a depth limit, verifies the complete tip ancestry and Git
connectivity, and records immutable manifests/checkpoints. Missing objects,
shallow history, failed connectivity, or a tip mismatch yield
`INDETERMINATE`; none can support a negative classification.

After a code-bound acquisition run has written every repository manifest and
its summary, validate the complete summary-to-checkpoint-to-manifest hash chain
and materialize minimized public evidence with:

```bash
RUN_ID=revision-v1-public-v3 make git-acquisition-evidence
```

For a run generated in the private research workspace, name the existing public
commit whose complete acquisition bundle is byte-identical to the private
bundle:

```bash
RUN_ID=revision-v1-private-v5 \
PUBLIC_MIRROR_COMMIT=40_HEX_PUBLIC_BUNDLE_COMMIT \
make git-acquisition-evidence-bridge
```

The bridge verifies that public commit and every allowlisted path/hash locally.
It retains the private commit as external historical metadata and does not claim
that the private object exists in the public Git graph. The validator's current
public commit is recorded separately from the mirrored bundle commit.

This step rejects partial or mixed runs, pre-provenance runs without a 40-hex
code commit and authenticated source bundle, and non-public transport. The
released Parquet retains canonical
repository identity, pinned tip, ancestry hash/count, completeness checks,
state, reason code, and code/config/source revisions. It excludes raw remote
URLs, local cache paths, timestamps, failure details, examined source objects,
and credentials.

After a complete accepted acquisition, construct outcome-free repository and
repository-ecosystem ledgers with:

```bash
RUN_ID=revision-v1-population-v1 \
ACQUISITION_SUMMARY=data/cache/git/revision-v1/runs/revision-v1-git-v4/summary.json \
ACQUISITION_CODE_COMMIT=40_HEX_GENERATOR_COMMIT \
make population-measurement
```

The measurement scans the unlimited pinned first-parent history. Repository
signals and repository-ecosystem classifications remain separate: a direct
generator leaf qualifies a pair only when the same executable step targets a
manifest boundary present in that exact tree state. Unresolved local, reusable,
dynamic, or ambiguous calls and incomplete acquisition remain
`INDETERMINATE`; they are never converted to negative evidence.

### Advisory source-to-evidence replay

`data_sources.yaml` gives exact URLs, filenames, sizes, and SHA-256 values for
the three OSV archives and the commit-pinned reviewed/unreviewed GitHub
Advisory Database snapshot. Place those files under the declared
`data/raw/advisory/` paths, then run:

```bash
make advisory-evidence
```

The command verifies every archive before opening it, streams JSON without
extracting source trees, excludes withdrawn records under the frozen rule, and
rebuilds normalized affected entries, source summaries, cross-source
discrepancy records, worked examples, and a timestamp-free manifest. The input
downloads total roughly 370 MB; the released normalized Parquet evidence is
about 37 MB. Raw archives are not redistributed.

### Outcome-free feasibility frontier

After candidate discovery is complete and the population ledger has been
materialized, enumerate every predeclared feasibility specification with:

```bash
RUN_ID=revision-v1-frontier-v1 \
DISCOVERY_DIAGNOSTIC=/path/to/discovery_diagnostic_summary.json \
DISCOVERY_MANIFEST=/path/to/diagnostic_manifest.json \
POPULATION_LEDGER=/path/to/repository_ecosystem_ledger.parquet \
POPULATION_MANIFEST=/path/to/measurement_manifest.json \
make feasibility-frontier
```

The target rejects discovery diagnostics unless they report `COMPLETE` with
candidate outputs authorized. The frontier implementation then verifies the
population, discovery, and released advisory artifacts against their manifests
before reading them. It evaluates all 5,832 frozen specifications per ecosystem
without treatment assignments, remediation events, or outcome data.

An exact nominal-pool run may be supplied to the frontier only with its
authenticated pair, source-evidence, exclusion, candidate-label, and composite
manifests. Set the corresponding `NOMINAL_POOL_*` variables; the target rejects
a partial set.

```bash
NOMINAL_POOL=/path/to/nominal_pool_pairs.parquet \
NOMINAL_POOL_MANIFEST=/path/to/nominal_pool_manifest.json \
NOMINAL_POOL_SOURCE_EVIDENCE=/path/to/source_evidence.parquet \
NOMINAL_POOL_EXCLUSIONS=/path/to/candidate_exclusions.parquet \
NOMINAL_CANDIDATE_LABELS=/path/to/candidate_labels.parquet \
NOMINAL_CANDIDATE_MANIFEST=/path/to/candidate_labels_manifest.json \
NOMINAL_TERMINAL_DISCOVERY_COMPOSITE=/path/to/composite.json \
NOMINAL_FINAL_CANDIDATE_OUTPUT_MANIFEST=/path/to/discovery/manifest.json \
make feasibility-frontier # with the required variables above
```

When these inputs are absent, every pool screen remains
`INDETERMINATE_MEASUREMENT`. The frontier still requires a terminal discovery
diagnostic with `COMPLETE`/candidate-output authorization; the static diagnostic
is not sufficient.

## Measurement chain

```mermaid
flowchart LR
  S[Versioned public sources] --> D[Static search]
  D --> X[Reverse fixed point]
  X --> C[Candidate identities and labels]
  C --> P[Nominal source-label pool]
  P --> F[Feasibility frontier]
  C --> W[Executable workflow evidence]
  W --> T[First qualifying default-branch state]
  T --> H[Historical dependency evidence]
  H --> A[Advisory affected entries]
  A --> L[Repository-level evidence ledger]
  L --> R[Released machine-readable evidence]
```

The implementation is under `src/sbomtrail/revision/`; its scientific
parameters are under `configs/revision_v1/`. Important boundaries include:

- no global 500-repository stop;
- exact generator/action vocabulary and pinned evidence documents;
- executable YAML nodes rather than raw-text regex matches;
- explicit direct, local-script, package-script, Make/Just/Task, composite,
  local-reusable, and pinned external-reusable workflow resolution;
- repository node IDs, redirects, default branches, and pinned tips;
- root, arbitrary-depth nested, deleted, and moved historical paths;
- content validation for strict pinned-requirements evidence; filenames alone
  do not qualify;
- no 100-node history cap;
- `POSITIVE`, `NEGATIVE`, `INDETERMINATE`, `EXCLUDED`, and
  `NOT_APPLICABLE` states;
- negative decisions only after complete material retrieval.

## Evidence and provenance

`data/evidence/` contains the frozen-human compatibility replay and comparison
used to validate the repaired pre-window history search. The replay recovered
17 human-positive cases and classified none of 16 human-negative cases
positive; three frozen unknown cases are not treated as human truth. These
records validate the old-proxy compatibility module, not the broadened revised
construct.

`data/evidence/bounded_measurement/` contains the minimized aggregate records
needed to verify bounded candidate counts, validation estimates, final 36-case
human statuses, and observed miss mechanisms. They are machine-readable
evidence, not manuscript tables.

It also contains the fresh Nocera/Novikov repository snapshot ledger: 318
eligible repositories with pinned default-tip SHAs, 12 explicit archived
exclusions, and 2 unavailable `INDETERMINATE` rows. These are identity/source
states, not generation-workflow or feasibility classifications.

The advisory evidence contains 296,685 target-ecosystem affected entries and
21,771 alias-connected, package-matched comparison components, together with
source-structure skip counts and six deterministic worked examples. These are
representation comparisons, not claims that OSV or GHAD is more correct.

The earlier-stage validation evidence contains 159 workflow and 69 temporal
case rows. Direct-only workflow parsing abstains when the frozen package lacks
files needed to resolve indirect calls. The temporal table is explicitly a
historical reference and does not claim that old human decisions validate the
revised first-parent introduction proxy. Frozen coder source files are not
redistributed; their required hashes and replay implementation are included.

Raw GitHub API response bodies are not committed. They can contain source text
and personal fields. The retrieval layer instead produces:

- a credential-free request locator and parameters;
- API version, status, ETag, timestamps, and body SHA-256;
- an immutable raw body in the local ignored cache;
- deterministic query checkpoints and refetch information.

The release policy publishes public repository identity/URL, node ID, commit
SHA/permalink, paths, derived evidence, completeness state, reason codes, and
code/config/source revisions. Authentication data, email/profile payloads, raw
API bodies, and source excerpts are withheld by default. Upstream source code
retains its own license; exact commit permalinks and hashes replace copied
excerpts. See `configs/revision_v1/evidence_ledger.yaml` for the field contract,
`docs/DATA_POLICY.md` for field-level publication rules, and
`docs/PROVENANCE.md` for the stage-to-code/output map.

The bounded ARD-047 trust model protects against scientific under-detection,
accidental corruption, stale or mixed inputs, incomplete retrieval, and
irreproducible transformations through version-controlled code, immutable
receipts, hashes, deterministic replay, and explicit completeness states. It
does not claim Byzantine resistance against an actor who rewrites an entire
self-consistent artifact package and all of its hashes.

## Known restrictions

- GitHub code search is an indexed, platform-limited universe, not a census of
  every public repository or custom generator.
- Live search is not a coherent global snapshot; start/end drift is therefore
  measured and can make a run incomplete.
- Static search is intentionally an authenticated intermediate. Final candidate,
  nominal-pool, and frontier claims require the receipt-complete reverse fixed
  point and terminal authorization.
- The 89.3-million-identity Wild-SBOM GitHub-origin frame is too large for
  repository-by-repository API verification. It is an offline recall/overlap
  frame, not automatically verified workflow evidence. The primary verification
  universe is the union of Nocera/Novikov identities, complete frozen-query
  results, and complete reverse reusable-workflow call results.
- The frozen human forms, repository mirrors, and upstream archives are not
  redistributed here. Their declared hashes and acquisition/replay code are
  retained, while minimized derived evidence is public. Exact full replay of
  the human benchmark requires the hash-matched controlled inputs named in
  `configs/revision_v1/human_benchmarks.yaml`; the released synthetic tests and
  row-level outputs verify the implementation and benchmark counts without
  exposing those controlled files.
- Any future population result may be released only after all blocking
  completeness gates pass. Population execution is not required to support the
  fixed measurement-validity benchmark, and historical aggregate files must not
  be mistaken for revised population results.

## Version history and citation

The previously released aggregate artifact is archived as `v1` at
[Zenodo](https://doi.org/10.5281/zenodo.21508133). That DOI identifies only the
superseded aggregate package; it does not archive this source-to-evidence
pipeline. The `v2.0.0` measurement-validity artifact is archived under the
version-specific DOI [10.5281/zenodo.21934159](https://doi.org/10.5281/zenodo.21934159).
The current `v2.0.1` patch release removes a Git-checkout assumption from the
archive-level scope tests; cite the version-specific DOI attached to that
release.

Original code is MIT-licensed. Author-created derived data and documentation
are CC BY 4.0. Upstream artifacts retain their own terms.
