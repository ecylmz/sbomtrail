# SBOMTrail reproducibility artifact

This repository holds the code, tests, frozen configuration, and minimized
machine-readable evidence behind a measurement-validity study of repository
history evidence for SBOM outcome research. Use it to verify the reported
numbers. You can also re-run three analyses: the default-branch history replay,
the comparison of two procedures over a population of signal pairs, and the
stratification of advisory entries by fixed event.

It computes no treatment, remediation outcome, matched cohort, or causal effect.
It contains no write-up, figure, or table builder.

## Layout

| Path | Content |
|---|---|
| `src/sbomtrail/scope_audit.py` | Original bounded measurement: queries, signal patterns, path rules, history limits |
| `src/sbomtrail/revision/` | Replay (`human_benchmark_replay.py`, `local_git.py`, `dependency_history.py`, `temporal.py`), population comparison (`lock_discrepancy.py`), advisory code (`advisory.py`, `advisory_outputs.py`, `evidence_ledger.py`) |
| `src/sbomtrail/stats.py` | Wilson interval used by the comparison |
| `scripts/23_*` | Rebuild the advisory tables from the pinned archives |
| `scripts/33_*` | Run the replay |
| `scripts/34_*` | Verify the released evidence |
| `scripts/35_*` | Run the population comparison (`plan`, `parity`, `acquire`, `run`) |
| `scripts/36_*` | Count fixed events by record type |
| `configs/revision_v1/` | `methodology.yaml`, `human_benchmarks.yaml`, `evidence_ledger.yaml` |
| `data/evidence/` | Released evidence and `SHA256SUMS` |
| `data_sources.yaml`, `data/source_versions.csv` | Pinned source versions and hashes |
| `tests/` | Offline tests with synthetic repositories and the released evidence |

## Install and verify

You need Python 3.12, Git, and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
make verify-evidence   # verify the SHA-256 of every file in data/evidence
make verify-release    # verify the scope and the reported counts
make test              # all tests, offline
make lint typecheck    # ruff and mypy
```

## Re-run the analyses

The bounded measurement rules in `scope_audit.py` can be read and unit tested
offline. A full re-run needs the frozen API response caches and a GitHub token.
Neither is released.

Replay (`make replay BENCHMARK_OUTPUT=<file>`). The script loads
`configs/revision_v1/human_benchmarks.yaml` and refuses to run unless every
controlled input matches its recorded SHA-256. It then reads the local Git
mirrors and writes classifications before it reads any label. Pass
`--compare-frozen-labels --diff-output <file>` to compare afterward.

Population comparison (`make lock-discrepancy-parity`, then
`lock-discrepancy-acquire`, then `lock-discrepancy-run`). The parity step must
reproduce all 25 local-Git replay rows exactly before the run starts.
Acquisition makes public blob-less clones at the pinned commits. The released
`manifest.json` records the code and input hashes of the original run.

Advisory comparison. `make advisory-composition` reads the released
`advisory_entries.parquet` and writes the fixed-event table. `make
advisory-evidence` rebuilds the entries from the OSV and GHAD archives named in
`data_sources.yaml`, which you must download. Their hashes are checked.

## Not redistributed

- Individual coder exports, adjudication files, and the secure case mappings.
- Complete GitHub API response bodies and cached source blobs.
- Repository mirrors. Refetch them at the pinned commits in the replay and pair
  tables. You cannot refetch a repository that was deleted or rewritten. Four
  repositories were already unreachable when the comparison ran.
- OSV and GHAD archives. Use the URLs and hashes in `data_sources.yaml`.

The field-level rules are in `docs/DATA_POLICY.md`. In short, public repository
identities, paths, pinned commits, hashes, and derived classifications are
released. Credentials, personal fields, API bodies, and copied source are not.

## Reported quantities and where they live

| Quantity | File |
|---|---|
| Bounded measurement recall 7 of 17 | `data/evidence/bounded_measurement/lock_path_reference_cases.csv` (`bounded_class`) |
| Reference set 17 qualifying, 16 not qualifying, 3 not assessable | `data/evidence/bounded_measurement/lock_path_classifications.csv` |
| Missed cases and their causes | `data/evidence/bounded_measurement/lock_path_missed_causes.csv` |
| Candidate counts and human validation estimates | `candidate_yield.csv`, `human_validation_summary.csv` in the same folder |
| Replay: 25 local-Git cases, 10 of 10 positives found, 0 of 12 negatives positive, 11 cases carried over | `data/evidence/revision_v1_human_benchmark_replay.parquet`, `..._diffs.parquet` |
| Population comparison: 13 disagreements among 50 npm and PyPI pairs outside the structurally negative stratum | `data/evidence/lock_discrepancy/lock_discrepancy_summary.csv` (`headline`) |
| 286 pairs, 13 disagreements, 0 in the reverse direction, 8 indeterminate | the same file (`all_pairs`), and `lock_discrepancy_pairs.parquet` |
| OSV npm: 7,072 of 224,893 entries have a fixed event (3.1%). Without the 216,200 `MAL-` entries it is 7,046 of 8,693 (81.1%) | `data/evidence/revision_v1/advisory/advisory_fixed_event_by_record_type.csv` |

## Claim boundary

- A discrepancy rate between two procedures is not accuracy and not prevalence.
- The replay is a regression check against labels written by the study authors.
  It does not estimate recall for other repositories.
- Source-local advisory entries are not ground truth. OSV ingests GitHub
  advisories, so the sources are not independent.
- Nothing here supports a claim about feasibility, remediation, or the effect of
  SBOM use.

## License and citation

This repository is released under the MIT license (`LICENSE`). Upstream
sources keep their own licenses (see `data_sources.yaml`). Cite the archived
release with `CITATION.cff`. The Zenodo concept DOI is
[10.5281/zenodo.21508132](https://doi.org/10.5281/zenodo.21508132).
