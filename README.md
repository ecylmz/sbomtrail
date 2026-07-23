# SBOMTrail feasibility-analysis artifact

This repository contains the public, aggregate reproduction package for an
outcome-blind feasibility and measurement audit of longitudinal operational
SBOM studies using selected public GitHub data.

## Reproduce the released summaries

Install [uv](https://docs.astral.sh/uv/) and run:

```bash
make reproduce
```

The command creates the locked environment and regenerates the aggregate table
summary and analytical plots from the released CSV files.

## Cite the archived release

Release `v1` is archived at
[https://doi.org/10.5281/zenodo.21508133](https://doi.org/10.5281/zenodo.21508133).
The repository also provides machine-readable citation metadata in
`CITATION.cff`.

## Included

- aggregate and ecosystem-level results under `data/derived/`;
- a readable snapshot of the released aggregate tables in
  `tables/reproduced_summary.md`;
- exact public source versions and retrieval dates in
  `data/source_versions.csv`;
- code that reads the released results and regenerates summary tables and
  figures;
- a Python 3.12 environment with locked dependencies;
- licensing information.

## Deliberately excluded

This repository contains no manuscript source, research protocol, internal
decision record, raw upstream dataset, GitHub response cache,
repository-identifying evidence, path-history bundle, individual human-coding
form, individual coder response, or adjudication record.

The released data are aggregate measurements. A generation-workflow signal is
not a treatment assignment. Historical lock-path evidence is not complete
dependency reconstruction. Nominal comparison-pool size is not validated
common support. Explicit fixed-event availability is not remediation.

## License

Original code is released under the MIT License. Aggregate derived data and
documentation are released under CC BY 4.0. Upstream datasets are not
redistributed and retain their original terms.
