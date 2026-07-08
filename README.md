# sbom-watch

Prototype for analyzing changes between SBOM snapshots and detecting supply-chain risk signals in CI/CD pipelines.

## Problem

This prototype evaluates suspicious dependency changes between two SBOM snapshots. Its
detectors model typosquatting, dependency confusion, maintainer changes, recently
published packages, unusually large transitive additions, and introduced advisories.
It complements vulnerability scanning rather than making a claim about the current
feature set of other products.

## How It Works

sbom-watch compares two SBOM snapshots — CycloneDX JSON (versions 1.4 through 1.6) or SPDX JSON (2.2/2.3), auto-detected per file and freely mixable — optionally enriches the diff with data from package registries (npm, PyPI, OSV, GitHub), and runs heuristic detectors to flag suspicious changes.

Processing stages: parse both SBOM files, compute the diff, optionally enrich changed components, run detectors, score findings, and issue a decision.

## Quick Start

```bash
pip install -e .

# Compare two SBOMs
sbom-watch diff old-sbom.json new-sbom.json

# Compare and store a result for the dashboard
sbom-watch diff old-sbom.json new-sbom.json --skip-enrichment --store

# Use a policy file and fail the command on REVIEW as well as BLOCK
sbom-watch diff old-sbom.json new-sbom.json --policy policy.yaml --fail-on review

# Cache registry lookups locally (7-day TTL) so repeated runs skip the network
sbom-watch diff old-sbom.json new-sbom.json --cache

# Enrich from the local cache only - no network at all
sbom-watch diff old-sbom.json new-sbom.json --offline

# Ingest and store a SBOM
sbom-watch ingest sbom.json

# Run with two prepared CI artifacts and emit SARIF
sbom-watch ci diff sbom-baseline.json sbom.json --skip-enrichment --format sarif --output sbom-watch.sarif

# Start API + dashboard
sbom-watch serve
```

## Detectors

| Detector | What it flags |
|---|---|
| Typosquatting | New packages with Levenshtein distance ≤ 2 from top-1000 popular packages |
| New Maintainer | Version updates whose enriched maintainer set changed |
| Young Package | Added packages with enriched publication dates less than 30 days old |
| Dependency Confusion | Added packages matching configured internal name prefixes |
| Transitive Burst | Single dependency pulling > N transitive dependencies |
| CVE Introduced | Added/updated packages for which OSV enrichment introduces new CVEs |

## GitLab CI Integration

```yaml
sbom-watch:
  stage: sbom_watch
  image: python:3.12-slim
  script:
    - pip install sbom-watch
    # Provide sbom-baseline.json from the target branch before this command.
    - sbom-watch ci diff sbom-baseline.json sbom.json --skip-enrichment --format sarif --output sbom-watch.sarif
  artifacts:
    # GitLab's `reports: sast:` expects the gl-sast-report schema, not SARIF;
    # publish the SARIF as a plain artifact instead.
    paths:
      - sbom-watch.sarif
  allow_failure: false
```

`ci diff` supports `--format text|json|sarif` (json/sarif print to stdout unless
`--output` is given), `--policy policy.yaml`, and `--fail-on warn|review|block`
to control which decision level fails the job (default: `block`). See
`docs/gitlab-ci-example.yml` for a complete pipeline.

The package contains a polling monitor service module. The `monitor start` command is currently a configuration placeholder rather than a complete deployment workflow.

## Reproducible validation

`experiments/run_experiments.py` runs the full experimental suite offline (no
network). It evaluates six fixed CycloneDX scenarios in two modes: offline, where
the three signal-only detectors fire (typosquatting, transitive burst, dependency
confusion); and with recorded registry/OSV responses injected, where all six
expected detectors fire (new_maintainer, young_package and cve_introduced added).
It also runs a 145-case false-positive corpus (0 false positives), a real-project
апробація on lodash and express SBOM pairs, and measures offline pipeline timings.
Results are written to `experiments/results/`. `experiments/results/e2e_report.json`
records an end-to-end run that stores a typosquatting result and reads it through
the dashboard API.

Risk weights, decision thresholds and detector parameters are configurable via
`policy.yaml` (loaded with `--policy` or `sbom_watch.config.load_policy`).

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check src/ tests/
pyright src/
```

## License

MIT
