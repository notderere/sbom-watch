# sbom-watch

A small command-line tool that compares two SBOM snapshots and flags dependency changes that look like supply-chain risks.

## What it does

- Compares two CycloneDX JSON files and computes what was added, removed, and version-changed.
- Runs six heuristic detectors over the changed components (see below).
- Optionally enriches changed packages with data from npm, PyPI, OSV, and GitHub.
- Scores the findings and produces a single decision: `pass`, `warn`, `review`, or `block`.
- Can emit results as text, JSON, or SARIF, and exposes a small REST API with a minimal dashboard.

It is meant to sit alongside a normal vulnerability scanner, not replace it. The focus here is on *changes between two snapshots* rather than the absolute state of a single SBOM.

This started as the practical part of my bachelor's thesis, so treat it as an early-stage prototype.

## Requirements

- Python 3.12 or newer.

## Installation

```bash
pip install -e .
```

For development (tests, linting, type checking):

```bash
pip install -e ".[dev]"
```

This installs a `sbom-watch` command.

## Usage

### Compare two SBOMs

```bash
sbom-watch diff old-sbom.json new-sbom.json
```

This parses both files, computes the diff, enriches changed components from package
registries, runs the detectors, and prints a decision plus a table of findings. The
process exits with code 1 if the decision is `block`, which is convenient for CI.

Skip all network enrichment (offline mode — only the detectors that work without
registry data will fire):

```bash
sbom-watch diff old-sbom.json new-sbom.json --skip-enrichment
```

Pass internal package prefixes so the dependency-confusion detector knows which names
are supposed to be private:

```bash
sbom-watch diff old-sbom.json new-sbom.json --internal-prefix @mycorp/ --internal-prefix internal-
```

Output JSON instead of a table:

```bash
sbom-watch diff old-sbom.json new-sbom.json --format json
```

Store the report so it shows up in the API and dashboard:

```bash
sbom-watch diff old-sbom.json new-sbom.json --store
```

`diff` options: `--skip-enrichment`, `--internal-prefix` (repeatable), `--format text|json`, `--store`.

### Ingest a single SBOM

Parse a SBOM and store its metadata for later retrieval through the API:

```bash
sbom-watch ingest sbom.json
```

### CI mode

There is a dedicated `ci diff` command for pipeline use. It reads GitLab CI
environment variables, runs the diff, and can write a SARIF report:

```bash
sbom-watch ci diff sbom-baseline.json sbom.json --skip-enrichment --format sarif --output sbom-watch.sarif
```

`ci diff` options: `--skip-enrichment`, `--format text|json|sarif`, `--output <path>`.
The command exits with a non-zero code when the decision blocks the pipeline.

A minimal GitLab job looks like this (provide `sbom-baseline.json` from the target
branch yourself before the step runs):

```yaml
sbom-watch:
  stage: test
  image: python:3.12-slim
  script:
    - pip install sbom-watch
    - sbom-watch ci diff sbom-baseline.json sbom.json --skip-enrichment --format sarif --output sbom-watch.sarif
  artifacts:
    reports:
      sast: sbom-watch.sarif
```

### API and dashboard

Start the FastAPI server with a small HTML dashboard:

```bash
sbom-watch serve
```

By default it binds to `127.0.0.1:8000`; use `--host` and `--port` to change that.
Reports created with `sbom-watch diff --store` show up here.

REST endpoints:

- `GET /` — dashboard page.
- `GET /api/sboms` — recently ingested SBOMs (`?limit=`).
- `GET /api/diffs` — recent diff reports (`?limit=`).
- `GET /api/findings` — findings, optionally filtered with `?diff_id=` (`?limit=`).

### Monitoring

There is a `monitor start` subcommand, but it is currently only a placeholder that
points at project configuration. Continuous monitoring is not a finished feature yet.

## Detectors

| Detector | What it flags |
|---|---|
| Typosquatting | New packages within a small Levenshtein distance of a popular package name |
| Dependency confusion | New packages matching configured internal name prefixes/patterns |
| New maintainer | Version updates where the enriched maintainer set changed |
| Young package | New packages published less than ~30 days ago |
| Transitive burst | A single direct dependency pulling in an unusually large number of transitives |
| CVE introduced | Added/updated packages that OSV reports new advisories for |

Typosquatting, dependency confusion, and transitive burst work offline. New maintainer,
young package, and CVE introduced need registry/OSV data, so they only fire when
enrichment runs (i.e. not with `--skip-enrichment`).

## Configuration

Scoring weights, decision thresholds, and detector parameters live in a `policy.yaml`
file. Every key is optional and falls back to a built-in default; unknown keys are
rejected so typos fail fast. A documented `policy.yaml` with all defaults ships in the
repository root. It is loaded in code via `sbom_watch.config.load_policy("policy.yaml")`.

The main fields:

```yaml
# Severity weights used when scoring findings.
severity_weights:
  critical: 10.0
  high: 7.0
  medium: 4.0
  low: 2.0
  info: 0.5

# Per-detector weights (prior confidence that a hit is a true positive).
detector_weights:
  typosquatting: 1.5
  dependency_confusion: 1.5
  new_maintainer: 1.3
  cve_introduced: 1.2
  young_package: 1.0
  transitive_burst: 0.8

# Decision thresholds on the aggregate score.
block_threshold: 15.0
review_threshold: 8.0
warn_threshold: 3.0
diminishing_coefficient: 0.3   # later findings count for less

# Dependency-confusion: names matching these are flagged.
internal_prefixes: []
internal_patterns: []

# Detector parameters.
typosquatting_max_distance: 2
young_max_age_days: 30
transitive_threshold: 10
maintainer_downloads_threshold: 10000
```

## Running the tests

```bash
pytest
```

With coverage:

```bash
pytest --cov
```

Lint and type-check:

```bash
ruff check src tests
pyright src
```

## Limitations

- Only CycloneDX JSON input is supported (versions 1.4 through 1.6). SPDX is not implemented.
- Three of the six detectors depend on live registry/OSV data, so they do nothing in offline mode.
- The stored reports use a local SQLite database; monitoring state is in-memory and the `monitor start` command is just a placeholder.
- The detectors are heuristics, not guarantees. Expect to tune `policy.yaml` for your project.

## License

MIT.
