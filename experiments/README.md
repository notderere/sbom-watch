# Experimental Validation

All experiments are reproducible and run offline. The three enrichment-dependent
detectors are exercised with *recorded* registry/OSV responses
(`recorded.py`) injected into the pipeline, so no network access is required.

## Scenarios

Six synthetic input pairs exercise the sbom-watch detectors:

| # | Scenario | Attack Type | Detection Method |
|---|----------|-------------|-----------------|
| 1 | Typosquatting | `requets` replaces `requests` | Levenshtein distance to popular packages |
| 2 | Maintainer Takeover | `event-stream` 3.3.4 to 3.3.6 | Maintainer set comparison (recorded enrichment) |
| 3 | Young Package | `super-fast-logger@0.1.0` added | Package age < 30 days (recorded enrichment) |
| 4 | Transitive Burst | `mega-framework` pulls 16 deps | Transitive dependency count threshold |
| 5 | Dependency Confusion | `@internal-co/auth-utils` added | Internal prefix matching |
| 6 | CVE Introduction | `lodash@4.17.20` added | OSV advisory lookup (recorded enrichment) |

## Running

```bash
cd sbom-watch
PYTHONPATH=src:experiments python experiments/run_experiments.py
```

This produces `results/table_4_1_detection_results.csv`,
`results/table_4_2_false_positive_rate.csv`,
`results/table_4_4_real_projects.csv` and `results/timings.csv`.

## Results

### Detection (offline + recorded-enrichment)

| Scenario | Offline score | Offline decision | Enriched score | Enriched decision | Expected detector |
|----------|---------------|------------------|----------------|-------------------|-------------------|
| Typosquatting | 15.0 | BLOCK | 15.0 | BLOCK | typosquatting |
| Maintainer Takeover | 0.0 | PASS | 9.1 | REVIEW | new_maintainer |
| Young Package | 0.0 | PASS | 3.33 | WARN | young_package |
| Transitive Burst | 3.2 | WARN | 3.2 | WARN | transitive_burst |
| Dependency Confusion | 15.0 | BLOCK | 15.0 | BLOCK | dependency_confusion |
| CVE Introduction | 0.0 | PASS | 8.4 | REVIEW | cve_introduced |

Offline, the three signal-only detectors (typosquatting, transitive_burst,
dependency_confusion) fire (3/3). With recorded enrichment all six expected
detectors fire (6/6). The three enrichment-dependent scenarios score 0.0 offline
because their signal is not present in the SBOM alone.

### False-positive corpus

Each detector is run against legitimate inputs that must not produce findings:

| Detector | Legitimate cases | False positives | FPR |
|----------|------------------|-----------------|-----|
| typosquatting | 50 | 0 | 0.00% |
| new_maintainer | 20 | 0 | 0.00% |
| young_package | 15 | 0 | 0.00% |
| dependency_confusion | 30 | 0 | 0.00% |
| transitive_burst | 10 | 0 | 0.00% |
| cve_introduced | 20 | 0 | 0.00% |
| **TOTAL** | **145** | **0** | **0.00%** |

In addition, running each scenario's baseline SBOM against itself (the
unchanged-input control) produces no findings.

### Real-project апробація

Reproducible SBOM pairs in `real_projects/` with recorded OSV advisories:

| Case | Score | Decision |
|------|-------|----------|
| lodash 4.17.20 → 4.17.21 (CVE fix) | 0.0 | PASS |
| lodash 4.17.21 → 4.17.20 (downgrade) | 8.4 | REVIEW |
| express 4.18.2 → 4.19.2 (clean update) | 0.0 | PASS |

The downgrade re-introduces CVE-2021-23337 (CVSS 7.2), which `cve_introduced`
flags; the legitimate upgrade and clean update produce no findings.

### Timings (offline, mean of 20 runs)

Measured with `time.perf_counter` on the 23-component transitive-burst scenario:
parsing two SBOMs ≈ 0.15 ms, diff ≈ 0.007 ms, full offline analysis ≈ 1 ms. The
whole six-scenario suite runs in well under one second.

## End-to-end evidence

`results/e2e_report.json` records a separate run of scenario 01 through
`sbom-watch diff --store`, the SQLite-backed API and the browser dashboard.
`results/e2e_dashboard.png` is the dashboard capture from that run.

## Reproduction

Each scenario directory contains `before.json` and `after.json` (CycloneDX 1.6).
Enrichment for scenarios 2/3/6 and the real-project cases is supplied from the
recorded fixtures in `recorded.py` / `run_experiments.py`; no network is used.
