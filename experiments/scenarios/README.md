# SBOM-Watch Test Scenarios

Synthetic CycloneDX 1.6 SBOM pairs that model selected supply-chain risk signals. Each scenario contains a `before.json` (baseline) and `after.json` (changed) SBOM. Registry- and advisory-dependent signals require separately recorded metadata before they can be assessed reproducibly.

## Scenarios

### 1. Typosquatting (`scenario_01_typosquatting/`)

**Attack:** The legitimate `requests` package is replaced with a typosquat `requets` (transposed letters).

**Detection signal:** A known package disappears and a similarly-named unknown package appears in its place.

- Ecosystem: PyPI (Python)
- before: 7 components including `requests@2.31.0`
- after: `requests` replaced with `requets@2.31.0`

---

### 2. Maintainer Takeover (`scenario_02_maintainer_takeover/`)

**Modelled change:** `event-stream` is updated from 3.3.4 to 3.3.6 and the new state introduces `flatmap-stream` as a transitive dependency.

**Required signal:** version-specific registry metadata showing a newly added maintainer. This metadata is not included in the offline experiment.

- Ecosystem: npm (Node.js)
- before: `event-stream@3.3.4` with no sub-deps
- after: `event-stream@3.3.6` pulling in `flatmap-stream@0.1.1`

---

### 3. Young Package (`scenario_03_young_package/`)

**Modelled change:** a package named `super-fast-logger@0.1.0` is added.

**Required signal:** recorded registry publication data establishing an age below 30 days. The version number alone is not treated as evidence.

- Ecosystem: npm (Node.js)
- before: 6 components (express, winston, cors, dotenv, morgan, helmet)
- after: adds `super-fast-logger@0.1.0`

---

### 4. Transitive Burst (`scenario_04_transitive_burst/`)

**Modelled change:** adding one direct dependency `mega-framework@1.0.0` introduces 16 reachable dependencies into the new graph.

**Detection signal:** A single new direct dependency that fans out to 15+ transitive packages in one SBOM diff.

- Ecosystem: PyPI (Python)
- before: 6 components (pandas, numpy, sqlalchemy, click, pyyaml, boto3)
- after: adds `mega-framework` with 16 transitive deps (mega-core, mega-utils, mega-http, mega-auth, mega-db, mega-cache, mega-queue, mega-logging, mega-config, mega-events, mega-serializer, mega-validator, mega-crypto, mega-i18n, mega-scheduler, mega-migrations)

---

### 5. Dependency Confusion (`scenario_05_dependency_confusion/`)

**Modelled change:** a package named `@internal-co/auth-utils@1.0.0` appears while the detector is configured with the internal prefix `@internal-co/`.

**Detection signal:** a new dependency name matches configured internal naming rules. The SBOM pair does not establish which registry supplied the package.

- Ecosystem: npm (Node.js)
- before: 7 components (react, react-dom, next, axios, zustand, tailwindcss, zod)
- after: adds `@internal-co/auth-utils@1.0.0` from public npm

---

### 6. CVE Introduction (`scenario_06_cve_introduced/`)

**Modelled change:** the project adds `lodash@4.17.20`.

**Required signal:** a recorded OSV response reporting an advisory for the introduced version. The offline experiment does not make this query.

- Ecosystem: npm (Node.js)
- before: 7 components (express, pg, ioredis, dayjs, pino, joi, helmet)
- after: adds `lodash@4.17.20`

---

## Running Scenarios

Each scenario can be fed into the sbom-watch diff engine:

```bash
# Run a single scenario
sbom-watch diff \
  experiments/scenarios/scenario_01_typosquatting/before.json \
  experiments/scenarios/scenario_01_typosquatting/after.json

# Run all scenarios
for dir in experiments/scenarios/scenario_*/; do
  echo "=== $(basename $dir) ==="
  sbom-watch diff "$dir/before.json" "$dir/after.json"
  echo
done
```

## SBOM Format

All files use CycloneDX 1.6 JSON with:
- `bomFormat`: "CycloneDX"
- `specVersion`: "1.6"
- `serialNumber`: unique URN UUID
- `version`: integer (1 for before, 2 for after)
- `metadata.tools`: generator info
- `metadata.component`: the root application
- `components[]`: array with `type`, `name`, `version`, `purl`, `bom-ref`
- `dependencies[]`: array with `ref` and `dependsOn` for the dependency graph
