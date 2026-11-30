# Third-party notices and attribution

This source publication does not relicense its dependencies or the project as a whole. Dependency installation/distribution must retain each package's own copyright/license notices. The table is a direct-component guide, not a complete transitive SBOM or legal opinion; verify exact resolved versions in lockfiles/package metadata.

| Component | Upstream license family / terms |
|---|---|
| React, React Router, Vite, Axios, Recharts | MIT (retain respective package notices) |
| TypeScript | Apache-2.0 |
| Lucide icons | ISC |
| FastAPI, Pydantic, SQLAlchemy, Alembic, HTTPX, pytest | MIT |
| Uvicorn | BSD-3-Clause |
| NumPy, SciPy, pandas, scikit-learn | BSD-3-Clause |
| joblib | BSD-3-Clause |
| SHAP | MIT |
| XGBoost (historical training dependency) | Apache-2.0 |
| python-jose | MIT |
| argon2-cffi | MIT |
| asyncpg | Apache-2.0 |
| psycopg2 | LGPL with its upstream exceptions; review binary package/bundled library terms |
| PostgreSQL | PostgreSQL License |
| Nginx | BSD-2-Clause |
| SQLite | Public-domain dedication; platform/package terms may additionally apply |
| Docker images and their OS packages | Multiple upstream licenses; inspect image/package notices before redistribution |

No third-party font binaries or node_modules are included. The interface uses available local font stacks. Installed dependencies are obtained through their package managers rather than vendored here.

## Selected dataset

**Superviz26-SQL: Cross-domain SQL Attack Detection Dataset**, Grégor Quétel, Pierre-François Gimenez, Laurent Pautet and Thomas Robert (2026), [DOI 10.5281/zenodo.19627322](https://doi.org/10.5281/zenodo.19627322). Archived publisher API metadata identifies [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); an accompanying narrative mentions MIT. This project follows the explicit archived API license, retains attribution and documents modifications. No endorsement by the dataset authors is implied.

Modifications recorded for the selected qualification: invalid/oversized row removal, canonical deduplication, conflicting-label exclusion, deterministic template/class-capped sampling and a derived supervised family-disjoint split. Publisher labels are retained. This is not the publisher's benign-only unsupervised protocol. Dataset bytes are not included.

Historical Mendeley, CSIC and Superviz25 candidates are not bundled or licensed by this repository notice. Their separate provenance/terms require review before acquisition or redistribution. Selected model weights are also excluded; a model's training-source license does not automatically settle all rights in a serialized export.

## Authored and experimental fixtures

The small `ml/evaluation/corpus/security_cases.jsonl` file is an authored synthetic regression fixture, not a redistribution of the downloaded training corpus and not a reusable account credential list. The replacement trainer retains its pre-existing CC0 notice for its generated-fixture branch; that branch was not selected for current model fitting. The older OWASP CRS trial is not bundled; its Apache-2.0 LICENSE/NOTICE remain with the private original material. No CRS source is claimed as original SQLShield code.
