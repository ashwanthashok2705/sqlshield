<div align="center">

<img src="frontend/public/sqlshield.svg" alt="SQLShield shield logo" width="76">

# SQLShield — Intelligent SQL Injection Detection and Prevention

**Inspect the input. Understand the evidence. Guard the operation.**

An explainable security workspace combining calibrated machine learning, deterministic signatures and an explicit application gateway.

![React](https://img.shields.io/badge/React-18-149ECA?logo=react&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Python%203.12-009688?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-F7931E?logo=scikitlearn&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

[Screenshots](#application-tour) · [Architecture](#architecture) · [Setup](#installation-and-usage) · [Results](#verified-evaluation) · [Learning guide](docs/SQLSHIELD_COMPLETE_LEARNING_GUIDE.md)

</div>

> **Academic project scope: COMPLETE · Academic demonstration: READY in the verified environment**  
> **Production deployment: NO-GO · General clean-host provisioning: UNVERIFIED**
>
> The qualified replacement's held-out false-positive rate is **20.28%**. SQLShield supplements parameterized SQL, validation and least-privilege access. It does not replace them or claim production WAF coverage.

## Contents

- [The problem and objectives](#the-problem-and-objectives)
- [Application tour](#application-tour)
- [Implemented features](#implemented-features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Machine learning and decisions](#machine-learning-and-decisions)
- [Role-based access](#role-based-access)
- [Installation and usage](#installation-and-usage)
- [Repository map](#repository-map)
- [API overview](#api-overview)
- [Security mechanisms](#security-mechanisms)
- [Verified evaluation](#verified-evaluation)
- [Verification evidence](#verification-evidence)
- [Limitations and future improvements](#limitations-and-future-improvements)
- [Data, artifacts and licensing](#data-artifacts-and-licensing)
- [Author](#author)

## The problem and objectives

SQL injection occurs when untrusted data changes a database command's intended structure. Signature matching alone has coverage gaps, while learned classification can misclassify legitimate inputs and needs an interpretable operating policy.

SQLShield brings these concerns into one controlled demonstration:

1. Inspect authorized SQL samples or input parameters without executing them.
2. Combine learned patterns with explicit signature evidence and explain decisions.
3. Enforce policy at an application-owned database callback rather than only return a verdict.
4. Retain minimized history and audit evidence, with role-aware investigation tools.
5. Measure model quality and operational behavior honestly, including false positives and missed attacks.

## Application tour

These are actual browser captures from the isolated synthetic UAT environment. They were reviewed for visible credentials, tokens and production information before inclusion. Account names and `example.com` addresses are synthetic. Several detailed captures predate the final header simplification; the overview/mobile captures show the refined header. A displayed environment label is configuration metadata, not production deployment approval.

### Login and security overview

![SQLShield login](docs/screenshots/login-desktop.png)
![Refined overview dashboard](docs/screenshots/refined-header-independent-scroll-desktop.png)

### Detection and explanations

![Detection Playground with actual result](docs/screenshots/detection-playground-desktop.png)
![SHAP margin attribution](docs/screenshots/shap-explainability-desktop.png)

<details>
<summary><strong>Operations Monitoring, Threat History and User Management</strong></summary>

![Windowed operations monitoring](docs/screenshots/operations-monitoring-desktop.png)
![Persisted threat history](docs/screenshots/threat-history-desktop.png)
![Synthetic account administration](docs/screenshots/user-management-desktop.png)

</details>

<details>
<summary><strong>Protected gateway and mobile workspace</strong></summary>

The gateway capture shows a denied operation with `executed: false` and `sql_delta: 0`, rather than merely a detector's BLOCK recommendation.

![Actual protected gateway denial](docs/screenshots/gateway-deny-desktop.png)
<img src="docs/screenshots/refined-mobile-header-mobile.png" alt="Responsive SQLShield workspace" width="390">

</details>

## Implemented features

| Capability | What is implemented |
|---|---|
| Hybrid inspection | Calibrated Linear SVM plus 15 rules across nine categories; single and ordered batch APIs |
| Statistical features | Word/character TF-IDF and 52 engineered structural features, 15,052 total supervised features |
| Anomaly observation | Benign-trained Isolation Forest, 52 features, **zero enforcement weight** |
| Explainability | SHAP positive/negative contributions to the uncalibrated ensemble linear margin; calibrated probability shown separately |
| Risk and policy | Maximum-signal fusion with bounded bonuses; ALLOW, MONITOR, REVIEW, BLOCK; selected critical-rule overrides |
| Prevention SDK | Validated detector response, request/task/input-bound single-use execution context, deadlines and optional required audit ACK |
| Identity and RBAC | Argon 2id, JWT access, rotating hashed refresh tokens and five implemented roles |
| Persistence | PostgreSQL identities, redacted detection history and security/gateway audit |
| Investigation | Dashboard, Threat History/detail, Rule Catalog, Model Architecture and Security Audit Trail |
| Operations | Bounded process-window metrics, separate decision/execution measurements, coverage warnings and local alerts |
| Interface | White cards, navy sidebar, indigo accents, responsive navigation and independent header/sidebar/content layout |

Profile Settings supports own profile/password changes. It is not a generic security-policy editor. Tables for model registry, policies and durable attack alerts do not imply complete administration flows for those features. See the [learning guide](docs/SQLSHIELD_COMPLETE_LEARNING_GUIDE.md) for the exact boundaries.

## Architecture

### Overall application

```mermaid
flowchart LR
    UI[React browser workspace] --> N[Nginx static server / API proxy]
    N --> API[FastAPI]
    API --> AUTH[Identity and RBAC]
    API --> DS[DetectionService]
    DS --> ENG[SVM / rules / hybrid / IF / SHAP]
    API --> PG[(PostgreSQL platform persistence)]
    APP[Controlled protected application] --> SDK[SQLShield gateway SDK]
    SDK -->|server-side authenticated inspection| API
    SDK -->|permitted scoped callback| SQ[(Separate SQLite demonstration database)]
    SDK --> EVENTS[Gateway events]
    EVENTS -. optional authenticated operator delivery .-> API
```

PostgreSQL stores platform identities, history and audit. The controlled catalog application's SQLite products/execution witness are a **separate database**. The SDK does not automatically intercept arbitrary database calls. The verified host additionally uses a loopback relay at port 18012; that retained fixture is not a general installer.

### Detection workflow

```mermaid
flowchart TD
    I[Authorized text and optional DBMS] --> V[Validate identity / input / capacity]
    V --> R{Required detector ready?}
    R -->|No| ERR[503 unavailable]
    R -->|Yes| D[Bounded synchronous analysis worker]
    D --> S[Compute component signals and evidence]
    S --> P[Risk and policy]
    P --> O[Structured response]
    P --> T[Process telemetry]
    P --> H[Best-effort minimized history]
```

### Hybrid pipeline

```mermaid
flowchart LR
    Q[Raw input] --> NM[Bounded decoding / normalization]
    NM --> TF[Word and character TF-IDF + structural features]
    TF --> SVM[Calibrated Linear SVM probability]
    Q --> RULES[Deterministic rule views and matches]
    Q --> IF[Isolation Forest observation]
    SVM --> F[Maximum signal + synergy + diversity]
    RULES --> F
    F --> POLICY[Thresholds / critical overrides]
    POLICY --> RESULT[ALLOW / MONITOR / REVIEW / BLOCK]
    TF --> SHAP[On-demand SHAP linear-margin explanation]
    IF -. zero scoring weight .-> RESULT
```

### Protected operation boundary

```mermaid
flowchart TD
    A[Application-authenticated search] --> D[Detector client]
    D --> V[Strict response and correlation validation]
    V --> P{Healthy ALLOW or MONITOR?}
    P -->|No| DENY[No protected callback]
    P -->|Yes| AU{Required audit acknowledged if configured?}
    AU -->|No| DENY
    AU -->|Yes| G[Issue request/task/input-bound context]
    G --> C[Check TTL and consume once]
    C --> SQL[Execute parameterized callback]
    SQL --> E[Record actual operation outcome]
```

REVIEW is held and BLOCK is denied. Transport errors, malformed/degraded detector responses, audit refusal and invalid/replayed contexts never become permission. Once an operation has begun, cancellation can leave execution unknown; a gateway is not a distributed rollback mechanism.

## Technology stack

| Layer | Technologies |
|---|---|
| Frontend | React 18, TypeScript 5, Vite, React Router, Axios, Lucide, Recharts |
| Backend | Python 3.12, FastAPI, Pydantic, Uvicorn |
| ML / explanations | scikit-learn, NumPy, SciPy sparse matrices, pandas, joblib, SHAP; XGBoost retained as a historical candidate |
| Data | PostgreSQL 16, SQLAlchemy 2, asyncpg/psycopg 2, Alembic; SQLite only for controlled demo operations |
| Security | Argon 2id, signed JWTs, hashed rotating refresh tokens, server-side service credentials, role checks |
| Runtime | Docker, Docker Compose, Nginx; separate identity-guarded retained UAT |
| Verification | pytest, pytest-asyncio, Vitest, React Testing Library, TypeScript and native Chrome/CDP evidence |

Frontend dependencies are locked by `package-lock.json`. Backend requirements mix exact pins and version ranges; they are **not** an exact reproduction of the qualified ML environment. Approved model acquisition must also verify the manifest's dependency versions.

## Machine learning and decisions

### Selected replacement, not historical exports

The verified replacement uses **Superviz 26-SQL**, DOI [10.5281/zenodo.19627322](https://doi.org/10.5281/zenodo.19627322), with source/checksum and license records. From 1.1 million source rows, deterministic capped sampling, invalid/conflicting-label exclusion and canonical deduplication retained **8,743** labeled queries across 46 publisher templates.

Connected template/fingerprint families remain in a single partition. Actual train/validation/test counts are **6,295 / 699 / 1,749**, seed **16523**, with zero recorded group/duplicate leakage. The group splitter's nominal 70/15/15 proportions do not imply exact row proportions. No generated benign fixtures are included in the selected corpus.

- **Preprocessing:** bounded URL/printable-hex decoding and whitespace normalization while retaining SQL structure and raw obfuscation flags.
- **TF-IDF:** word n-grams 1–2 (5,000 columns), character n-grams 3–5 (10,000), train-only vocabulary/IDF fitting.
- **Engineered features:** 52 counts, ratios, entropy, SQL-keyword, delimiter, balance and encoding indicators.
- **SVM:** balanced C=1 LinearSVC with squared hinge loss; training-only three-fold grouped sigmoid calibration. Malicious class threshold **0.21**, fixed before held-out replacement evaluation.
- **Isolation Forest:** 100 trees, contamination .05, trained only on benign training features. Anomaly is not synonymous with injection; weight remains **0.0**.
- **SHAP:** exact additive attribution of the average uncalibrated linear margin, using a selected **150-row training background**. Top-feature charts do not directly sum probability percentage points.

### Exact risk policy

Let `M=100×p`, where p is calibrated malicious probability; let `C=min(15×max(distinct_categories−1,0),30)`. Rule score is the highest-severity base multiplied by its strongest confidence, plus C, capped at 100. Severity bases are critical 100/high 80/medium 50/low 25/info 10.

```text
R = min(100, severity_base * confidence_at_highest_severity + C)
R = 0 when no rule matches
score = clip(max(M,R) + min(15,0.15*min(M,R)) + 0.15*C, 0,100)
```

Normal policy: <20 ALLOW (or MONITOR if minor rule evidence exists); 20–<40 MONITOR; 40–<70 REVIEW; ≥70 BLOCK. Selected critical signatures at confidence≥.90 can override to BLOCK. Risk labels use separate boundaries 20/50/75. Retained .45/.40 weight fields are not multiplied into the current normal scorer; neither historical ORM defaults nor older weighted-average prose supersede executable code.

## Role-based access

UI navigation mirrors `backend/app/core/rbac.py`; the backend is authoritative. All roles can view their own profile, the dashboard and model/rule information.

| Capability | Administrator | SOC analyst | ML engineer | Developer | Viewer |
|---|:---:|:---:|:---:|:---:|:---:|
| Submit single/batch detection | ✓ | ✓ | ✓ | ✓ | — |
| View all detection history | ✓ | ✓ | ✓ | — | ✓ |
| View own submissions | ✓ | ✓ | ✓ | ✓ | Read-all |
| SHAP explanation | ✓ | ✓ | ✓ | — | — |
| Monitoring / security audit | ✓ | ✓ | — | — | — |
| Delete detection records | ✓ | — | — | — | — |
| Manage users / roles / active state | ✓ | — | — | — | — |
| Ingest gateway events / configure monitoring alerts | ✓ | — | — | — | — |

Display names are **Security Administrator**, **SOC Analyst**, **ML / Detection Engineer**, **Application Developer**, **Audit / Read-Only Viewer**. The viewer label does not grant `audit:view`. Developers see only their own persisted detections. An ML engineer role does not provide a dashboard training endpoint. Public safe `/rules` and `/models` APIs differ from authenticated SPA routes; service credentials authorize detection only.

## Installation and usage

### Prerequisites and clone

Use a **fresh disposable development checkout**, Python 3.12, Node 20/npm and Docker Compose v 2 with a Linux engine. Model dependencies must match the approved package. Do not run setup against the author's retained environment or existing resources with the same container names.

```sh
git clone https://github.com/ashwanthashok2705/sqlshield.git
cd sqlshield
cp .env.example .env
```

Windows PowerShell: `Copy-Item .env.example .env`. Do not overwrite an existing private environment file.

### Private configuration

The example contains placeholders, not usable credentials. Generate **independent** random signing/IP/database/admin secrets locally, for example:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Run separately for each secret and save privately in the untracked `.env`; do not paste values into issues, screenshots or commits. Set `SECRET_KEY`, `IP_HASH_SECRET`, `POSTGRES_PASSWORD`, and, only if intentionally bootstrapping a new disposable database, `DEFAULT_ADMIN_PASSWORD` and `BOOTSTRAP_ADMIN=true`. Use distinct nondefault values meeting source validation. Disable bootstrap after initial provisioning. Existing operator-assigned credentials are delivered privately; **no reusable account passwords are published**.

The committed configuration example/defaults have publication-only sanitation. Runtime source on the author's machine is preserved separately; it is not permission to reuse historical defaults. Read publication notes (private/historical reference not distributed).

### Model acquisition is required

**The Git checkout intentionally includes no datasets, model pickles/joblib files, NPZ/NPY arrays or private retained-runtime state.** A successful clone/build is not evidence of detector readiness.

Obtain the **approved hash/version-pinned replacement package** through an authorized maintainer handoff. Verify manifest and file hashes **before** deserialization, and match dependency versions. Place the approved contents in:

```text
ml/artifacts/models/champion_model.joblib
ml/artifacts/models/champion_model_metadata.json
ml/artifacts/preprocessing/fitted_pipeline.joblib
ml/artifacts/preprocessing/feature_extractor.joblib
ml/artifacts/preprocessing/feature_metadata.json
ml/artifacts/anomaly/isolation_forest_model.joblib
ml/artifacts/anomaly/isolation_forest_metadata.json
ml/artifacts/explainability/background_sample.npz
ml/artifacts/replacement_manifest.json
```

The public [artifact guide](docs/MODEL_ARTIFACTS.md), [selected manifest](ml/reproducibility/selected/replacement_manifest.json) and offline source preparation/training scripts describe the recorded protocol. The scripts require explicitly acquired source data and a controlled reviewed environment; they are not a one-command clean-host installer. They are supplied for reproducibility study, **not executed by installation**. Do not load unknown original exports or retrain merely to launch the website.

### Docker launch — documented recipe, not a verified clean-host installer

Only after secrets, artifact trust and compatible dependencies have been reviewed in a fresh environment:

```sh
docker compose config --quiet
docker compose up --build -d
```

The checked-in conventional topology uses frontend `http://localhost:3001/login` and backend `http://localhost:8001/api/v1/health` / `/ready`. Database stays on its internal network. Root Compose has fixed container names, production-mode validation, startup migrations and ordinary host port bindings: review before use. It does not provision the retained port 18012 relay/gateway or prove production suitability. Application account bootstrap is explicit. Without approved models `/ready` should not be advertised as passing.

**General clean-host provisioning remains UNVERIFIED.** No installation commands above were run during repository publication. Default Docker startup does not implement the retained UAT's additional hash-guarded loader; maintainers must establish artifact trust before using its normal joblib-loading path.

### Verified demonstration environment

The existing isolated environment uses:

- Application: `http://127.0.0.1:18012/login`
- Protected catalog: `http://127.0.0.1:18012/gateway/`

These are host-local URLs, not a public deployment. The retained gateway, accounts, bridge and relay depend on private local state intentionally absent from GitHub. Do not run default Compose to repair that fixture.

Demonstration sequence: sign in with privately assigned synthetic credentials → Dashboard → single/batch detection → SHAP → Threat History/Audit → protected Notebook search and an authorized attack-shaped sample → Monitoring. Show the gateway's actual execution witness; a detector verdict alone is not prevention proof. Use authorized synthetic data only.

## Repository map

```text
backend/                 FastAPI, dependencies, schemas, repositories, ORM, migrations, tests
frontend/                React source, shared layout, services, component tests and Nginx
sqlshield_gateway/       Validated detector client, policy, scoped execution and telemetry
demo/protected_app/      Controlled parameterized catalog integration
examples/                Embeddable FastAPI gateway factory
ml/src/                  Preprocessing, supervised training, rules, fusion, anomaly and SHAP
ml/evaluation/           Artifact-free evaluation/provenance tools and authored fixtures
ml/reproducibility/      Reviewed replacement protocol, manifest and aggregate results
gateway_tests/           SDK contract/enforcement/resource-safety tests
evaluation_tests/        Artifact-free metric/data/provenance tests
performance/             Bounded benchmark source; local outputs excluded
docs/                    Public completion summaries, learning guide and reviewed screenshots
docker-compose.yml       Conventional local topology; not retained UAT provisioning
```

Private `scratch/`, real `.env`, local datasets/exports, notebooks with outputs, dumps, caches and runtime receipts are excluded. Public summaries explicitly distinguish private original evidence from independently rerun claims.

## API overview

| API (prefix `/api/v1`) | Purpose |
|---|---|
| GET `/health`, `/ready` | Liveness/DB status and required detector readiness |
| POST `/auth/login`, `/auth/refresh`, `/auth/logout`; GET `/auth/me` | Identity/session lifecycle |
| POST `/detect`, `/detect/batch` | Single/ordered batch inspection; max 8192 characters and 100 items |
| POST `/explain` | Authorized on-demand margin explanation |
| GET `/rules`, `/models` | Non-sensitive catalog metadata |
| GET `/history`, GET/DELETE `/history/{id}` | Scoped persisted history/detail and administrator deletion |
| GET/POST `/users`; GET/PATCH `/users/{id}` | Account administration / own profile |
| PATCH `/users/{id}/roles`, `/users/{id}/status` | Administrator role and active-state changes |
| GET `/audit-logs` | Authorized audit with pagination/action filter |
| GET `/monitoring/summary` | Windowed process metrics and coverage |
| POST `/monitoring/gateway-events`; PUT `/monitoring/alerts/rules` | Administrator telemetry ingestion/local alert configuration |

JSON inspection input: `{"query":"SELECT 1","dbms":"POSTGRESQL"}`. Output separates SVM probability/class, rule matches, anomaly observation, hybrid risk/decision, evidence and latency. Protected `/gateway/search` belongs to the separate UAT application. Full semantics are in the [learning guide](docs/SQLSHIELD_COMPLETE_LEARNING_GUIDE.md).

## Security mechanisms

- Salted Argon 2id password hashing; JWT validation with database role/activity checks.
- Hash-only refresh storage, row-locked single-use rotation/reuse detection and incident cutoff support.
- Access tokens in SPA memory; refresh in sessionStorage with an acknowledged same-origin XSS risk.
- Strict service identity scope, bounded input/response parsing, analysis budgets, rate limits and safe failure logs.
- Raw-payload storage disabled by default; stripped-input SHA-256 fingerprints and HMACed detection IPs. Ordinary audit IP is a separate field, not universally HMACed.
- Fail-closed SDK response validation, optional required-audit acknowledgement, scoped TTL-bound single-use grants and parameterized demo SQL.
- Explicit missing/stale telemetry states. Optional delivery is not evidence that no requests occurred.

Logout clears local credentials and revokes refresh; it does not guarantee immediate invalidation of every issued access JWT. Audit APIs are append-oriented, not a cryptographic tamper-proof ledger. No certification is claimed.

## Verified evaluation

Selected replacement test: **1,749 queries**, 789 benign /960 attack; fixed supervised threshold .21. Hybrid evaluation counts REVIEW/BLOCK as deny and ALLOW/MONITOR as permit.

| Metric | SVM | Hybrid deny policy | IF vs attack labels (exploratory) |
|---|---:|---:|---:|
| Accuracy |90.62%|90.39%|79.59%|
| Precision |85.66%|85.61%|76.99%|
| Recall |99.58%|99.17%|89.58%|
| F 1 |.9210|.9189|.8281|
| ROC AUC |.9840|.9946|.9391|
| TN / FP / FN / TP |629 /160 /4 /956|629 /160 /8 /952|532 /257 /100 /860|
| False-positive rate |**20.28%**|**20.28%**|32.57%|

Eight attack-labeled held-out inputs were permitted: two ALLOW, six MONITOR. Earlier low-FPR targets are **not met or waived**. IF is observation-only, not an enforcement classifier. Publisher-generated labels, capped sampling and non-production distribution limit generalization.

Eight held-out SHAP examples preserved predictions and full-margin additivity (maximum delta 3.55e-15). A vectorized 1,749-query run took 1.475s in its fixture; that is not HTTP concurrency capacity or an SLA. Numeric repeat fitting reproduced results, but incidental pickle bytes differed; full bit-identical export reproduction is not claimed.

See [aggregate held-out receipt](ml/reproducibility/selected/runtime_heldout_evaluation.json). Historical near-perfect metrics and static model-page dataset labels do not supersede this replacement evaluation.

## Verification evidence

Existing acceptance evidence records 96 trusted-runtime assertions, four gateway decisions, independent denied-operation witness checks, session/RBAC, persistence and recovery. Owner browser UAT was completed 25 November 2026. Subsequent UI review recorded real desktop/mobile rendering, strict TypeScript/build and affected frontend cases; final header/scroll checks recorded five targeted tests and native Chrome wheel/touch/collapse checks without console errors. These overlapping campaigns are not added into a fabricated total.

Publication performs source/content/size/link and staged-secret review, not a repeat regression campaign. The supplied GitHub workflow defines artifact-free Python and mocked frontend checks; its presence is **not a claim that a GitHub Actions run has passed**. Legacy integration/model tests need their explicitly authorized isolated dependencies. Read [testing](TESTING.md) and [public acceptance summaries](docs/PHASE_16_5_FINAL_VERIFICATION.md).

## Limitations and future improvements

**Academic completion is not deployment approval.** Production stays **NO-GO** because of 20.28% FPR, permitted attack cases and documented security/operational blockers. The accepted environment is not a general clean-host provisioning pipeline.

Known production concerns include historical unsafe defaults, privileged database access, transport/exposure choices and uncompleted privileged-operator/consumer/incident/rollout/recovery qualification. Publication sanitation does not remediate a deployed system. Monitoring is bounded/process-local; optional bridge/source buffers are not a no-loss queue. The retained UAT database/model/UI state uses tmpfs. Some model-page descriptive labels are historical. Policy/registry/alert schema does not imply full product flows or arbitrary report export.

Potential future improvements—not new mandatory phases or claims of implemented features—include reducing false positives on independently reviewed domain data, artifact distribution with reproducible locked environments, clean-host provisioning, production secret/role/TLS qualification, durable telemetry delivery and carefully scoped UI metadata cleanup. No automatic retraining, universal SQL interception or all-dialect guarantee is promised.

## Data, artifacts and licensing

Raw/processed datasets and all serialized models are excluded from this initial publication, including the approved replacement. The verified publisher source is CC BY 4.0 with attribution; historical Mendeley/CSIC/Superviz 25 candidates have distinct terms/provenance and are not redistributable merely because files exist locally. See [dataset attribution and artifact decisions](docs/MODEL_ARTIFACTS.md).

No LFS storage, paid service or release binary distribution is configured. GitHub warns for files over 50MiB and blocks regular Git files over 100MiB; this repository is kept far below those limits. [GitHub file-size policy](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github).

**No project-wide open-source license has been assigned.** Public visibility alone is not a license grant. Existing third-party terms remain applicable; see [license status](LICENSE_STATUS.md) and [third-party notices](THIRD_PARTY_NOTICES.md). Contact the author for licensing permission beyond rights explicitly granted by applicable licenses.

## Author

**Ashwanth Ashok** · [GitHub: ashwanthashok 2705](https://github.com/ashwanthashok2705)

Academic cybersecurity and machine-learning project. Use only against inputs and applications you are authorized to inspect.
