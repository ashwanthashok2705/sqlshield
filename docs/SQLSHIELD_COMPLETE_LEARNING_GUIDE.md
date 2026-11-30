# Public-edition note

This is the educational guide with private-evidence links omitted or redirected to reviewed public aggregates. Full local reports and private `scratch/` execution paths mentioned in the technical narrative remain local; those paths are not a public installer. Current metrics and limitations are unchanged.

# SQLShield Complete Technical Learning Guide

Prepared: 30 November 2026 (Asia/Calcutta). Audience: students with basic programming knowledge who are learning machine learning and application security.

This guide explains the inspected implementation. It is based on source code, the original PRD/plan, selected replacement-model manifests, held-out evaluation receipts, completion reports and a small read-only runtime snapshot. No model was loaded locally, retrained or re-evaluated; no accounts, application source or configurations were changed. Passwords, tokens, service keys and connection strings are excluded.

## Reading path and authoritative evidence

Read sections 1–7 for the application, 8–15 for detection/ML, 16–27 for engineering, and 28–30 for evaluation and viva preparation. Paths are relative to the repository root. Links from this document use `../` to reach source.

Use this evidence order:

1. Executable source establishes what functions do.
2. The selected replacement manifest and held-out runtime evaluation establish which model and results were qualified.
3. The latest closure sections of [Phase 16.5 verification](PHASE_16_5_FINAL_VERIFICATION.md), [Phase 17 completion](PHASE_17_COMPLETION.md) and [final product review](FINAL_PRODUCT_REVIEW.md) establish accepted scope and limitations.
4. Older phase reports and `plan.md` explain history. Their metrics, pending checkboxes and proposed features are not automatically current facts.

The selected UAT package is `scratch/ml_acceptance/trusted_replacement_superviz26_verified/`, identified by `replacement_manifest.json`. Original files under `ml/artifacts/` were preserved; they were not established as the selected trusted exports. The qualified runtime mounted the replacement into expected application paths. Adapter names such as `EXP-06-SVM-C1.0` remain legacy architecture identifiers, not proof of the historical model's identity.

On 30 November, read-only HTTP requests observed: `/login` returned HTML/HTTP 200; `/api/v1/health` returned 200 with healthy API/database components; `/api/v1/ready` returned 200, `ready=true`, with SVM, rules, hybrid, IF, SHAP and PostgreSQL available. This is an availability snapshot, not a new enforcement campaign or byte-hash audit of today's process. Earlier trusted-runtime receipts remain the model identity evidence.

Application: <http://127.0.0.1:18012/login>. Protected gateway: <http://127.0.0.1:18012/gateway/>. Loopback addresses work on the host running the relay.


### Section index

- [1. Introduction, problem statement and objectives](#1-introduction-problem-statement-and-objectives)
- [2. Architecture and complete data flow](#2-architecture-and-complete-data-flow)
- [3. Folder structure and important files](#3-folder-structure-and-important-files)
- [4. Login, password hashing, JWT and session management](#4-login-password-hashing-jwt-and-session-management)
- [5. Exact permissions for all five roles](#5-exact-permissions-for-all-five-roles)
- [6. Overview Dashboard and every statistic](#6-overview-dashboard-and-every-statistic)
- [7. Detection Playground: complete input-to-verdict workflow](#7-detection-playground-complete-input-to-verdict-workflow)
- [8. Datasets, provenance, preprocessing and split protocol](#8-datasets-provenance-preprocessing-and-split-protocol)
- [9. TF-IDF and engineered feature extraction](#9-tf-idf-and-engineered-feature-extraction)
- [10. Linear SVM, calibration and prediction](#10-linear-svm-calibration-and-prediction)
- [11. Isolation Forest and anomaly detection](#11-isolation-forest-and-anomaly-detection)
- [12. Rule engine and all registered rules](#12-rule-engine-and-all-registered-rules)
- [13. Hybrid engine: exact score, weights and policy](#13-hybrid-engine-exact-score-weights-and-policy)
- [14. Batch Evaluation](#14-batch-evaluation)
- [15. SHAP explainability and feature contributions](#15-shap-explainability-and-feature-contributions)
- [16. Threat History and persistence](#16-threat-history-and-persistence)
- [17. Rule Catalog](#17-rule-catalog)
- [18. Model Architecture page and evaluation metadata](#18-model-architecture-page-and-evaluation-metadata)
- [19. Operations Monitoring and gateway telemetry](#19-operations-monitoring-and-gateway-telemetry)
- [20. User Management](#20-user-management)
- [21. Security Audit Logs](#21-security-audit-logs)
- [22. Protected Gateway and actual SQL injection prevention](#22-protected-gateway-and-actual-sql-injection-prevention)
- [23. PostgreSQL schema, tables and relationships](#23-postgresql-schema-tables-and-relationships)
- [24. Frontend architecture, every page and API integration](#24-frontend-architecture-every-page-and-api-integration)
- [25. FastAPI architecture and endpoint inventory](#25-fastapi-architecture-and-endpoint-inventory)
- [26. Docker, Compose and service communication](#26-docker-compose-and-service-communication)
- [27. Security mechanisms and fail-safe behavior](#27-security-mechanisms-and-fail-safe-behavior)
- [28. Current evaluation results and limitations](#28-current-evaluation-results-and-limitations)
- [29. End-to-end benign and malicious examples](#29-end-to-end-benign-and-malicious-examples)
- [30. Academic presentation and viva questions with answers](#30-academic-presentation-and-viva-questions-with-answers)

## 1. Introduction, problem statement and objectives

**What and why.** SQLShield is a hybrid SQL injection inspection, explanation and controlled prevention platform. SQL injection occurs when untrusted input changes a database command's intended structure. An unsafe application might concatenate a name into SQL; a crafted quote/Boolean expression can turn a narrow lookup into a broad condition. SQLShield adds inspection before a protected operation and records supporting evidence.

**Simple explanation.** A learned classifier recognizes statistical patterns; an expert checklist recognizes signatures; an anomaly detector notices unusual structure. Policy combines the first two into a recommendation. A separate gateway determines whether an application operation may run.

**Technical implementation.** React/TypeScript supplies pages, FastAPI supplies JSON APIs, scikit-learn supplies calibrated Linear SVM and Isolation Forest, Python rules supply signatures, SHAP explains a linear margin, and PostgreSQL stores users/history/audit. The SDK guards an application-owned callback. Detection does not execute submitted SQL and does not rewrite it into safe SQL.

Implemented objectives include single/batch inspection, four policy decisions, explanations, role-based access, history/audit, monitoring and demonstrated execution denial. Read the PRD (private/historical reference not distributed), [plan](../plan.md), [architecture](../architecture.md) and current reports together. The original plan lists phases 0–13; later authorized work extends that history. The final review records Phase 16.5 and Phase 17 complete and no remaining mandatory academic phase. Production approval is separate.

**Example and connections.** `Notebook` is ordinary catalog input. `' OR 1=1 --` is an attack-shaped inspection sample, not a command for the detector to execute. Sections 7, 13 and 22 separate inspection, policy and actual enforcement. No mathematical score proves exploitability on its own.

**Viva.** Q: Does SQLShield replace parameterized queries? A: No; it provides defense in depth. Q: What is the project's contribution? A: A working integration of learned/deterministic detection, explanations, minimized persistence and a fail-closed execution boundary, with measured limitations.

## 2. Architecture and complete data flow

**What/why.** Architecture separates presentation, identity, analysis, persistence and execution. A detector verdict and a database operation are different events.

```mermaid
flowchart LR
    B[Browser / React SPA] --> R[Host loopback relay :18012]
    R --> N[Owned frontend Nginx]
    N -->|static assets and SPA fallback| B
    N -->|/api/v1| A[FastAPI :8001]
    N -->|/gateway/| G[Protected UAT app :8011]
    A --> AU[Authentication and RBAC]
    A --> D[DetectionService singleton]
    D --> P[Normalization and 15052 features]
    P --> S[Calibrated Linear SVM]
    D --> RE[15 deterministic rules]
    D --> IF[52-feature Isolation Forest]
    S --> H[Hybrid risk and policy]
    RE --> H
    IF -. observation only .-> D
    D --> SH[SHAP margin explanation]
    A --> DB[(PostgreSQL users / tokens / history / audit)]
    G -->|server-side detection credential| A
    G --> GU[SDK Protection context]
    GU --> SQ[(Separate SQLite products and witness)]
    G --> EB[Bounded gateway event buffer]
    EB --> BR[Optional operator bridge]
    BR -->|authenticated event ingestion| A
```

**Simple workflow.** The browser submits an input, the API checks identity and format, the service calculates signals, policy returns a recommendation, and history is written. A protected request adds caller authentication, inspection of the exact input, permission issuance and one guarded operation.

**Technical source.** `backend/app/main.py:lifespan` initializes runtime components. `api/v1/__init__.py` assembles routers under `/api/v1`. `DetectionService.detect()` calls `HybridDetectionEngine.analyze()`; batch processing vectorizes valid items. Synchronous ML runs through `analysis_workload.run()` rather than blocking the ASGI event loop. Repositories use async PostgreSQL sessions. Nginx supplies same-origin browser UI/API routing. The retained relay is a UAT transport, not a general production ingress design.

**Example/formal mapping.** POST `/api/v1/detect` with `{"query":"SELECT 1"}` returns model/rule/anomaly components, risk and policy. Text maps to `x ∈ R^15052`, SVM maps `x` to probability, fusion maps evidence to `[0,100]`, policy maps to four decisions, gateway maps those to permit/hold/deny. POST `/gateway/search` additionally returns execution evidence.

**Viva.** Q: Why a separate gateway? A: Returning JSON BLOCK does not stop SQL; the consuming application must enforce it at the operation boundary.

## 3. Folder structure and important files

**What/why.** Runtime, training, demonstrations and historical evidence have different roles. Directory names alone do not establish deployment status.

| Location | Purpose / entry points |
|---|---|
| `backend/app/main.py` | FastAPI app, lifespan, middleware, routes |
| `backend/app/api/v1/` | Auth, detection, explanation, health, history, users, audit, monitoring, metadata |
| `backend/app/core/` | Configuration, cryptography, RBAC, resource budgets, logging, rotation/session policy |
| `backend/app/dependencies/auth.py` | Bearer/service authentication and permission dependencies |
| `backend/app/services/detection_service.py` | Initializes components and maps results to API contracts |
| `backend/app/schemas/` | Pydantic validation; detection wire models reused from SDK |
| `backend/app/models/`, `repositories/`, `db/` | SQLAlchemy tables, persistence and sessions |
| `backend/alembic/` | Schema migration history |
| `frontend/src/routes/index.tsx` | Actual route inventory and permissions |
| `frontend/src/components/layout/` | Shell, header/sidebar, authentication/permission guards |
| `frontend/src/pages/` | Individual user workspaces |
| `frontend/src/services/`, `context/`, `utils/`, `types/` | API calls, auth/toasts, token/RBAC/risk helpers and contracts |
| `frontend/src/index.css` | White/navy/indigo design system and global scrolling/responsiveness |
| `ml/src/preprocessing/` | Normalization, TF-IDF, 52 features and group splitting |
| `ml/src/training/` | Supervised training classes and historical candidates |
| `ml/src/rules/`, `hybrid/`, `anomaly/`, `explainability/` | Runtime analysis engines |
| `ml/evaluation/` | Independent evaluation/provenance tooling; not all saved runs describe current models |
| `ml/artifacts/`, `ml/data/` | Historical/default locations; provenance must precede deserialization |
| `sqlshield_gateway/` | Reusable client, strict policy, operation guard, FastAPI support, telemetry |
| `demo/protected_app/` | Checked-in controlled catalog demo |
| `scratch/ml_acceptance/` | Selected replacement corpus/export/evaluation receipts |
| `scratch/restore_qualification/` | Isolated runtime, gateway, relay and bridge scripts/evidence |
| `scratch/phase17/`, `scratch/ui_refinements/` | Isolated UI release and targeted browser/build evidence |
| `docs/`, `docs/screenshots/` | Reports, operations instructions and real captures |
| Test directories | `backend/tests`, `backend/security_tests`, `ml/tests`, `gateway_tests`, `evaluation_tests`, `frontend/src/__tests__` |
| Dockerfiles and Compose files | Conventional topology, distinct from retained qualification runtime |

**How to read technically.** Follow `DetectionPage → detectionService → apiClient → detect_single → DetectionService.detect → HybridDetectionEngine.analyze`. Training follows `prepare_supervised_corpus.main → train_replacement.main` and is not an HTTP request handler. Changing a frontend risk label does not change backend enforcement.

**Example/connections.** The schema defines accepted JSON, the service orchestrates processing, the engine computes scores, and the repository persists selected fields. No training formula applies merely because code is in a particular folder.

**Viva.** Q: Is all `scratch` content disposable? A: No; it includes experiments but also the selected model manifest and authoritative qualification receipts. Determine use from evidence, not naming.

## 4. Login, password hashing, JWT and session management

**What/why.** Authentication establishes identity; section 5 handles authorization. Hashes protect stored passwords; signed access tokens avoid resending the password for every API call.

**Simple workflow.** Login finds a username/email, verifies its password hash and active state, then issues access and refresh tokens. The browser presents access for APIs and refreshes when necessary.

**Implementation.** `api/v1/auth.py:{login,refresh_token,logout,get_current_user_profile}`; `core/security.py:{get_password_hash,verify_password,create_access_token,decode_access_token,hash_token}`; `repositories/user_repo.py`; `dependencies/auth.py`; frontend `AuthContext.tsx`, `authService.ts`, `apiClient.ts`, `utils/tokens.ts`.

Identifier lookup trims and compares case-normalized values. Argon2id parameters are time cost 2, memory 65,536 KiB (64 MiB), parallelism 2, hash length 32 bytes and random salt length 16 bytes. Conceptually `stored = Argon2id(password,salt,costs)`. Verification uses parameters embedded in the hash; this is not reversible encryption. New/update password schemas require 8–128 characters. `password_workload` separates expensive hashing from inference with capacity two and a five-second deadline.

JWT uses configured HS256 and includes `sub`, `role`, `iat`, `exp`, `type=access`. Source defaults are access 60 minutes and refresh seven days; configuration can override them. Decode checks signature/algorithm, required claim types, token bounds, time and `AUTH_SESSION_NOT_BEFORE`. JWT is signed, not encrypted. Protected handlers retrieve the current database user/activity and authorize using its role, rather than simply trusting the token's role forever.

Refresh is `secrets.token_urlsafe(48)`; the database stores only `SHA256(raw_refresh)`. High-entropy random tokens suit SHA-256; low-entropy human passwords need Argon2's expensive derivation. Refresh rotation uses `SELECT FOR UPDATE`, atomic replacement and revoked-token reuse detection that revokes the user's refresh sessions. The global incident cutoff rejects access tokens with `iat` before cutoff; `refresh_session_allowed()` checks refresh creation time and rejects corrupt/naive/future dates when enabled. An erroneous future cutoff can make sessions unusable without being a password-hash failure.

```mermaid
sequenceDiagram
    participant UI as Browser
    participant API as Auth API
    participant DB as PostgreSQL
    UI->>API: login(identifier,password)
    API->>DB: user lookup
    API->>API: Argon2 verify and active check
    API->>DB: last login, refresh hash, login audit
    API-->>UI: access JWT and opaque refresh
    UI->>API: Bearer access on protected request
    API->>DB: current user and role
    API-->>UI: authorized response
    UI->>API: refresh(opaque token)
    API->>DB: lock, cutoff/expiry/reuse checks, rotate
    API-->>UI: replacement token pair
```

Access is module-memory only; refresh is tab-scoped `sessionStorage`, not `localStorage`. AuthContext restores through refresh after reload. Axios implements a single-flight refresh queue, one-retry protection and session epochs so late refresh cannot restore a logged-out session. Same-origin XSS can still read session storage; escaping/rotation do not make it immune.

**Limits/example.** Bad credentials return 401, inactive login 403, insufficient permission generally 403. Logout revokes the supplied owned refresh token, or all refresh sessions if omitted, and clears client state. It does not create a per-access-token denylist: an issued JWT may remain usable until expiry/cutoff or account deactivation. Password update hashes the replacement but the inspected path does not automatically revoke all sessions or demand the old password. Login's several repository commits are not one all-or-nothing transaction.

**Viva/connections.** Q: Does logout instantly invalidate every JWT? A: No; distinguish local clearing, refresh revocation, expiry, account checks and cutoff. Q: Can an administrator recover a password hash as plaintext? A: No. Separate synthetic test handoff files are not database password recovery and are intentionally excluded here.

## 5. Exact permissions for all five roles

**What/why.** RBAC limits operations by role. UI guards guide users; backend dependencies remain authoritative for crafted API calls.

**Source.** `backend/app/core/rbac.py:ROLE_PERMISSIONS/has_permission`, `frontend/src/types/rbac.ts:ROLE_PERMISSIONS`, `utils/rbac.ts`, `PermissionRoute.tsx`, routes and endpoint ownership checks.

| Permission | admin | analyst | ml_engineer | developer | viewer |
|---|:---:|:---:|:---:|:---:|:---:|
| `detection:submit` | Yes | Yes | Yes | Yes | No |
| `detection:view_all` | Yes | Yes | Yes | No | Yes |
| `detection:view_own` | Yes | Yes | Yes | Yes | No |
| `detection:delete` | Yes | No | No | No | No |
| `explanation:view` | Yes | Yes | Yes | No | No |
| `model:view` | Yes | Yes | Yes | Yes | Yes |
| `audit:view` | Yes | Yes | No | No | No |
| `users:manage` | Yes | No | No | No | No |
| `roles:manage` | Yes | No | No | No | No |
| `system:config` | Yes | No | No | No | No |

Display names: Security Administrator, SOC Analyst, ML / Detection Engineer, Application Developer and Audit / Read-Only Viewer. A viewer can see all detection history but cannot submit or read Security Audit Trail. The label does not grant `audit:view`. ML engineers cannot access Monitoring. Developers cannot access SHAP, despite broader aspirational descriptions in the PRD.

| Page/action | Implemented access |
|---|---|
| Dashboard, profile, rules | All authenticated UI roles |
| Playground/batch | `detection:submit` |
| History/detail | `view_all` or `view_own`; developer rows restricted by user ID |
| SHAP | `explanation:view` |
| Model page | UI `model:view` (all five roles) |
| Monitoring and audit | `audit:view`: admin/analyst |
| List/create users, update status | `users:manage`: admin |
| Role update | `roles:manage`: admin |
| Delete detection | `detection:delete`: admin |
| Gateway event ingestion / alert configuration | `system:config`: admin |
| Own profile read/update | Any authenticated active user; admin can target another user |
| Retained UAT protected search | Authenticated non-viewer; special qualification scenarios admin-only |

**Backend nuance.** `/rules` and `/models` handlers do not require user authentication: they expose public non-sensitive metadata despite protected SPA routes. Their router rejects detection service credentials. Health/readiness are public probes too. Service keys are accepted only on detection routes, represent no user identity and do not authorize user/monitoring administration. Explicit anonymous detection is restricted to designated non-production environments and is off by default; this optional mode must not be confused with the qualified authenticated UAT.

**Example/formula.** `allowed = permission ∈ ROLE_PERMISSIONS[current_database_role]`; own history adds `record.user_id == caller.id`. A developer asking for another user's detail gets 403. A viewer submitting detection gets 403. Role names do not create training endpoints or extra privileges.

**Viva.** Q: Can ML engineers retrain from the UI? A: No. Q: Is `system:config` a full security-settings editor? A: No; the concrete configuration API here changes monitoring alert rules, not every proposed policy feature.

## 6. Overview Dashboard and every statistic

**What/why.** `/dashboard` summarizes recent persisted detections and subsystem readiness. It is not an all-time traffic counter or a model-evaluation page.

**Simple operation.** `pages/dashboard/DashboardPage.tsx` fetches health/readiness and page 1 of history, size 50, on load or Refresh Telemetry. Charts are calculated in the browser from those records; total database history is a separate count. Developer visibility is scoped to their own submissions.

Let `W` be returned records and `N=|W|`:

| Display | Exact calculation/provenance |
|---|---|
| Total analyzed | `N`, the recent sample, not all gateway requests |
| Total history | Backend count under caller visibility/filter |
| ALLOW/MONITOR/REVIEW/BLOCK | Count uppercase `decision` values equal to each decision |
| Decision percentages | `100 × decision_count/N` for nonempty samples |
| Malicious/benign | Count `prediction == SQL_INJECTION` / `NORMAL`; these originate in SVM class, not policy |
| Unknown prediction | `N - malicious_count - benign_count` |
| Average latency | `sum(d.latency_ms || 0)/N`, two decimals; empty sample displays unavailable timing |
| Risk distribution | LOW `[0,20)`, MEDIUM `[20,50)`, HIGH `[50,75)`, CRITICAL `[75,100]`; invalid/nonfinite values UNKNOWN |
| Detector readiness | `ready` and component statuses from `/ready` |
| PostgreSQL | Connectivity reported by health/readiness, not inferred from model status |
| Recent activity | Up to ten recent entries in the fetched sample, linked to forensic detail |
| Quick actions | Navigation to existing workspaces, not separate detection algorithms |

**Technical connections.** `historyService.getHistory`, health/readiness handlers, `HistoryRepository.list_history`, `utils/risk.ts` and typed responses provide the inputs. Failed history retrieval displays unavailable rather than measured zero. The final header refinement removed health pills and their refresh button, but `Header` still runs a periodic health probe every 30 seconds. Dashboard Refresh Telemetry remains.

**Example.** Three BLOCK records out of ten produce 30% BLOCK. This is not 30% malicious prevalence in all traffic, classifier accuracy or evidence that SQL was prevented.

**Viva.** Q: Why can Monitoring disagree with Dashboard? A: Dashboard uses recent persisted rows; Monitoring uses bounded in-memory time-window events and separate gateway delivery.

## 7. Detection Playground: complete input-to-verdict workflow

**What/why.** `/detection` lets permitted users analyze one SQL query/parameter without executing it. It exposes disagreement between signatures, supervised classification and anomaly observations.

**Implementation chain.** `DetectionPage.tsx → services/detectionService.ts:detectSingle → api/v1/detect.py:detect_single → DetectionService.detect → HybridDetectionEngine.analyze`. `DetectionRequest` requires a nonblank string of 1–8192 characters, with optional DBMS/context and correlation ID. DBMS aliases normalize to uppercase. The handler enforces caller permission, records start telemetry, checks readiness and invokes bounded worker execution.

```mermaid
flowchart TD
    I[Text and DBMS] --> V[Schema / identity / permission checks]
    V --> Q{Required components ready?}
    Q -->|No| E[503 unavailable]
    Q -->|Yes| P[Bounded inference admission]
    P --> ML[Normalize / vectorize / SVM]
    P --> R[Rule normalization and matching]
    P --> A[Optional anomaly observation]
    ML --> F[Evidence merge and risk fusion]
    R --> F
    F --> D[Override or threshold policy]
    D --> O[Typed response and telemetry]
    O --> H[Best-effort history persistence]
    H --> UI[Decision and component panels]
```

**Output semantics.** SVM class uses probability ≥ .21. API `confidence=max(p,1-p)` is not the threshold and, because the threshold is .21, should not automatically be interpreted as probability of the threshold-selected class. Rules expose IDs/count/severity/confidence/evidence. IF is observation-only with weight zero. Hybrid risk, categorical risk and decision are different fields. SHAP is on demand through a separate endpoint, not automatically computed for every detection.

**Example.** `{"query":"' OR 1=1 --","dbms":"ANY"}` is text inspection input. The response contains `hybrid_risk_score`, `risk_level`, `decision`, `ml_result`, `rule_result`, `anomaly_result`, evidence, timings and degradation flags. Actual numbers depend on the selected artifacts; examples here do not invent predictions.

**Connections/failures.** Completed-result telemetry is emitted before persistence. PostgreSQL history failure creates safe audit-failure telemetry/logging but does not erase an otherwise valid detector result. `/detect` never proves callback execution. See section 22 for prevention.

**Viva.** Q: Is MALICIOUS identical to BLOCK? A: No, classification uses .21, policy uses fusion/overrides. Q: Why not execute the submitted sample? A: Statistical/signature analysis needs no SQL execution, and samples may intentionally contain dangerous syntax.

## 8. Datasets, provenance, preprocessing and split protocol

**What/why.** Labeled examples teach the classifier. Licensing, provenance and family-separated splits are necessary for honest evaluation and artifact trust.

**Current selected source.** Superviz26-SQL, DOI `10.5281/zenodo.19627322`, publisher CC BY 4.0, file `d-d.csv`, 227,017,688 bytes. Publisher MD5 and local SHA-256 were verified in the retained source manifest. The source has 1,100,000 rows; the qualified sample is much smaller.

`scratch/ml_acceptance/prepare_supervised_corpus.py:main` validates labels 0/1, template IDs, nonempty text, maximum 4096 characters and absence of null bytes. Whitespace-folded/casefolded canonical text supports deduplication; contradictory labels are excluded. Up to 160 deterministically hash-ranked examples per publisher-template/class bucket are selected. Result: 8,743 queries across 46 publisher templates, with no generated benign fixtures in this selected corpus.

`train_replacement.py:corpus` connects publisher template groups with heuristic query fingerprints so related families/exact duplicates cannot cross splits. `GroupAwareSplitter.split` uses two seeded `GroupShuffleSplit` operations, nominally 70/15/15. Despite “stratified” language in some docstrings, this code is not an exact class-stratified split; unequal indivisible groups yield these actual sizes:

| Partition | Total | Benign | Attack | Connected groups |
|---|---:|---:|---:|---:|
| Train | 6, 295 | 2, 935 | 3, 360 | 32 |
| Validation | 699 | 379 | 320 | 7 |
| Test | 1, 749 | 789 | 960 | 7 |

Seed 16523 controls the selected fit. Both classes are asserted in every partition. The manifest records zero group and duplicate leakage for this qualified corpus. Group counts and publisher-template counts are distinct concepts even though their totals happen to agree here.

**Training discipline.** Vocabulary/IDF fit only on training. Validation/test call `transform`. Three-fold calibration uses training groups only. The .21 threshold is fixed before held-out evaluation. IF trains on benign training rows only. SHAP background is training-only, 75 rows per class. The training script retains an older CRS/generated-fixture branch, disabled for the selected publisher-template input.

**Historical sources.** Mendeley A `sx84kj3xfz.1`, Mendeley B `mmc4sdmnrc.1` (precomputed features rather than equivalent raw text), CSIC HTTP requests and Superviz25 belong to earlier analysis. Their counts and near-perfect metrics are not current replacement results. Original export lineage was not independently established; originals were preserved, not declared malicious. Inaccessible, unknown-license and truncated candidates were not silently mixed into the selected fit.

**Files/connections.** `scratch/ml_acceptance/{superviz26_source_manifest.json,corpus_qualification.json,DATA_ATTRIBUTION.md,prepare_supervised_corpus.py,train_replacement.py}`, selected manifest, `ml/src/preprocessing/group_splitter.py:{QueryTemplateFingerprinter,GroupAwareSplitter}`. These feed sections 9–11 and 28.

**Example/viva.** Queries differing only by literal IDs can share a structural fingerprint and stay together. Q: Why avoid random row splitting? A: Near-duplicate templates could appear on both sides and inflate accuracy. Q: Are labels perfect? A: No; publisher-generated sqlmap annotations may contain noise and this is not production-population validation.

## 9. TF-IDF and engineered feature extraction

**What/why.** Models require numbers. Word features represent tokens, character features represent fragments and numerical features summarize syntax/structure.

**Simple explanation.** TF-IDF emphasizes tokens uncommon across training queries. Character n-grams notice substrings even with unfamiliar spelling. Numerical clues such as unmatched quotes support the pattern representation but do not independently establish injection.

**Source.** `TextNormalizer.normalize`, `SQLShieldPreprocessingPipeline.fit/transform/process_single`, `DualTFIDFTransformer.fit/transform`, `SQLFeatureExtractor.extract_features_single/transform` under `ml/src/preprocessing/`.

Normalization preserves original, decoded and normalized views. URL decoding is bounded to three rounds. Hex decoding accepts safe printable ASCII/common whitespace. Whitespace is collapsed while quotes/operators/comment syntax remain. Case is retained for numerical features; TF-IDF lowercases. Obfuscation flags inspect original and normalized text so decoding does not erase their evidence.

Word TF-IDF uses unigrams/bigrams, max 5,000 features, `min_df=2` and SQL-aware punctuation/operator tokenization. Character TF-IDF uses `char` n-grams 3–5, max 10,000 features, `min_df=5`. Both use sublinear TF, default smoothed IDF and per-block L2 normalization:

`tf'(t,d)=1+ln(tf(t,d))` when count is positive; `idf(t)=ln((1+n)/(1+df(t)))+1`; weight is `tf'×idf`, normalized by its block's Euclidean norm. Word/character blocks and numeric columns are concatenated, not globally standardized by this pipeline. Unseen tokens cannot grow a fitted vocabulary.

**All 52 numeric features.** Eleven text statistics: `char_length`, `word_count`, `avg_token_length`, uppercase/lowercase/digit/special counts, uppercase/digit/special ratios, `shannon_entropy`. Two keyword aggregates: `sql_keyword_count`, `keyword_density`. Twenty-three `kw_<name>_count` columns: select, union, where, insert, update, delete, drop, or, and, sleep, benchmark, order_by, group_by, exec, from, create, alter, declare, cast, convert, schema, database, table.

Ten structural columns: `count_single_quote`, `count_double_quote`, `count_parentheses`, `count_semicolon`, `count_equals`, `count_comment_markers`, `count_logical_operators`, `count_comparison_operators`, `quote_parity`, `parentheses_balance`. Six obfuscation columns: `has_url_encoding`, `has_hex_encoding`, `has_consecutive_spaces`, `has_inline_comment`, `has_null_byte`, `case_variation_entropy`.

Ratios divide by character length. Keyword density is keyword hits / `max(1,word_count)`. Character entropy is `H=-Σ p(c)log2 p(c)`. Quote parity is `single_quote_count mod 2 != 0`. Parentheses balance is opening minus closing count. Case entropy uses uppercase/lowercase proportions among letters. These are heuristics, not a full SQL parser.

The selected supervised matrix has `5000+10000+52=15052` columns, in stable `w_`, `c_`, numerical order. CSR sparse storage preserves zeros efficiently. SVM/SHAP require this exact schema. IF uses only the 52 engineered columns.

**Example/connections.** `%27 OR 1=1` supplies a decoded quote for pattern features and preserves a raw URL-encoding flag. `SELECT 1` supplies ordinary SQL tokens, not an automatic malicious verdict.

**Viva.** Q: Why fit vectorizers only on training? A: Test frequencies would leak information. Q: Does SELECT imply injection? A: No, benign SQL naturally contains it.

## 10. Linear SVM, calibration and prediction

**What/why.** Linear SVM learns a boundary between benign and attack vectors. Sparse n-grams suit fast linear prediction, and coefficients support interpretable margins.

**Simple explanation.** Each feature has a learned weight. A weighted sum gives a margin. Sigmoid calibration estimates malicious probability; runtime classifies at .21 rather than the conventional .5.

**Source/algorithm.** `ml/src/training/train_linear_svm.py:LinearSVMTrainer.__init__/fit/predict_proba`, selected `train_replacement.py:main`, `ml/src/hybrid/ml_adapter.py:MLModelAdapter.predict/predict_batch`. Selected fit: `LinearSVC(C=1, penalty='l2', loss='squared_hinge', dual='auto', class_weight='balanced', max_iter=2000, random_state=16523)`. Calibration: `CalibratedClassifierCV(method='sigmoid')`, three explicit training-only `GroupKFold` splits.

For `y∈{-1,+1}`, a simplified objective is `0.5||w||² + CΣ a_i max(0,1-y_i(w·x_i+b))²`, with balancing influencing costs. Fold margin is `f_k=w_k·x+b_k`. A fitted sigmoid produces `p_k=1/(1+exp(A_k f_k+B_k))`; the calibrated ensemble averages fold probabilities. This generally differs from sigmoid of the average margin. Runtime uses positive-class `predict_proba` and class `1[p≥.21]`.

The inherited threshold was fixed before replacement test evaluation. Historical logistic regression, random forest and XGBoost experiments are not additional live ensemble components. There is no dashboard training or automatic online learning.

**Example.** At `p=.18`, SVM class is benign; at `.30`, malicious. With no rule match, risk .30×100 can yield MONITOR, not BLOCK. Runtime names may remain legacy; the manifest establishes model identity.

**Connections/viva.** Probability enters fusion, average margin enters SHAP and held-out outputs enter metrics. Q: Why calibrate? A: Raw margin is not a probability. Q: Is a high score accuracy? A: No; accuracy is measured across labeled examples and calibration can deteriorate under distribution shift.

## 11. Isolation Forest and anomaly detection

**What/why.** Isolation Forest identifies inputs unusual relative to benign training structure. It is an optional observer, not an independent injection oracle.

**Simple explanation.** Random trees repeatedly separate feature values. Unusual points tend to be isolated in fewer splits than common points. SQLShield displays this difference without allowing it to change current policy.

**Technical source.** Selected `train_replacement.py:main`; `ml/src/anomaly/{isolation_forest_detector.py,anomaly_config.py,anomaly_result.py}`; `hybrid/anomaly_adapter.py`. The selected forest trains on 2,935 benign training rows, 52 raw engineered features, 100 trees, contamination .05, `max_samples='auto'`, seed 16523 and `n_jobs=1`. Runtime config's historical seed/jobs defaults must not override this recorded fit identity. There is no fitted scaler in this selected training code.

The original IF idea uses anomaly score `s(x)=2^(-E[h(x)]/c(n))`, with path-length correction `c(n)=2H(n-1)-2(n-1)/n`. The actual scikit-learn adapter uses `paper_score=-model.score_samples(x)` and `raw_score=model.score_samples(x)-model.offset_`. Anomaly means `raw_score<0`; exposed paper-score threshold is `-offset_`. Display normalization is `clip((paper_score-.30)/(.70-.30),0,1)`, distinct from the classification threshold. Top deviating features use benign-reference `z=(x-mean)/std`; zero standard deviations are replaced by one, and only positive deviations >1 are reported. Those are descriptive z-scores, not IF SHAP values.

**Output/example.** Result includes raw/paper/normalized scores, threshold, `is_anomaly`, status and deviating features. An unusually long encoded input may be anomalous even if not exploitable; a familiar attack may not be novel. Do not invent a numerical IF prediction for an unevaluated sample.

**Connections/limits.** `observation_mode=true`, enforcement weight 0.0. Optional IF failure degrades observation rather than inventing normality or changing the numerical score. The strict gateway can nevertheless deny a degraded response: availability acceptance is separate from numeric fusion. Exploratory label comparison yielded 32.57% FPR, not proof that anomalies equal attacks.

**Viva.** Q: Does contamination .05 mean 5% of future traffic is attack? A: No; it controls a training cutoff. Q: Does anomaly force BLOCK? A: No, the active policy excludes IF.

## 12. Rule engine and all registered rules

**What/why.** Deterministic rules recognize known attack structures and produce auditable reasons, complementing probabilistic generalization.

**How it works.** `RuleEngine.analyze` builds bounded decoded/normalized views, selects enabled applicable rules, evaluates their patterns/context heuristics and emits `RuleMatch` evidence. `RuleRegistry` enforces unique IDs. `rule_categories/__init__.py` registers 15 standard classes on import. Categories cover tautology, union, comments, stacked queries, time, error, encoding, DBMS-specific and suspicious structure. Some rules override generic matching with guards; a literal substring alone is not the complete algorithm. Rule 007 can flag a raw encoded delimiter such as `%27` directly; not every branch requires a full SQL statement context.

| ID | Rule / characteristic sample | Severity | Default confidence | Category file |
|---|---|---|---:|---|
| 001 | Boolean Tautology Injection: `OR 1=1`, equivalent literal/TRUE tests | HIGH | .90 | `tautology_rules.py` |
| 002 | UNION SELECT Injection: union composition/column probing | CRITICAL | .95 | `union_rules.py` |
| 003 | SQL Comment Termination Injection: contextual `--`, `#`, unclosed comments | HIGH | .85 | `comment_rules.py` |
| 004 | Stacked Query Statement Chaining: statement separator plus command outside quote context | CRITICAL | .92 | `stacked_query_rules.py` |
| 005 | Time-Based Blind Injection Delay Primitives: delay/work functions such as SLEEP/pg_sleep/WAITFOR | CRITICAL | .95 | `time_based_rules.py` |
| 006 | Error-Based SQL Injection Primitives: EXTRACTVALUE/UPDATEXML/error-inducing constructs | HIGH | .90 | `error_based_rules.py` |
| 007 | Encoded and Obfuscated SQL Payload: raw encoded SQL delimiters, contextual hex/CHAR chains | MEDIUM | .85 | `encoding_rules.py` |
| 008 | MySQL Specific Injection Primitives: executable comments/file primitives | CRITICAL | .95 | `dbms_specific_rules.py` |
| 009 | Microsoft SQL Server Specific Primitives: xp_cmdshell/sp_executesql/OPENROWSET | CRITICAL | .95 | `dbms_specific_rules.py` |
| 010 | Oracle Specific Injection Primitives: UTL_HTTP/UTL_FILE/DBMS_PIPE | CRITICAL | .92 | `dbms_specific_rules.py` |
| 011 | PostgreSQL Specific Execution Primitives: COPY FROM PROGRAM/pg_read_file/lo_import | CRITICAL | .92 | `dbms_specific_rules.py` |
| 012 | Quote and Parenthesis Breakout Structure: quote/paren boundary followed by SQL logic | HIGH | .88 | `suspicious_structure_rules.py` |
| 013 | Suspicious Extraction Primitives and Function Nesting: MAKE_SET/ELT/ORD-MID/nested extraction | MEDIUM | .82 | `suspicious_structure_rules.py` |
| 014 | LIKE Operator Tautology Injection: equivalent literal LIKE tests | HIGH | .90 | `tautology_rules.py` |
| 015 | Inline Comment Evasion Technique: comment-split structures/keyword evasion | MEDIUM | .85 | `comment_rules.py` |

All IDs have prefix `RULE-SQLI-`. Files are under `ml/src/rules/rule_categories/`. Rules 008–011 target MYSQL/MSSQL/ORACLE/POSTGRESQL respectively; others default to ANY. DBMS context influences applicability, not parser-level dialect correctness. Engineering confidence is manually assigned rule strength, not measured per-request probability. Match-specific logic can refine it.

**Evidence/algorithm.** `normalization.py:RuleNormalizer`, `rule_base.py:BaseRule/RuleMatch`, `evidence_extractor.py:EvidenceExtractor`, `rule_config.py`, `rule_engine.py`, `rule_registry.py`. Results include offsets, sanitized snippet, category, severity, scope and confidence. Registered metadata describes 36 regex patterns across nine categories; custom context checks supplement regexes. Despite one metadata label saying “AST-Normalizing,” this is not a complete SQL AST parser. Rules do not connect to a database or execute samples.

**Example/connections.** A union-shaped sample can trigger 002 with critical strength; ordinary legitimate SQL/comments require context and can still generate false positives. The rule adapter converts matches into the numeric rule score in section 13; Rule Catalog only displays metadata.

**Viva.** Q: Why not sum every regex hit? A: Correlated signatures would inflate confidence; the implemented adapter emphasizes highest severity/confidence and bounded category diversity. Q: Are these all possible SQL injection types? A: No; they are the current catalog, not a universal guarantee.

## 13. Hybrid engine: exact score, weights and policy

**What/why.** `HybridDetectionEngine` orchestrates SVM/rules/optional anomaly; `HybridRiskScorer` and `DecisionEngine` turn evidence into bounded risk and actions. Strong signatures should not be diluted by another quiet component.

**Exact active formula.** Source: `hybrid/{rule_adapter.py,risk_scorer.py,risk_config.py,evidence_merger.py,decision_engine.py,policy_config.py}`. For available SVM/rules, define:

```text
p = calibrated malicious probability
M = 100*p
k = number of distinct matched rule categories
C = min(15*max(k-1,0), 30)
B = severity_base(highest_severity) * max(confidence at that severity)
R = min(100, B + C)              # zero if no rule matches
synergy = min(15, 0.15*min(M,R))
score = clip(max(M,R) + synergy + 0.15*C, 0, 100)
```

Severity base: CRITICAL 100, HIGH 80, MEDIUM 50, LOW 25, INFO 10. Category diversity enters the rule adapter and a further .15-weighted bonus in fusion; do not omit either location when reproducing the code. This is called “Priority-Aware Soft-Max” in the project, but it is maximum-plus-bonus fusion, not the normalized exponential softmax function.

`HybridRiskConfig` retains `weight_ml=.45`, `weight_rule=.40`, `weight_category=.15` and validates their sum. The current normal scoring branch does **not** multiply M/R by .45/.40. Backend settings also retain older .70/.30 defaults; ORM policy rows have other historical defaults. None is evidence that the active scorer computes a weighted average. IF contributes exactly zero.

**Decision order.** First, both core components unavailable yields REVIEW with warnings internally (score zero does not mean safe). Next, enabled critical overrides for IDs 002/004/005/008/009/010/011 with qualifying confidence ≥.90 force BLOCK. Otherwise:

| Score | Decision | Gateway behavior |
|---|---|---|
| `<20`, no rule match | ALLOW | Permit |
| `<20`, minor rule match | MONITOR | Permit with observation |
| `20 ≤ score <40` | MONITOR | Permit |
| `40 ≤ score <70` | REVIEW | HOLD, no callback |
| `score ≥70` | BLOCK | DENY, no callback |

Risk labels use **different** boundaries: LOW <20, MEDIUM <50, HIGH <75, CRITICAL otherwise. A score 72 can be HIGH and BLOCK. `review_threshold` is retained in config, but the actual branch checks `monitor_threshold=40` for REVIEW then `block_threshold=70` for BLOCK.

**Degradation.** If only rules work, scorer uses `R×1`; only ML, `M×1`. Evidence/warnings flag degradation. API readiness requires core SVM/rules/hybrid; the strict gateway rejects degraded detector responses. Thus internal fallback calculations are not authorization to run production SQL with a failed required component.

**Worked arithmetic, not fresh predictions.** If p=.10, one HIGH match at .90, k=1: M=10, B=72, C=0, R=72, synergy=1.5, score=73.5 → BLOCK/HIGH. If p=.03 and no rules: risk=3 → ALLOW/LOW. Anomaly cannot alter either result. EvidenceMerger groups primary/supporting/conflicting signals, merges spans and sets deterministic override reasons; it does not retrain or recalibrate probability.

**Viva.** Q: Is risk probability? A: No; it is a policy-oriented composite score. Q: Why can risk be low when detection fails? A: An internal fallback numeric default is not a trustworthy verdict; availability/degradation and gateway checks are essential.

## 14. Batch Evaluation

**What/why.** `/detection/batch` inspects multiple samples efficiently. It is batch inference, not training, benchmark evaluation or execution of a SQL script.

**Simple UI behavior.** `BatchDetectionPage.tsx` trims newline-separated entries and removes empty lines, limits count to 100, supplies example inputs, displays result cards/table and can filter displayed decisions. Each line is an independent sample; a multi-line SQL statement will be split, so use single detection/API appropriately.

**Technical source.** `DetectionService.detect_batch`, `HybridDetectionEngine.analyze_batch`, `MLModelAdapter.predict_batch`, `IsolationForestDetector.predict_batch`, `api/v1/detect.py:detect_batch`, `schemas/detection.py:{BatchDetectionRequest,BatchItemResult,BatchDetectionResponse}`. Top-level list length must be 1–100. API normalizes dict entries containing `query`; invalid item types remain for per-item validation. Service validates item text/type/length and returns ordered index/status/error or detection, with aliases for compatibility. Valid items share vectorized transforms/prediction; rules remain evaluated per sample. Required service/capacity failures can reject the request as a whole; item validation errors need not fail neighbors.

Output has batch ID, total, processed/successful/failed counts, total latency and ordered `results`. Frontend counts each returned decision; filtering the table does not rerun the detector. Successful results are persisted as a batch transaction; invalid items do not invent detections. Some adapter per-query timings divide total vectorized time by batch size and are amortized values, not independent stopwatch measurements.

**Example/formula.** `{"queries":["SELECT 1","' OR 1=1 --",null]}` can yield two evaluated items and an index-2 error. `successful_count+failed_count=total_queries` for completed normal handling. Genuine throughput would be successful queries divided by elapsed seconds under a stated setup; one batch's latency is not HTTP concurrency capacity.

**Connections/viva.** Same preprocessing/scorer/permissions as Playground; results feed history. Q: Does the page calculate accuracy? A: No, it does not require ground-truth labels. Formal evaluation is section 28.

## 15. SHAP explainability and feature contributions

**What/why.** `/explain` explains statistical evidence from the supervised model to authorized admin/analyst/ML-engineer users. It does not prove exploitability or explain the complete hybrid policy mathematically.

**Simple explanation.** Start at a reference margin, add positive and negative feature contributions, and reach the current query's margin. Positive means toward malicious; negative toward benign. These units are margin units, not probability percentage points.

**Source/algorithm.** `SQLShieldSHAPExplainer._load_and_initialize`, `_load_or_create_background_sample`, `explain_query`, `_generate_narrative`; `shap_config.py`; `DetectionService.explain`; `api/v1/explain.py:require_explanation_access/explain_query`; `ExplainabilityPage.tsx`. Average the coefficients/intercepts of calibrated fold SVM estimators to form `f_bar(x)=w_bar·x+b_bar`. `shap.LinearExplainer` uses an independent background masker. The selected replacement supplies 150 training rows, 75 per class. Config/catalog prose about 300 background queries is historical; it does not create another 150 rows in the supplied matrix.

```text
phi0 = E_background[f_bar(X)]
phi_j = w_bar_j * (x_j - E_background[X_j])  # independent linear semantics
f_bar(x) = phi0 + sum(all feature contributions)
delta = absolute reconstruction discrepancy
```

The response also separately obtains calibrated probability/class from the real calibrated model with .21 threshold. Averaging fold sigmoids differs from applying sigmoid to averaged margin. SHAP therefore does not directly explain calibrated probability or the rule/category fusion. Charts display top positive/negative contributions; displayed top-k alone need not sum to the complete margin because other features are omitted. TF-IDF character and word features can overlap; one feature is not always one human word. An absent feature can contribute relative to a nonzero background mean.

**Example and evidence.** Owner UAT reported probability 55.11%, margin 1.6932, displayed delta 0.00, positive/negative charts and narrative, latency 324.89 ms. These are a historical observed case, not a fixed runtime latency promise. Eight held-out queries had maximum full additivity discrepancy 3.55e-15 and unchanged predictions. Rounded display zero is compatible with tiny floating-point error.

**Connections/limits.** Explanation reuses the supervised pipeline but runs on demand in the shared bounded analysis budget. Optional SHAP failure does not change detector policy; unavailable explanation should not be represented as an explanation of safety.

**Viva.** Q: Does +.2 mean +20% attack probability? A: No, it means +.2 in the explained margin. Q: Does SHAP establish causation? A: No, it describes model association relative to a chosen background.

## 16. Threat History and persistence

**What/why.** `/history` and `/history/:id` provide persisted inspection records and forensic detail. Persistence supports investigation independently of short-lived monitoring events.

**Simple operation.** Submit detection, store a minimized record, list newest records, filter by decision, paginate, open one UUID. Developers see their own records; view-all roles see all. Administrator deletion is permission checked and audited.

**Technical source.** `HistoryPage.tsx`, `DetectionDetailPage.tsx`, `historyService.ts`; `api/v1/history.py:{list_detection_history,get_detection_record,delete_detection_record}`; `HistoryRepository:{persist_detection,persist_batch,list_history,get_by_id,delete_by_id,stored_explanation}`; `models/detection.py:DetectionLog`.

Stored fields include request/user IDs, input hash/length/type, redacted sample, supervised prediction/confidence, coarse rule score, optional anomaly score, hybrid risk/decision, matched-rule metadata, explanation summary, versions, IP HMAC, latency and timestamp. Important mapping details: stored `prediction` comes from SVM class, not the final policy; `ml_confidence` is API confidence, not necessarily positive-class probability; endpoint persistence maps `rule_score` to 100 when any rule matched, otherwise zero, rather than preserving the internal severity-derived R. Do not recompute exact fusion from that coarse history column alone.

`hash_query` is SHA-256 of `query.strip()`, despite comments calling it “normalized.” It is not the template fingerprint and does not lowercase/full-normalize SQL. Default raw storage is `[REDACTED_BY_POLICY]`; opt-in `STORE_RAW_PAYLOADS` stores up to 2,000 characters. `stored_explanation()` removes snippets/spans when raw storage is off. IP telemetry uses normalized-IP HMAC-SHA256 with a dedicated secret, unlike plain unsalted IP hashing.

**Transactions and pagination.** A single persist commits its record; batch persist commits valid records together. Deletion plus `DETECTION_DELETED` audit uses `commit=False` then a shared commit. Listing applies SQL predicates before count/page with `offset=(page-1)*size`, default 20, max 100; result pages are `ceil(total/size)` with a minimum display of one. Detail checks caller ownership unless view-all. Privacy means the full original sample cannot necessarily be reconstructed later for explanation.

**Example/connections.** A stored row can show SVM NORMAL but policy BLOCK due to a critical signature. Normal detection history failure is best-effort and does not automatically fail the detector result; the configured gateway required-audit acknowledgement is a different boundary. PostgreSQL is durable within a running instance, but the UAT database uses tmpfs and is lost on container replacement/restart affecting storage.

**Viva.** Q: Is hash equality a full query-equivalence test? A: No; it identifies stripped byte text. Q: Why retain both class and decision? A: They answer different questions and can legitimately disagree.

## 17. Rule Catalog

**What/why.** `/rules` makes the registered signatures understandable without editing runtime rules. It helps explain what the deterministic engine currently covers.

**Implementation.** `RulesPage.tsx` calls `catalogService.getRuleCatalog`; `api/v1/rules.py:get_rule_catalog` delegates to `DetectionService.get_rules()`, which reads `default_registry.get_all()` and builds safe metadata. Fields include ID/name, category, severity, engineering confidence, DBMS scope, description and enabled state. `total_rules=len(rules)`; `enabled_rules` counts enabled entries. UI severity summaries count the corresponding metadata values.

**Simple/technical interaction.** Search matches ID, name, description or category case-insensitively. Severity/category filters apply client-side to the retrieved list. Refresh rereads metadata. No rule-training algorithm is involved. The UI has no live signature editor or toggle write endpoint; seeing “enabled” does not imply permission to change it. Explicit target DBMS selection follows `BaseRule.is_applicable_for_dbms`: no target permits all, ANY-scoped rules always apply, and a target named ANY is not itself a wildcard match for every DBMS-specific rule.

**Example.** Searching `UNION` shows rule 002 and any matching descriptive metadata; it does not analyze the search text for SQL injection. The actual `RuleEngine.analyze` path is section 12. No probability formula applies to catalog search; displayed confidence is configuration.

**Connections/viva.** Q: Does this page store rules in PostgreSQL? A: No, the current registry is code-defined Python metadata. Q: Can searching the catalog change detection? A: No, search filters only presentation.

## 18. Model Architecture page and evaluation metadata

**What/why.** `/models` explains subsystem architecture and selected metrics. It helps distinguish SVM, rules, hybrid, IF and SHAP responsibilities.

**Source.** `ModelsPage.tsx`, `catalogService.getModelInfo`, `api/v1/models.py:get_models_metadata`, `DetectionService.get_models/_anomaly_operating_threshold`. The endpoint builds five component descriptions. It reads validation/test metrics from `ml/artifacts/models/champion_model_metadata.json` in the running filesystem and combines them with hard-coded architecture labels and component states. The live anomaly cutoff is read from the existing adapter, not guessed or loaded again.

**Critical interpretation.** The selected tmpfs model metadata contains replacement validation/test metrics, but some descriptive fields remain historical: “Dataset A (44,665 balanced queries),” generic version 1.0.0, hybrid “Tuned on Dataset A,” and 300 SHAP background queries. The selected replacement actually uses 6,295 training rows and a 150-row SHAP background. Rule metadata saying AST normalization is not proof of a full parser. The guide documents those discrepancies rather than modifying code during a read-only task.

**Actual model facts.** Calibrated SVM, 15,052 features, class threshold .21; 15 rules/nine categories; maximum-signal-plus-bonuses fusion; 52-feature, 100-tree IF at contamination .05 and observation-only; SHAP for average linear margin. Metrics sourced from the replacement manifest and held-out runtime evaluation take precedence over old model-selection reports. Section 28 gives complete current figures and formulas.

**Example/connections.** A displayed test accuracy around .9062 means about 90.62%, not the historical 99.90%. A descriptive version string does not prove artifact identity. This is a read-only information page, not model registration, promotion or retraining. The `model_registry` ORM table is not the source of this endpoint's complete metadata.

**Viva.** Q: Which result should be quoted in a presentation? A: The named replacement held-out result, with test size and 20.28% FPR. Q: Why not use the largest historical accuracy? A: It describes different artifacts/data/protocol and is not current evidence.

## 19. Operations Monitoring and gateway telemetry

**What/why.** `/monitoring` separates detection attempts, decisions, gateway enforcement and actual operation outcomes. It is an operator event window, not lifetime analytics or ground-truth attack evaluation.

**Source.** `MonitoringPage.tsx`, `monitoringService.ts`; `api/v1/monitoring.py:{summary,ingest,configure_alerts}`; `core/observability.py`; `sqlshield_gateway/{telemetry.py,alerts.py}`; `repositories/telemetry_repo.py:persist_gateway_events`; `scratch/restore_qualification/gateway_operator_bridge.py`.

The thread-safe `Collector` retains at most 10,000 events for one hour, using monotonic receipt time for windows and bounded retained-ID deduplication. `snapshot(window_seconds,offset,limit)` accepts windows 1–3600 seconds. The page offers 1 minute, 5 minutes and 1 hour, fetches on load/window change/manual refresh and checks stale age every 15 seconds; that age timer is not an automatic polling request. Staleness is flagged after 60 seconds or an error. Authorization failures clear protected data; other errors may leave explicitly stale data.

**Exact measurements.** Detection requests count `detection_received`; completed counts `detection_completed`; class/decision/degraded distributions use completed events; failures count `detection_failed`. Error rate is `failures/(failures+completed)`, or unmeasured with no denominator. Gateway requests count only `gateway_decision`; permitted is outcome PERMIT; monitored is PERMIT with decision MONITOR; denied includes every non-PERMIT (including HOLD/unavailable); errors count non-none failure categories. Execution success/failure/unknown and context rejection count separate events. Permission is not execution success. Quantiles sort measured latencies and select nearest-rank element `ceil(n*p/100)-1`; empty samples return null.

Default local alert rules are block rate (.3, min 20), review rate (.3, min 20), detector unavailable (>0, min 1), degradation (>0, min 5), gateway timeout (.1, min 20), authentication failures (>0, min 10), enforcement error (.1, min 20), audit failures (>0, min 1). Rules use strict `rate>threshold`, adequate samples/coverage, optional sustain/cooldown, and unknown rather than resolved when evidence is insufficient. Alert state/configuration is process-local; no external email/SIEM delivery is implied. Administrator PUT `/monitoring/alerts/rules` can configure 1–8 allowlisted rules; the page does not become a full policy editor.

**Delivery versus activity.** SDK events enter an optional sink; backend counters require delivery. The retained UAT sink buffers 512 events; an authenticated operator bridge polls every ten seconds, batches at most 50, refreshes tokens and acknowledges IDs only after ingestion succeeds. The API restricts gateway event types, permissions and ±one-hour timestamps, persists to `audit_logs` and deduplicates by event UUID. Conflicting identities are rejected. Persisted IDs alone update the in-memory collector; database audit history is not automatically replayed into a fresh collector.

The owner initially saw zero gateway counters despite enforcement. Root cause was missing continuous bridge delivery after restore, not zero requests. The closure enabled the bridge and matched nine real source/persisted events. The actual proxy then reported eight protected requests, one permitted, seven denied and one successful execution. Those are historical closure counts, not today's asserted counters. This task did not reauthenticate or query private monitoring to establish current bridge liveness.

**Limits/example.** Coverage exposes process age, eviction, truncation, failures, non-durability and optional bridge. A zero counter means no delivered events in that window; it cannot establish zero protected activity. SQLite source buffer and PostgreSQL tmpfs also limit recovery. `component_health()` intentionally reports unknown database/gateway connectivity where it has no probe, even when another endpoint has its own measurements.

**Viva.** Q: Why no zero rate for empty samples? A: There is no denominator, so zero would imply a measurement that never occurred. Q: Are alerts the same as durable `security_alerts` rows? A: No, current monitoring alerts are the in-memory AlertEngine.

## 20. User Management

**What/why.** `/admin/users` lets administrators provision synthetic/platform accounts, assign one of five roles and change active status. It is separate from each user's own profile.

**Simple/technical behavior.** `UsersPage.tsx` provides paginated list, current-page search, create form and role/status confirmation flows. `adminService.ts`/`userService.ts` call `api/v1/users.py:{list_users,create_user,get_user_by_id,update_user,update_user_role,update_user_status}` and `UserRepository`. List/create/status use `users:manage`; role change uses `roles:manage`. Own profile GET/PATCH is permitted to any authenticated owner; admins can target another account. Backend count/pagination uses normal SQL counts and offsets; frontend current-page search is not global server-side directory search.

Create validates username/email/password and role, checks duplicate identifiers (409), hashes the password and records `USER_CREATED` with the account mutation in a shared transaction. Role/status/profile mutations similarly audit with `commit=False` then commit. The admin cannot demote or deactivate their own account through those dedicated endpoints. General profile update schema includes email/full name/password, not role/is_active/username; it cannot be used for self-escalation. User responses omit password hashes.

**Example/connections.** Assigning developer changes current database authorization and narrows history ownership. Deactivation causes authentication checks to reject the account even if an access JWT has time left. Role assignment is discrete membership, not a numeric ML calculation. No user-delete endpoint or arbitrary permission editor is implemented here.

**Viva.** Q: Can an analyst create users? A: No. Q: Why enforce role on the backend as well as the dialog? A: A user can bypass UI controls with direct HTTP calls.

## 21. Security Audit Logs

**What/why.** `/admin/audit-logs` records who performed important security/administrative actions, distinct from the inspected input history.

**Implementation.** `AuditLogsPage.tsx`, `adminService.ts`, `api/v1/audit_logs.py:list_audit_logs`, `AuditRepository.record_event/list_logs`, `models/audit.py:AuditLog`. Admin/analyst read access uses `audit:view`. Query accepts page, size≤100 and optional action; rows contain actor, action, entity type/ID, structured details, IP field and timestamp. UI supplies action filtering, refresh, pagination and inspectable event details. Count/pages derive from filtered SQL rows.

Typical actions include LOGIN_SUCCESS, LOGIN_FAILED, LOGIN_BLOCKED_INACTIVE, TOKEN_REFRESH, REFRESH_REUSE_DETECTED, LOGOUT, USER_CREATED, USER_UPDATED, ROLE_UPDATED, DETECTION_DELETED and gateway-prefixed events. Gateway ingestion reuses audit UUIDs and JSON details, not a new telemetry table. Administrative mutation+audit commits are coupled where implemented; authentication handlers have distinct commits and failure handling, so do not claim universal transaction atomicity.

**Privacy and integrity nuance.** Detection IP is HMACed, but ordinary `AuditLog.ip_address` is a separate nullable string field and normal auth/admin handlers pass client IP. Do not claim all audit IP data is cryptographically anonymized. Payload/password/token material is deliberately excluded/minimized in normal logging, but audit storage itself is not encrypted just because JSONB is used. “Immutable” means no normal audit update/delete API is exposed; it is not cryptographic tamper evidence or protection from a database superuser.

**Example/connections.** One LOGIN_SUCCESS row answers which account logged in, while a detection row answers which inspection was made. A GATEWAY_OPERATION_COMPLETED row is evidence of a completed callback rather than merely an ALLOW classification.

**Viva.** Q: Can a viewer read this trail? A: No, despite the display role name. Q: Does append-only API imply database administrators cannot alter records? A: No; deployment privileges still matter.

## 22. Protected Gateway and actual SQL injection prevention

**What/why.** The SDK turns a detector recommendation into an application-controlled execution barrier. It prevents a protected callback from running for denied, held, invalid or unavailable results, rather than merely displaying a red badge.

**Source.** `sqlshield_gateway/{client.py,config.py,policy.py,protection.py,fastapi.py,schemas.py,events.py}`; checked-in `demo/protected_app/{app.py,catalog.py,gateway.py}`; current retained UAT `scratch/restore_qualification/trusted_runtime_probe.py` embedded gateway. The reusable demo and retained UAT app are related but not the same process/configuration.

`DetectionClient.inspect` uses explicit server-side settings/service key, pooled HTTPX, bounded input/request/response sizes, deadlines and inflight capacity. HTTP proxy environment trust/redirect behavior is constrained; configured plaintext HTTP is restricted to loopback, with verified HTTPS supported otherwise. `validate_verdict` checks strict JSON/schema, duplicate keys, types, finite ranges, readiness/degraded semantics and internal consistency. It maps ALLOW/MONITOR to PERMIT, REVIEW to HOLD, BLOCK to DENY. `permits()` additionally requires the exact validated verdict type/reason and no failure. Errors never become permission.

```mermaid
flowchart TD
    U[Authenticated application caller] --> X[Validate search input]
    X --> C[Detector client and strict response validation]
    C --> P{ALLOW or MONITOR and healthy?}
    P -->|No| N[No protected callback]
    P -->|Yes| A{Required audit acknowledgement configured?}
    A -->|Yes| K{Acknowledged?}
    K -->|No| N
    A -->|No| G[Issue scoped single-use context]
    K -->|Yes| G
    G --> E[Check request, task, scope, TTL and unused state]
    E --> S[Consume grant before callback]
    S --> O[Run callback with original authorized text]
    O --> T[Record outcome separately]
```

`Protection.authorize(request,text)` issues an opaque context only after validated permission and optional required-audit ACK. `EnforcementContext.execute` delegates to `_execute`, which verifies owning Protection, active grant, same request object, same asyncio task, ContextVar scope, TTL (default five seconds), unconsumed state and permitted verdict. Grant is consumed before any await/callback; repeated/cross-task use is rejected. The original bound text is passed to the callback, reducing inspect-one/execute-another mistakes. A queued sync operation rechecks revocation/TTL before callback entry. Once a database operation has begun, cancellation/error may leave its execution unknown; the SDK does not promise to undo committed SQL or implement distributed transactions.

**Actual retained app.** `/gateway/` is a small separately authenticated catalog UI, not a normal SPA sidebar page. Its JavaScript keeps its own access/refresh variables; it does not inherit the SPA's in-memory token automatically. `/gateway/search` checks application identity through auth/me and rejects viewer before SDK use. A service key remains server-side. SQLite holds products Notebook/Coffee mug, an `executions` witness and audit intents. The guarded callback inserts an execution witness and performs parameterized `SELECT id,name FROM products WHERE name LIKE ? ORDER BY id`, binding `%search%`. No input is concatenated into SQL syntax.

**Measured prevention.** Owner UAT Notebook: `executed=true`, `sql_delta=1`, ALLOW and matching record. Attack case: `executed=false`, `sql_delta=0`, BLOCK/DENY, `validated_decision`. Earlier qualification separately verified all four decisions, malformed response/timeouts/transport/audit failure, replay, cross-task rejection and backend outage. No such campaign was repeated for this guide. `sql_delta` measures protected operation witness change; authentication/audit/counter queries can still occur, so it is not “no SQL anywhere in the entire system.”

**Connections/limits.** Parameter binding protects even allowed input structurally; gateway denial adds policy defense. SDK does not intercept every database call globally or protect code paths that bypass the wrapper. Retained admin-only fault routes/scenarios are test fixtures, not production capabilities. Required audit is optional SDK configuration, explicitly used by this UAT.

**Viva.** Q: What proves prevention? A: A blocked callback plus independent operation witness, not just a BLOCK JSON result. Q: Is MONITOR prevented? A: No, ALLOW and MONITOR execute; REVIEW and BLOCK do not. Q: Can a post-execution exception prove zero SQL? A: No, outcome may be unknown.

## 23. PostgreSQL schema, tables and relationships

**What/why.** SQLAlchemy ORM maps Python objects to PostgreSQL tables; Alembic versions schema changes. UUIDs identify rows, foreign keys connect identities/evidence and JSONB stores structured metadata.

**Source.** `backend/app/models/*.py`; `db/base.py`, `db/session.py`; migrations `44d34a9250be_initial_schema.py` and `c5b1e9d8f7a2_phase9_auth_and_persistence.py`. Sync engine serves migrations/tools; async engine serves request repositories. Normal async pooling is size 10 plus overflow 20 with pre-ping; test environments use NullPool. These are engine settings, not a measured number of simultaneously active requests.

| Table | Principal fields and purpose | Current integration |
|---|---|---|
| `admin_users` | UUID, unique username/email, hash, full name, role, active state and timestamps | Active auth/profile/admin |
| `refresh_tokens` | User FK, unique token hash, expiry, revoked, replaced_by UUID, created | Active rotation/revocation; replaced_by is an identifier column, not declared self-FK |
| `detection_logs` | User FK, hash/type/length, redacted sample, class/components/risk/decision, JSONB evidence, versions/IP-HMAC/timing | Active history |
| `audit_logs` | Actor FK, action, entity, JSONB details, optional IP, timestamp | Active security and gateway audit |
| `attack_events` | Unique detection FK, category/severity/status/signature | Schema relationship; normal detection persistence inspected here does not automatically create these rows |
| `security_alerts` | Event FK, severity/message, resolution fields/user FK | Schema support, not current in-memory alert engine persistence |
| `model_registry` | Unique version, algorithm, JSONB metrics/schema, path, active flag, creator FK | Schema support; `/models` uses service/file metadata |
| `security_policies` | Weights/thresholds, active/version/updater | Schema support; not live risk-scoring source or a full UI editor |

```mermaid
erDiagram
    ADMIN_USERS ||--o{ REFRESH_TOKENS : owns
    ADMIN_USERS o|--o{ DETECTION_LOGS : submits
    ADMIN_USERS o|--o{ AUDIT_LOGS : acts
    DETECTION_LOGS ||--o| ATTACK_EVENTS : may_describe
    ATTACK_EVENTS ||--o{ SECURITY_ALERTS : may_raise
    ADMIN_USERS o|--o{ SECURITY_ALERTS : may_resolve
    ADMIN_USERS o|--o{ MODEL_REGISTRY : may_create
    ADMIN_USERS o|--o{ SECURITY_POLICIES : may_update
    ADMIN_USERS {
        uuid id PK
        string username UK
        string email UK
        string password_hash
        string role
        boolean is_active
    }
    REFRESH_TOKENS {
        uuid id PK
        uuid user_id FK
        string token_hash UK
        boolean is_revoked
        uuid replaced_by
    }
    DETECTION_LOGS {
        uuid id PK
        uuid user_id FK
        string input_hash
        float risk_score
        string decision
        jsonb matched_rules
    }
    AUDIT_LOGS {
        uuid id PK
        uuid actor_id FK
        string action
        jsonb details
    }
    ATTACK_EVENTS {
        uuid id PK
        uuid detection_id FK,UK
        string severity
    }
    SECURITY_ALERTS {
        uuid id PK
        uuid event_id FK
        uuid resolved_by FK
    }
    MODEL_REGISTRY {
        uuid id PK
        string version UK
        uuid created_by FK
    }
    SECURITY_POLICIES {
        uuid id PK
        string name UK
        uuid updated_by FK
    }
```

**Technical behavior/example.** User deletion semantics include CASCADE refresh rows and SET NULL historical user/actor references; detection-to-attack and attack-to-alert relationships cascade at the database level. Deleting a user is not exposed as a standard API merely because FK behavior exists. Indexes support time, user, decision, risk and token lookups; UUID uniqueness supports event idempotency. JSONB is structured data, not encrypted storage. A detection can exist without an attack-event row and without a user (service submissions).

The diagram shows declared relationships, not proof that all optional tables receive rows. `alembic_version` is migration bookkeeping. The gateway's SQLite tables are separate from PostgreSQL. Historical `security_policies` defaults do not govern the active formula in section 13.

**Viva.** Q: Why JSONB plus columns? A: Stable fields support filtering/indexing while flexible evidence can evolve. Q: Does a table prove a completed feature? A: No; trace write/read paths and endpoints.

## 24. Frontend architecture, every page and API integration

**What/why.** The SPA presents domain-specific workspaces with shared identity, design and error handling, rather than separate disconnected HTML forms. React state manages rendered results; TypeScript describes contracts but cannot validate untrusted network data on its own.

**Technical entry points.** `main.tsx`, `App.tsx`, `routes/index.tsx`; `AuthContext`/`ToastContext`; `AppShell`, `Header`, `Sidebar`, `ProtectedRoute`, `PermissionRoute`; common Card/PageHeader/Modal/StatusBadge/RiskMeter/LoadingSpinner/ToastContainer. Services group APIs by domain. `config/api.ts` defaults to same-origin `/api/v1`, configurable by Vite build environment. `apiClient.ts` uses Axios, JSON headers, a 10-second default timeout and authentication interceptors. A configured `batchTimeout` value exists, but `detectionService.detectBatch` uses the shared client without explicitly passing it; do not assume the advertised 15 seconds is applied to that call. `monitoringService` additionally validates received telemetry shapes/ranges before rendering.

**Sidebar sections and individual pages.** All paths below are actual routes except the separate gateway application:

| Section / page | Route | Purpose, actual input/output and connection |
|---|---|---|
| Public Login | `/login` | Identifier/password form, visibility toggle, loading/errors; POST auth/login, fetch profile and enter workspace. Credentials are not examples in this guide. |
| SOC Operations: Overview Dashboard | `/dashboard` | Recent authorized history sample, subsystem readiness, charts and quick actions; calculations in section 6. |
| SOC Operations: Operations Monitoring | `/monitoring` | Window selector/manual refresh, detector/gateway/execution/latency/alerts/events and coverage; section 19. |
| SOC Operations: Detection Playground | `/detection` | Single text/DBMS analysis with sample controls, risk, policy, components and evidence; section 7. |
| SOC Operations: Batch Evaluation | `/detection/batch` | One sample per line, max 100, ordered results and local decision filter; section 14. |
| SOC Operations: Threat History | `/history` | Server-side decision filtering/pagination, persisted records and detail links; section 16. |
| Forensic detail (not separate sidebar item) | `/history/:id` | One authorized record, component/risk/evidence/version/fingerprint information; admin delete with confirmation. Raw text may be redacted. |
| SOC Operations: SHAP Explainability | `/explain` | Input and top-feature display, calibrated probability separately from margin/baseline/additivity; section 15. |
| Knowledge & Architecture: Rule Catalog | `/rules` | Read-only code-registry descriptions, local search/category/severity filtering; section 17. |
| Knowledge & Architecture: Model Architecture | `/models` | Five component descriptions/status/config/metrics; static labels have documented replacement-era discrepancies; section 18. |
| Security Administration: User Management | `/admin/users` | Admin account provisioning, current-page search, role/status dialogs and pagination; section 20. |
| Security Administration: Security Audit Trail | `/admin/audit-logs` | Action filter/pagination and event details, admin/analyst only; section 21. |
| Account: Profile Settings | `/profile` | Own account metadata, profile editing, self-service password form, permission list and refresh; no generic platform-settings page. |
| Forbidden | `/forbidden` | Access-denied explanation/navigation; not an entitlement bypass. |
| Not found | unmatched authenticated path | 404-style SPA view inside shell; no new backend operation. |
| Protected Gateway | `/gateway/` | Separate controlled catalog HTML app with its own sign-in/search/results; section 22. |

**Profile specifically.** `ProfilePage.tsx` calls `userService.updateUser` for email/full name or a new password. Username and role/status are read-only on this page. Password confirmation is client-side matching, not old-password reauthentication; source permits a new value of 8–128 characters. Role/permissions come from current auth context, not user-editable settings. Refreshing profile retrieves actual metadata. No MFA, forgotten-password email flow or general security-policy editor should be inferred.

**Layout.** The final CSS uses `100vh`/`100dvh`, a nonshrinking header, `min-height:0` flex regions, separate `overflow-y:auto` main/sidebar, hidden shell/workspace overflow and `overscroll-behavior:contain`. Main wheel scrolling does not move sidebar/header; sidebar overflow scrolls independently. Desktop collapses from 252 to 76 pixels; mobile uses a drawer below the 68-pixel header, backdrop, Escape/focus behavior and touch scrolling. Main scrolling is suppressed while the mobile drawer is open. The regular desktop header is 76 pixels. Header telemetry visuals are gone; periodic health polling remains. White cards, navy navigation, indigo accents, local fonts, semantic verdict colors, keyboard focus and reduced-motion rules form the design system.

**Example/connections.** Clicking a history row navigates to its UUID route; a service fetch returns a typed detail, with backend ownership still checked. A UI loading spinner is not an API readiness result. Frontend charts mostly aggregate actual response data rather than invent traffic.

**Viva.** Q: Are TypeScript interfaces runtime security? A: No; server validation/permissions remain necessary. Q: Is the sidebar a security boundary? A: No, it mirrors authorization for usability; backend checks protect operations.

## 25. FastAPI architecture and endpoint inventory

**What/why.** FastAPI receives typed requests, applies dependencies, coordinates services/repositories and returns stable contracts. ASGI handles concurrent I/O; ML/password work is bounded and offloaded.

**Source.** `backend/app/main.py`, `api/v1/__init__.py`, handlers, `schemas`, `dependencies/auth.py`, `services/detection_service.py`. Lifespan initializes components once and runs database bootstrap policy; shutdown stops admitting work, drains bounded tasks and disposes pools. If timed-out inference still runs, models are not unloaded beneath it. Explicit bootstrap failure can abort startup. API documentation is configured at `/docs` on the backend; whether a frontend proxy exposes that path is a separate routing question.

All paths below have prefix `/api/v1`:

| Method / path | Function | Access / principal result |
|---|---|---|
| GET `/health` | `get_liveness` | Public probe; HTTP 200 even if DB degraded; reports actual connectivity |
| GET `/ready` | `get_readiness` | Public; 503 if required detector not ready; DB/optional components separately reported |
| POST `/auth/login` | `login` | Identifier/password → token pair |
| POST `/auth/refresh` | `refresh_token` | Valid nonrevoked refresh → rotated pair |
| POST `/auth/logout` | `logout` | Active user → revoke owned supplied/all refresh sessions |
| GET `/auth/me` | `get_current_user_profile` | Active user → safe current profile |
| POST `/detect` | `detect_single` | Permitted user or configured detection service identity; optional local anonymous mode only if enabled |
| POST `/detect/batch` | `detect_batch` | Same detection authorization; ordered results/errors |
| POST `/explain` | `explain_query` | User with explanation permission; service auth rejected |
| GET `/rules` | `get_rule_catalog` | Public safe metadata; service auth rejected |
| GET `/models` | `get_models_metadata` | Public safe metadata; service auth rejected |
| GET `/history` | `list_detection_history` | Role-scoped list, decision filter, pagination |
| GET `/history/{id}` | `get_detection_record` | View-all or matching owner |
| DELETE `/history/{id}` | `delete_detection_record` | Admin delete plus audit |
| GET `/users` | `list_users` | Admin paginated account list |
| POST `/users` | `create_user` | Admin create, hash, audit |
| GET `/users/{id}` | `get_user_by_id` | Self or admin |
| PATCH `/users/{id}` | `update_user` | Self/admin update allowed profile fields |
| PATCH `/users/{id}/roles` | `update_user_role` | Admin role change; self-demotion guard |
| PATCH `/users/{id}/status` | `update_user_status` | Admin active-state change; self-deactivation guard |
| GET `/audit-logs` | `list_audit_logs` | Admin/analyst action-filtered audit |
| GET `/monitoring/summary` | `summary` | Admin/analyst bounded process metrics |
| POST `/monitoring/gateway-events` | `ingest` | Admin, strict 1–50 gateway events, persistence ACK |
| PUT `/monitoring/alerts/rules` | `configure_alerts` | Admin, process-local alert configuration |

Routers reject service credentials outside their intended detection scope; overlapping Bearer/service authentication is rejected, not combined. Pydantic validates input before service work; safe validation/generic error handlers avoid echoing sensitive submitted data or exception internals. Middleware emits request IDs/process timing/security headers, request/security telemetry and rate limiting. Dependency injection supplies sessions/current user/singleton service rather than reloading models per request.

**Example.** HTTP 422 indicates invalid schema/input, 401 invalid/missing identity, 403 insufficient access, 409 duplicate account, 503 unavailable readiness/capacity/deadline, 500 sanitized unexpected failure. These distinctions are useful when debugging; a browser network error is not automatically a model error.

**Connections/viva.** Q: Why a singleton? A: Loading models once reduces startup/inference cost and keeps consistent fitted state. Q: Does async make scikit-learn nonblocking by itself? A: No, synchronous inference must be offloaded and bounded.

## 26. Docker, Compose and service communication

**What/why.** Containers package dependencies and separate runtime processes. Compose defines conventional service networking/storage. Isolation of the accepted UAT is more restrictive than the default developer topology.

**Checked-in build.** `backend/Dockerfile` uses Python 3.12 slim, installs backend requirements, copies app/SDK/ML and migrations, exposes 8001 and normally runs Alembic upgrade followed by Uvicorn. It health-checks `/api/v1/health`. `frontend/Dockerfile` uses Node 20 Alpine to run `npm ci` and build, then copies assets into Nginx Alpine. `frontend/nginx.conf` serves SPA history fallback and proxies `/api/` to backend:8001. A clean image build can copy files under `ml`; existence of a file is not its trust authorization.

`docker-compose.yml` defines `db` (PostgreSQL 16 Alpine), `backend` and `frontend`, conventional backend host port 8001, frontend host 3001 and `pgdata` storage. Docker service names resolve on its network. `depends_on` coordinates startup relationships; health/readiness must still be interpreted. `compose.development.yml` is a separate development override. Do not run these commands against the retained fixture merely to learn its structure.

**Actual retained environment.** The qualified run uses exact owned IDs/images/labels, an internal network, restrictive tmpfs mounts and private startup material, rather than simply `docker compose up`. `trusted_runtime_probe.py:BOOT` verifies trusted-manifest hash, every artifact hash and exact dependency versions before loading; its `joblib.load` wrapper rejects unapproved paths/files. Selected artifacts occupy container `/app/ml/artifacts`, with tmpfs data/config as needed. The host relay on 127.0.0.1:18012 reaches the owned frontend; isolated Nginx routes APIs and the UAT gateway (8011 in backend context). The bridge is an extra owned process, not a fourth production service.

The selected replacement manifest pins NumPy 2.5.4, SciPy 1.18.1, scikit-learn 1.9.1, joblib 1.6.0, SHAP 0.54.1 and pandas 3.1.1 for the qualified runtime. These are manifest-recorded versions, not a claim that the host virtual environment or a fresh Docker build has identical packages.

`scratch/phase17/publish_isolated_ui.py` transfers built frontend into owned tmpfs, validates Nginx and reloads only that frontend with rollback preparation. It does not retrain models, restart backend or mutate production. UI refinements were published through this route. The retained database's tmpfs is useful for containment but not durable deployment storage.

**Example/connections.** Browser `/api/v1/detect` → Nginx → FastAPI → PostgreSQL/history. The gateway server calls detector at loopback with its private service identity. Browser never needs database or SDK service credentials. Container localhost means that container/network namespace, not arbitrary host services.

**Viva.** Q: Is a Dockerfile evidence of clean-host reproducibility? A: No; general clean-host provisioning remains unverified, especially artifact trust and private runtime setup. Q: Is localhost HTTP acceptable for internet deployment? A: No such approval is given; SDK remote transport requires verified HTTPS and broader production risks remain.

## 27. Security mechanisms and fail-safe behavior

**What/why.** Defense in depth ensures a missing detector, malformed verdict or invalid session cannot silently become permission to execute.

**Implemented controls and connections.** Argon2id and hashed refresh storage protect credentials; signed/validated JWTs plus database activity/role checks protect APIs; refresh row locking/rotation/cutoff constrain session reuse. Server-side service-key comparison uses constant-time comparison and strict format/ambiguity checks. Production-mode settings validation/rotation helpers reject unsafe or incomplete startup choices within their scope; this does not mean the separately documented production installation has been remediated.

Input length/batch limits, bounded decoding and regex checks constrain analysis inputs. A per-worker analysis budget defaults to capacity four/deadline ten seconds. Admission has no unbounded waiting queue. Timed-out thread work retains its permit until actual completion (`asyncio.shield`); an HTTP timeout does not magically stop CPU work. Password work has a separate budget. Rate limiting defaults to 120 requests per minute per client-IP window and has bounded state; health/readiness probes are exempt. These local controls are not a distributed cluster-wide limiter.

Request middleware supplies safe request IDs, `nosniff`, frame denial, no-referrer and sensitive-response no-store policy. CORS restricts browser origins but is not API authentication. Request/validation/failure logs use sanitized diagnostics, avoiding raw SQL/token/exception-body disclosure. Default raw history storage is off, evidence storage follows that opt-in, and detection IP is HMACed. Public readiness sanitizes failure details. UI text rendering uses React escaping; JavaScript-visible refresh storage remains an XSS limitation.

**Failure matrix.**

| Condition | Behavior |
|---|---|
| Missing/invalid caller token | Reject; no detection privilege is inferred |
| Viewer submits | 403 |
| Required detector unavailable | API 503; gateway no execution |
| Only IF/SHAP unavailable | Optional observation/explanation degraded; core detection readiness distinguished |
| Capacity/deadline exhausted | 503; timed-out worker still counts until done |
| Detector response malformed/degraded/inconsistent | SDK no grant |
| REVIEW/BLOCK | No protected callback |
| Required audit ACK fails | No grant / callback |
| Replay, wrong task/request or expired context | Context rejected |
| Exception/cancellation after callback begins | Unknown execution possible; never invent zero SQL |
| Normal history insert fails | Detection can still return; audit failure emitted, not silent durable success |
| Optional event delivery fails | Coverage lost; does not prove zero activity; required audit is a separate mechanism |

**Example/formal invariant.** `execute_allowed` requires a valid permitted verdict AND a live scoped unused grant AND required audit success when configured. It is not `risk<70` alone. Parameterized callback SQL remains necessary because allowed inputs can include attack-labeled false negatives.

**Known production risks.** Completion reports preserve previously identified default signing/IP/database credentials, an overly privileged application database role, plaintext DB transport/exposure and uncompleted privileged administrator/consumer/incident/rollout/recovery qualification. No secret values are reproduced and no assertion of intrusion is made. General clean-host provisioning is unverified. Session-storage exposure, incomplete universal revocation, process-local monitoring and schema-only capabilities further limit claims. The guide does not reopen phases or authorize remediation.

**Viva.** Q: Does fail-closed mean the system can never fail? A: No; it means uncertainty does not authorize a protected callback. It may reduce availability. Q: Does source hardening prove production safety? A: No; actual secrets, roles, transport, deployment and operational qualification must also be acceptable.

## 28. Current evaluation results and limitations

**What/why.** Evaluation measures known labels on a fixed unseen partition. Academic completion means the pipeline was implemented and evaluated honestly; it does not mean release accuracy targets were met.

**Authoritative sources.** Selected `replacement_manifest.json`, `scratch/ml_acceptance/runtime_heldout_evaluation.json`, verified training/export receipt and final Phase 16.5 sections. Test contains 1,749 queries: 789 benign, 960 attack. SVM threshold .21 was fixed. Hybrid enforcement evaluation counts REVIEW/BLOCK as deny and ALLOW/MONITOR as permit. IF comparison is exploratory anomaly-versus-label, not actual enforcement.

| Metric | SVM @ .21 | Hybrid deny classification | IF exploratory |
|---|---:|---:|---:|
| Accuracy | 90.62% | 90.39% | 79.59% |
| Precision | 85.66% | 85.61% | 76.99% |
| Recall | 99.58% | 99.17% | 89.58% |
| F 1 | .9210 | .9189 | .8281 |
| ROC AUC | .9840 | .9946 | .9391 |
| TN / FP | 629 / 160 | 629 / 160 | 532 / 257 |
| FN / TP | 4 / 956 | 8 / 952 | 100 / 860 |
| False-positive rate | **20.28%** | **20.28%** | 32.57% |
| False-negative rate | .42% | .83% | 10.42% |

The SVM manifest additionally records PR AUC (average precision) .988521. Replacement validation was much better: 699 rows, accuracy 99.14%, precision 100%, recall 98.125%, F1 .99054, TN379/FP0/FN6/TP314. This does not override the worse held-out result; it demonstrates that one partition is not a guarantee of generalization.

**Metric formulas.** Treat attack as positive. TP is attack detected/denied, TN benign accepted, FP benign flagged/denied, FN attack missed/permitted. `accuracy=(TP+TN)/N`; `precision=TP/(TP+FP)`; `recall=TP/(TP+FN)`; `F1=2PR/(P+R)`; `FPR=FP/(FP+TN)`; `FNR=FN/(FN+TP)`. ROC plots TPR against FPR as a score threshold moves; PR plots precision/recall. AUC evaluates ranking across thresholds, not the quality of the deployed .21/fusion operating point. Average precision and trapezoidal PR area should not be indiscriminately equated.

**Decision-level breakdown.** Benign: 629 ALLOW, 160 REVIEW. Attack: 925 BLOCK, 27 REVIEW, 2 ALLOW, 6 MONITOR. Thus eight attack-labeled test samples were permitted. SVM FN=4 and gateway-style hybrid FN=8 differ because supervised class and policy bands differ. High recall can coexist with a disruptive benign FPR of 160/789 ≈20.28%. The low-FPR release target was not achieved or silently waived.

**Performance evidence.** A vectorized 1,749-query hybrid run took 1.475 seconds in its fixture, not HTTP/concurrent throughput. A trusted-runtime receipt records 51 serial requests, p50≈23.90 ms, p95≈30.58 ms, p99≈62.43 ms. Owner UAT benign/malicious/SHAP timings were 41.08/7.76/324.89 ms for particular cases. Do not average unrelated protocols or claim a production SLA. Eight held-out SHAP cases reconstructed margin within maximum 3.55e-15 without changing predictions.

**Trust and reproducibility.** Original five artifact roles were preserved and not deserialized as the selected package. Fresh fitting used verified publisher data in an artifact-free/no-network/tmpfs environment; selected export hashes and exact dependency versions were checked before load. Repeat fitting reproduced numeric results, but incidental pipeline pickle bytes differed. Full bit-identical export reproducibility is not claimed. Joblib can execute code during loading; a hash proves identity only relative to a trusted manifest, not intrinsic safety of unknown files.

**Limits.** Small deterministic capped sample, possible generated-label noise, template/query-layer distribution differing from ordinary HTTP parameters, no production-population oracle, inherited threshold and large FPR. Historical Dataset A near-perfect accuracy/FPR reports are distinct experiments and must not appear as current results. IF remains observation-only. Telemetry buffers/tmpfs persistence, unverified clean-host provisioning and production security blockers persist.

**Viva.** Q: Is 90.62% sufficient evidence for production? A: No, particularly with 20.28% FPR and permitted attacks. Q: How can the academic project be complete? A: Original accepted scope includes honest implementation/evaluation and documented limits, not a claim that every desired deployment target was achieved.

## 29. End-to-end benign and malicious examples

**What/why.** Tracing concrete samples connects UI, API, features, policy, persistence and execution without confusing hypothetical arithmetic with measured predictions. Examples below are educational; none was newly executed for this document.

### Benign detection sample

Input `SELECT id,name FROM products WHERE id=1` enters Playground. The API validates length/caller; pipeline preserves syntax, vectorizes word/character n-grams and 52 counts; SVM estimates p; rules assess context; IF observes. For an illustrative p=.039/no-rule case, M=3.9, R=0, synergy=0, risk=3.9, LOW/ALLOW. Those numbers illustrate the formula. The owner separately reported a benign normal SELECT at risk3.9, BENIGN, no matches, IF NORMAL, 41.08 ms; the report does not supply the exact original query text, so this example is not asserted to reproduce that observation.

The API emits completed telemetry, stores minimized history if available and returns the typed result. No products query is executed by `/detect`; the SQL text is only analyzed.

### Malicious-shaped detection sample

Input `' OR 1=1 --` contains breakout/tautology/comment structure. Rule normalization preserves/decodes the important syntax; applicable rules can produce evidence. SVM evaluates learned features. Suppose p=.55, one HIGH match .90, one category: M55, R72, synergy8.25, risk80.25 → rounded80.3, BLOCK/CRITICAL. This is illustrative arithmetic, not a claim of the exact sample's measured model probability or match count. Owner UAT independently reported an authentication-bypass case at80.3, MALICIOUS, one match, IF ANOMALOUS,7.76 ms. Multiple matching categories or a critical override would alter the explanation.

SHAP on a sample is a separate request: transform with the same fitted pipeline, obtain calibrated p/class, calculate average margin and top contributions. The observed probability55.11%, margin1.6932 and displayed delta0.00 describe that owner's explanation case, not every SQL attack and not a probability-sum interpretation of SHAP.

### Protected catalog operation

At `/gateway/`, a permitted synthetic operator signs into the separate app, searches `Notebook`, and the server verifies application identity. The server sends text to the detector using private service auth. If validated ALLOW/MONITOR and required audit ACK succeeds, SDK issues a scoped single-use grant; callback binds `%Notebook%` to a fixed SELECT and returns the record. Owner result: executed=true, sql_delta1, ALLOW. Attack request with BLOCK/HOLD never enters the protected callback: owner malicious case executed=false, sql_delta0, BLOCK/DENY/validated_decision. Auth/evidence bookkeeping still exists; witness delta refers to protected execution.

### Monitoring and history afterwards

Detection records and received events feed different views. The bridge converts/delivers actual SDK events, ingestion persists unique audit IDs, and process-window Monitoring reflects delivered decisions/outcomes. A page showing zero events after a window expires does not erase a durable audit record or prove no execution. Logout clears UI session and revokes refresh; existing JWT limitations remain as explained in section4.

**Relevant files.** `DetectionPage`, `detect_single`, preprocessing/ML/rules adapters, `HybridRiskScorer.calculate_score`, `DecisionEngine.evaluate_decision`, `HistoryRepository`, `SQLShieldSHAPExplainer.explain_query`, `Protection.authorize/_execute`, retained gateway operation and event bridge.

**Viva.** Q: Which step is prevention? A: Withholding entry to the database callback. Q: Which step is explanation? A: Returning rule/model evidence; explanation alone cannot enforce a decision.

## 30. Academic presentation and viva questions with answers

**What/why.** Viva answers should explain purpose, implementation, evidence and limits. A good defense avoids promising undocumented capabilities.

**Suggested presentation sequence.** Introduce injection/parameterization; show the architecture; explain one feature vector and calibrated SVM; walk through rules/fusion; distinguish SHAP margin; show current held-out confusion matrix; demonstrate already qualified gateway behavior; finish with RBAC/history/monitoring and production NO-GO. Keep credentials off slides/screenshots. Do not run training, reset accounts or execute arbitrary attack SQL for a presentation.

| Question | Evidence-based answer |
|---|---|
| What problem is solved? | Inspection, explainable decisions and controlled prevention of SQLi-shaped input before an explicitly guarded operation. |
| Why hybrid? | Learned features generalize statistically; deterministic rules add known signatures and high-severity overrides. Neither is perfect. |
| Which models are actually current? | Manifest-pinned Superviz 26 replacement calibrated Linear SVM plus benign-trained Isolation Forest in observation mode. |
| Is XGBoost running too? | No; it is a historical candidate, not part of the current inference ensemble. |
| How many features? | 15, 052 supervised: 5, 000 word+10, 000 character+52 numeric; IF uses 52. |
| What is TF-IDF? | Sublinear term frequency times smoothed inverse document frequency, L 2-normalized per text block. See section 9. |
| Why character n-grams? | They capture fragments/transition patterns and some obfuscations beyond whole-token vocabulary. |
| Why group splitting? | To keep related templates/fingerprints out of both training and evaluation simultaneously. |
| Is split exactly 70/15/15? | No. That is nominal group allocation; actual counts are 6295/699/1749. |
| What data license applies to the selected source? | Publisher CC BY 4.0 for Superviz 26; retain attribution and manifests. |
| What does the SVM margin mean? | A weighted feature sum before calibration, not direct attack probability. |
| Why .21? | It is the existing fixed operating threshold inherited before replacement test evaluation; not retuned on the held-out set. |
| Does .55 probability guarantee attack? | No; it is a model estimate affected by calibration/data shift. |
| What is the exact fusion? | Max(M, R)+bounded 15% support+15% category bonus, clipped 0–100; see section 13 including category contribution within R. |
| Are .45/.40 weights multiplied into the active score? | No. They remain config fields; active code uses max-based fusion. |
| Does IF contribute 10%? | No. Current enforcement weight is 0.0; policy-table historical defaults are not active scoring. |
| Why use IF at all? | To expose unfamiliar structure as an additional investigative observation. |
| Is unusual equivalent to malicious? | No; current exploratory IF FPR 32.57% demonstrates the distinction. |
| What does SHAP explain? | The uncalibrated average linear margin, not calibrated probability or full hybrid risk. |
| What do negative SHAP values mean? | They lower that margin relative to background; they are not negative attack probabilities. |
| Must top-ten SHAP values sum to margin? | No; complete contributions plus baseline do, not a truncated display. |
| Is the rule engine a full AST parser? | No, it uses bounded normalization, regex and context heuristics despite one metadata description. |
| Can a rule override low ML risk? | Yes, qualifying critical IDs/confidence force BLOCK. |
| Is HIGH always REVIEW? | No; risk labels 20/50/75 differ from policy boundaries 20/40/70. |
| Why can ML malicious yield MONITOR? | Classification at.21 differs from policy bands; a risk 30/no-rule case may execute under MONITOR. |
| Does batch evaluation train? | No, it performs ordered batch inference and item error handling, without ground-truth accuracy calculation. |
| What proves prevention? | The operation callback was not entered and independent execution witness delta remainedzero in denied qualification cases. |
| Is SQLShield a universal WAF? | No, only explicitly integrated application paths are protected. |
| Why still bind SQL parameters? | The detector has false negatives; binding prevents allowed data changing command syntax. |
| What is a one-use context? | A request/task/scope/input-bound SDK grant, consumed before callback execution and limited by TTL. |
| What happens on timeout? | No new grant; already running thread/database effects may remain unknown, not magically cancelled. |
| How are passwords stored? | Salted Argon 2id hashes, not reversible plaintext or JWT claims. |
| Why SHA-256 for refresh tokens? | They are high-entropy random strings; password-like guessing is a different problem. |
| Where are browser tokens? | Access in module memory; refresh in sessionStorage, which retains XSS exposure. |
| Can JWT role be changed to escalate? | Signed JWT validation prevents arbitrary claim edits; authorization also uses current database user role. |
| Does logout revoke every JWT? | No; refresh revocation/local clearing are separate from access expiry/global cutoff/account checks. |
| Can a developer read all history? | No; backend queries restrict ownership. |
| Can viewer inspect audit? | No; current audit permission is admin/analyst even though viewer display text mentions audit. |
| Are model/rule APIs authenticated? | Their metadata is public safe data, while SPA routes are authenticated; service credentials are rejected there. |
| Why history and monitoring differ? | Database recent-row sample versus bounded process events/time window and optional gateway delivery. |
| Do zero gateway counters mean no protected requests? | No; delivery/window coverage must be established. |
| Is an audit trail tamper-proof? | Normal APIs expose no edit/delete, but no cryptographic ledger or database-superuser immunity is claimed. |
| Is every database table a working UI feature? | No; registry/policy/attack-event/security-alert schema is partly scaffolding. |
| What is current FPR? | SVM and hybrid 20.28% on 789 benign held-out queries, 160 false positives. |
| What is current recall? | SVM 99.58%; hybrid deny recall 99.17%; they measure different decisions. |
| Why is hybrid accuracy slightly lower? | Its policy permits eight attack-labeled samples versus SVM's four class misses under these operating points. |
| How many attacks were permitted? | Eight held-out cases: two ALLOW andsix MONITOR. |
| Can historical 99.9% accuracy be used? | Only as explicitly historical; current replacement accuracy is 90.62% SVM/90.39% hybrid. |
| Was reproducibility achieved? | Numeric repeat results were reproduced and selected hashes pinned; full byte-identical pickle reproducibility was not. |
| Are Docker and localhost enough for production? | No; trust/provisioning, secrets/roles/transport, false positives and operational gates remain. |
| Is the academic project complete? | Accepted scope and authorized refinements are complete per final reports; no extra mandatory phase is invented. |
| Is production approved? | No, production deployment remains NO-GO. |

**Technical answer pattern.** “This module does X because Y; function Z accepts A and produces B; its result connects to C; evidence D verifies the implemented scope; limitation E remains.” Use the earlier sections for formulas and concrete source traces rather than memorizing a general textbook answer disconnected from this repository.

## Evidence index and final scope boundaries

| Evidence | How to use it |
|---|---|
| [Selected replacement manifest](../ml/reproducibility/selected/replacement_manifest.json) | Exact counts, version/hash identities, seed, dimension and SVM metrics |
| [Current held-out runtime evaluation](../ml/reproducibility/selected/runtime_heldout_evaluation.json) | Actual SVM/hybrid/IF and explanation evaluation |
| [Source attribution](../ml/reproducibility/DATA_ATTRIBUTION.md) | Selected source and license context |
| [Qualified corpus receipt](../ml/reproducibility/corpus_qualification.json) | Selection/provenance limits |
| Trusted runtime receipt (private/historical reference not distributed) |96 runtime assertions and serial timing, not a new campaign |
| [Phase 16.5 final verification](PHASE_16_5_FINAL_VERIFICATION.md) | Latest November 25 closure supersedes pending historical sections within it |
| [Phase 17 completion](PHASE_17_COMPLETION.md) | Authorized UI/release-preparation scope and production limits |
| [Final product review](FINAL_PRODUCT_REVIEW.md) | Academic completion reconciliation and actual browser inspection |
| Final header/scroll evidence (private/historical reference not distributed) | Later targeted UI refinement; desktop/mobile input checks |
| [Refined desktop screenshot](screenshots/refined-header-independent-scroll-desktop.png) | Real current-layout browser capture from that verification |
| [Refined mobile header](screenshots/refined-mobile-header-mobile.png) | Real narrow-layout capture |
| Refined mobile drawer (private/historical reference not distributed) | Sidebar overflow/access evidence |
| Phase 17 operations (private/historical reference not distributed) | Deployment-preparation/isolated-release limits; not permission to change production |

Implemented: pages and endpoints documented above, auth/RBAC, SVM/rules/hybrid/optional IF/SHAP, minimized history/audit, guarded catalog operation and bounded monitoring/bridge. Historical/experimental: original artifact metrics, alternate supervised candidates, CRS/generated-data trial, earlier dataset reports. Schema-only or unsupported as full product flows: general policy editing, live model registry/promotion/training, attack-event-driven durable alert management, arbitrary report export, full SIEM/external notification, automatic retraining, general forgotten-password/MFA workflows. No universal HTTP inspection, all-dialect guarantee or automatic production SQL rewriting is claimed.

PHASE 16.5: COMPLETE (authoritative accepted report)

PHASE 17: COMPLETE (authoritative accepted report)

ACADEMIC PROJECT: COMPLETE for accepted scope; demonstration readiness is supported by existing acceptance/browser evidence and today's basic availability snapshot.

REMAINING MANDATORY PHASES: 0, per final original-plan reconciliation.

PRODUCTION DEPLOYMENT: NO-GO. Preserve 20.28% false-positive rate, permitted attack cases, security blockers, telemetry/storage limits and unverified general clean-host provisioning.
