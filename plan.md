> Publication context: this document describes its historical design/tooling scope. Current replacement-model results and accepted project status are in the root README and public completion summaries. Private evidence is not distributed.

# SQLShield – Development Master Plan & Implementation Checklist

**Project:** SQLShield – Intelligent Hybrid Machine Learning-Based SQL Injection Detection and Prevention Platform  
**Version:** 1.0  
**Status:** In Progress (Phase 0 Planning Completed, Awaiting Approval)  
**Methodology:** Incremental, Phase-Gated Engineering with Strict Validation & Approval  

---

## 1. Project Overview & Objectives

SQLShield is a comprehensive hybrid cybersecurity platform that detects, explains, and blocks SQL Injection (SQLi) attacks in real-time. By orchestrating deterministic pattern rules with supervised machine learning classifiers and out-of-distribution anomaly detection, SQLShield achieves sub-millisecond evaluation with minimal false-positive rates.

### Core Guarantees:
1. **Zero Untrusted Execution:** Payloads are never executed dynamically to assess threat levels.
2. **Safe Fallback:** If ML inference or services degrade, strict deterministic fallback policies safeguard data integrity.
3. **Defense in Depth:** The platform acts as an active security shield while mandating parameterized queries throughout all protected services.
4. **Explainability by Design:** Every detection includes human-readable evidence, matched rule IDs, and feature attribution summaries.

---

## 2. Phase-by-Phase Development Roadmap

| Phase | Title | Core Objective | Key Deliverables | Status |
|---|---|---|---|---|
| **Phase 0** | **Project Analysis & Planning** | Comprehensive requirements analysis, system architecture, module design, and master plan | `plan.md`, `architecture.md`, `checklist.md` | **COMPLETED & APPROVED** |
| **Phase 1** | **Project Initialization** | Initialize directory structure, Python virtual env, FastAPI backend skeleton, React Vite frontend skeleton, PostgreSQL config | Config files, `.env.example`, `requirements.txt`, `package.json`, `README.md` | **COMPLETED & VALIDATED** |
| **Phase 2** | **Dataset Collection & Exploration** | Curate candidate datasets (Mendeley, Kaggle, CSIC 2010), inspect distributions, lengths, duplicates, and provenance | `dataset_analysis.ipynb`, `dataset_documentation.md`, `dataset_quality_report.md` | **COMPLETED & APPROVED** |
| **Phase 3** | **Data Preprocessing & Feature Engineering** | Build reproducible pipeline for safe normalization, word/char TF-IDF, statistical numerical features, leakage-free splitting | Reusable modules, `preprocessing_analysis.ipynb`, 4 reports, test suite, serialized artifacts | **COMPLETED & VALIDATED** |
| **Phase 4** | **Supervised ML Model Development** | Train & benchmark Logistic Regression, Linear SVM, Random Forest, XGBoost. Calibrate probabilities and evaluate metrics | Model comparison notebook/script, serialized model artifacts, benchmark report | **COMPLETED & APPROVED** |
| **Phase 5** | **Rule-Based Detection Engine** | Implement independent, modular signature rules (Boolean, Union, Error, Time-based, Comments, Stacked, Obfuscations, DBMS-specific) | `ml/src/rules/`, catalog, evaluation report, comprehensive test suite | **COMPLETED & VALIDATED** |
| **Phase 6** | **Hybrid Detection Engine** | Combine rule score, ML probability, anomaly score into calibrated risk score [0-100] with configurable action policies | `hybrid_engine.py`, policy configuration schema, decision matrix validation | *Pending* |
| **Phase 7** | **Anomaly Detection & Explainable AI** | Implement Isolation Forest for novel patterns and SHAP / token importance explanations | `anomaly_detector.py`, `explainer.py`, XAI evaluation tests | *Pending* |
| **Phase 8** | **FastAPI Backend Development** | Build modular REST APIs for single/batch detection, alerts, events, analytics, models, policies, and JWT auth | FastAPI endpoints, Pydantic schemas, dependency injection, API tests | **COMPLETED & VALIDATED** |
| **Phase 9** | **PostgreSQL Integration & Auth** | Dual-engine asyncpg persistence, Argon2id auth, JWT rotation, RBAC, detection history, audit logging, Alembic migration | SQLAlchemy 2.x, Alembic `c5b1e9d8f7a2`, Repositories, 10 deliverables, 221 tests passing | **COMPLETED & VALIDATED** |
| **Phase 10** | **React Frontend Development** | Build modern SOC-style dashboard with 9 complete pages, dark mode, custom SVG visualizations, and full API integration | React + TypeScript SPA, components, API client, 16 test suites, 92 tests | **COMPLETED & VALIDATED** |
| **Phase 11** | **Integration & Prevention** | Create demo applications: controlled vulnerable fixture vs protected app with SQLShield ASGI Middleware | Demo web apps, middleware interceptor, end-to-end prevention verification | *Pending* |
| **Phase 12** | **Testing & Evaluation** | Comprehensive test execution: unit, integration, security, regression, latency benchmarks, false-positive analysis | Complete test suite, coverage reports, security audit report | *Pending* |
| **Phase 13** | **Deployment & Documentation** | Multi-container Docker Compose configuration, production readiness checks, user manuals, demonstration guide | `Dockerfile`s, `docker-compose.yml`, setup guides, demo walk-through video/guide | *Pending* |

---

## 3. Detailed Phase Breakdown & Acceptance Criteria

### Phase 0: Project Analysis and Planning (Completed & Approved)
- [x] Read and analyze complete `SQLShield_Project_Requirements_Document.docx`.
- [x] Inspect existing directory structure and verify environment.
- [x] Formulate high-level system architecture and detailed component breakdown.
- [x] Create comprehensive `architecture.md`.
- [x] Create master execution `plan.md` with implementation checklist.
- [x] Submit Phase 0 report and obtain user approval before Phase 1.

### Phase 1: Project Initialization (Completed & Validated)
- [x] Initialize standard repository directory layout (backend, ml, frontend, demo).
- [x] Configure Python virtual environment (`.venv`) and install dependencies from `backend/requirements.txt`.
- [x] Setup FastAPI backend structure with CORS, health endpoint, and Pydantic settings.
- [x] Initialize React + TypeScript frontend using Vite, typed API services, and modern SOC layout.
- [x] Spin up isolated PostgreSQL 16 container (`sqlshield-db`) on port 5432.
- [x] Configure SQLAlchemy 2.0 ORM models for all core entities.
- [x] Configure Alembic migrations and apply initial schema (`44d34a9250be_initial_schema`).
- [x] Setup `.env.example` with database, security, and ML artifact paths.
- [x] Configure `.gitignore` to prevent leaking datasets, weights, caches, and secrets.
- [x] Create comprehensive project `README.md`, Dockerfiles, and `docker-compose.yml`.
- [x] Validate end-to-end frontend-to-backend connectivity and test suites.

### Phase 2: Dataset Collection and Exploration (Completed & Approved)
- [x] Investigate and procure authentic public SQL injection candidate datasets:
  - Dataset A: Normal and Malicious SQLi (Mendeley Data `10.17632/sx84kj3xfz.1`, 64,172 rows, CC BY 4.0).
  - Dataset B: SQL Injection Attack Dataset (Mendeley Data `10.17632/mmc4sdmnrc.1`, 47,463 rows, CC BY 4.0).
  - Dataset C: CSIC 2010 HTTP Dataset (Permotion MLSec / CSIC, 97,065 HTTP requests, Research License).
  - Dataset D: Superviz25-SQL (Zenodo `10.5281/zenodo.17086037`, 1.05 GB total, 54,792 sample, MIT License).
- [x] Save read-only raw datasets with verified SHA-256 and MD5 checksums under `ml/data/raw/`:
  - `ml/data/raw/dataset_a/` (`Normal &Malicious SQLi.csv`, `metadata.json`)
  - `ml/data/raw/dataset_b/` (`SQLI_Dataset.csv`, `metadata.json`)
  - `ml/data/raw/dataset_c/` (`normalTrafficTraining.txt`, `normalTrafficTest.txt`, `anomalousTrafficTest.txt`, `metadata.json`)
  - `ml/data/raw/dataset_d/` (`dataset_sample.csv`, `metadata.json`)
- [x] Conduct comprehensive exploratory data analysis (EDA):
  - Class distribution (Dataset A: 59.7% Malicious, 40.3% Normal; Dataset B: 45.6% Malicious, 54.4% Benign).
  - Length statistics (Dataset A: min 1, mean 135.3, median 68.0, max 5,370).
  - Syntactic token profiling (SELECT, UNION, WHERE, SLEEP, comments `--`, `#`, `/*`, quotes).
  - Critical limitation discovery: Dataset B lacks raw text (only 18 pre-computed numerical features).
  - Abstraction layer distinction: Dataset C represents Layer-7 HTTP requests; Dataset D represents full database queries.
  - Data leakage risk assessment: Detailed risks of naive random splitting vs template-aware group splitting.
- [x] Generate required Phase 2 deliverables:
  - `ml/notebooks/dataset_analysis.ipynb` (Fully executed, reproducible Jupyter Notebook with visual figures and stats).
  - `ml/dataset_documentation.md` (Comprehensive provenance, licenses, schemas, label definitions, compatibility).
  - `ml/dataset_quality_report.md` (Quantitative quality metrics, missingness, duplicates, token frequencies, leakage risks).
  - `ml/dataset_selection_report.md` (Comparative evaluation matrix, primary and supplementary recommendations, Phase 3 roadmap).
  - Generated visualization artifacts in `ml/artifacts/eda/`.

### Phase 3: Data Preprocessing and Feature Engineering (Completed & Validated)
- [x] Implement robust, reversible, defensive text normalizer (`ml/src/preprocessing/text_normalizer.py`):
  - Bounded URL percent-decoding (depth $\le 3$ with cyclic loop termination).
  - Selective printable ASCII hexadecimal unescaping (`0x...` / `x'...'`).
  - Strict preservation of all SQL structural operators (`=`, `!=`, `<`, `>`, `<=`, `>=`, `;`, `'`, `"`, `--`, `/*`, `*/`, `#`).
  - Separation of `original_input`, `normalized_input`, and `decoded_input` representations.
- [x] Build dual TF-IDF vectorizers (`ml/src/preprocessing/tfidf_transformer.py`):
  - Word-level n-grams (1, 2) with custom SQL token preservation pattern `(?u)\b\w+\b|--|/\*|\*/|!=|<=|>=|<>|==|&&|\|\||[;='\"#()]` (5,000 features).
  - Character-level n-grams (3, 5) for sub-word obfuscations, comment-split bypasses, and transition patterns (10,000 features).
  - Strict sparse CSR representation preservation throughout.
- [x] Implement 52 domain numerical and structural features (`ml/src/preprocessing/feature_extractor.py`):
  - General text characteristics: length, word count, token length, uppercase/digit/special ratios, Shannon entropy.
  - SQL keyword occurrence indicators (2 aggregate + 23 individual: SELECT, UNION, WHERE, SLEEP, BENCHMARK, EXEC, etc.).
  - Structural delimiters and balance: quote parity, parentheses balance, comments, semicolon, comparison/logical operators.
  - Obfuscation indicators: URL encoding flags, hex literal flags, inline comment flags, consecutive whitespace, null-byte flags, case entropy.
- [x] Implement template-aware group partitioning and leakage prevention (`ml/src/preprocessing/group_splitter.py`):
  - Heuristic query template fingerprinting (literal masking to `0`, `'?'`, `HEX_LIT`) identifying 37,319 distinct groups.
  - Indivisible group-aware 70/15/15 stratified split across Dataset A (44,665 Train / 9,023 Val / 10,484 Test).
  - Audit verification: **Zero group overlap** ($0$) and **zero duplicate query leakage** ($0$) between all partitions.
  - Isolated fitting: TF-IDF vectorizers fitted strictly on training data; validation and test sets strictly isolated.
- [x] Build unified, serializable end-to-end preprocessing pipeline (`ml/src/preprocessing/preprocessing_pipeline.py`):
  - Reusable scikit-learn compatible pipeline with `fit()`, `transform()`, `process_single()`, `save()`, `load()`.
  - Serialized pipeline artifacts under `ml/artifacts/preprocessing/` (pipeline: 736 KB, vectorizers, metadata, config).
  - Processed data matrices stored under `ml/data/processed/dataset_a/` and `dataset_d/` (CSR NPZ + Parquet).
- [x] Develop comprehensive test suite (`ml/tests/`):
  - 16 test cases across 4 test modules passing with 100% success rate.
- [x] Generate all required Phase 3 documentation deliverables:
  - `ml/notebooks/preprocessing_analysis.ipynb` (Fully executed notebook with EDA, sparsity, and pipeline demo).
  - `ml/preprocessing_documentation.md` (Architecture, normalization decisions, TF-IDF specs, pipeline guide).
  - `ml/data_split_report.md` (Group counts, partition distributions, leakage audits, Dataset D strategy).
  - `ml/feature_documentation.md` (Comprehensive 52-feature catalog, types, formulas, and security context).
  - `ml/config/preprocessing_config.json` (Fitted hyperparameter specifications and random seed).

### Phase 4: Machine Learning Model Development
- [x] Train candidate models on training set (44,665 samples x 15,052 features):
  1. Logistic Regression (L2 regularization, sparse CSR solver, C=0.1, 1.0, 5.0, balanced).
  2. Linear SVM (Platt sigmoid calibration via GroupKFold(3) cross-validation on training groups).
  3. Random Forest (balanced class weights, depth=20 and 30, 100 trees).
  4. XGBoost (histogram tree method, log-loss binary objective, depth=6 and 8).
- [x] Evaluate models on validation set across all primary metrics:
  - Accuracy, Precision, Recall, F1-score, PR-AUC, ROC-AUC, False Positive Rate (FPR).
  - Confusion Matrix generation and Precision-Recall / ROC curve plots.
  - Real-time inference latency benchmark (P50, P90, P95, P99 single-query and batch).
- [x] Select champion model and optimize operating threshold:
  - Champion: Calibrated Linear SVM (`EXP-06-SVM-C1.0`) achieving PR-AUC 1.0000, F1 0.9985, FPR 0.30%.
  - Operating threshold locked at $\tau^* = 0.2100$ achieving benign FPR $\le 0.50\%$ target.
  - Evaluated **strictly once** on Dataset A Held-Out Test Set: **99.90% Accuracy, 99.85% Precision, 99.98% Recall, 99.91% F1, 0.1921% FPR (Target Met!)**.
  - Evaluated on Dataset D out-of-distribution diagnostic sample (46.01% detection recall across 54,792 INSERT attacks).
- [x] Persist model artifacts, metadata, and benchmark results:
  - Serialized champion model (`champion_model.joblib`), metadata (`champion_model_metadata.json`), model comparison (`model_comparison.json`), experiment log (`ml/experiment_results.csv`), and plots under `ml/artifacts/models/`.
  - Comprehensive documentation: `ml/model_training_documentation.md`, `ml/model_comparison_report.md`, `ml/model_selection_report.md`.
  - Fully executed interactive notebook: `ml/notebooks/model_training_analysis.ipynb`.

### Phase 5: Rule-Based Detection Engine (Completed & Validated)
- [x] Implement modular, deterministic rule engine architecture (`ml/src/rules/`):
  - `rule_base.py`: `Severity` enum, `RuleCategory` enum, `RuleMatch` dataclass, and `BaseRule` class.
  - `rule_result.py`: `EngineResult` dataclass with aggregate metadata and execution timing.
  - `rule_config.py`: `RuleEngineConfig` supporting category filtering, rule toggling, DBMS scoping, and max length bounds.
  - `normalization.py`: `RuleNormalizer` with bounded multi-layer URL decoding (depth $\le 3$), printable hex unescaping, and inline comment desugaring.
  - `evidence_extractor.py`: Character offset locator (`start_offset`, `end_offset`), credential redactor (`password=***REDACTED***`), and snippet formatter.
  - `rule_registry.py`: Central `RuleRegistry` enforcing unique rule IDs and providing multi-criteria querying.
  - `rule_engine.py`: Single and batch analysis engine with nanosecond execution timing and zero DB dependencies.
- [x] Implement comprehensive 15-rule catalog across 9 categories (`ml/src/rules/rule_categories/`):
  - `RULE-SQLI-001` (Boolean Tautology: `OR 1=1`, `'a'='a'`, `OR TRUE`)
  - `RULE-SQLI-002` (UNION SELECT and column probing)
  - `RULE-SQLI-003` (SQL Comment query truncation: `--`, `#`, unclosed `/*`)
  - `RULE-SQLI-004` (Stacked queries & multi-statements outside string quotes: `; DROP`, `; DELETE`)
  - `RULE-SQLI-005` (Time-based blind delay primitives: `SLEEP`, `BENCHMARK`, `pg_sleep`, `WAITFOR DELAY`, `GET_LOCK`)
  - `RULE-SQLI-006` (Error-inducing functions: `EXTRACTVALUE`, `UPDATEXML`, `EXP`, `GTID_SUBSET`, forced subquery casting)
  - `RULE-SQLI-007` (Encoded & obfuscated payloads: hex in SQL context, URL-encoded delimiters, `CHAR()` chains)
  - `RULE-SQLI-008` (MySQL-specific: `/*!50000...*/` executable comments, `LOAD_FILE`, `INTO OUTFILE`)
  - `RULE-SQLI-009` (MSSQL-specific: `xp_cmdshell`, `sp_executesql`, `OPENROWSET`)
  - `RULE-SQLI-010` (Oracle-specific: `UTL_HTTP`, `UTL_FILE`, `DBMS_PIPE.RECEIVE_MESSAGE`)
  - `RULE-SQLI-011` (PostgreSQL-specific: `COPY ... FROM PROGRAM`, `pg_read_file`, `lo_import`)
  - `RULE-SQLI-012` (Quote and parenthesis breakout structures: `') AND`, `") OR`, `") AS alias WHERE`)
  - `RULE-SQLI-013` (Suspicious extraction primitives: `MAKE_SET`, `ELT`, `ORD(MID())`, `2*(IF((SELECT...)))`)
  - `RULE-SQLI-014` (LIKE operator tautologies: `AND 2532 LIKE 2532` equaltolike tamper)
  - `RULE-SQLI-015` (Inline comment evasion: `/**/(` comment before parentheses, keyword splitting)
- [x] Evaluate false-positive resistance against benign queries (`ml/tests/rules/test_false_positives.py`):
  - 100% Specificity (0 false positives across 20 realistic, complex benign SQL queries).
- [x] Benchmark and evaluate coverage on Dataset D diagnostic sample (54,792 queries):
  - Achieved **86.79% recall** (47,552 / 54,792 attacks detected, catching **+22,341 attacks** missed by ML alone).
- [x] Benchmark latency and throughput performance:
  - Single query P50: 0.053 ms (short), 0.161 ms (medium), 0.689 ms (long). Throughput up to 15,622 queries/sec.
  - Batch throughput: 1,737.4 queries/sec (0.554 ms/query).
- [x] Author all documentation deliverables:
  - `ml/rules_documentation.md`, `ml/rule_catalog.md`, `ml/rule_evaluation_report.md`, `ml/phase5_completion_report.md`.
- [x] Complete test suite passing:
  - 54 new Phase 5 rule tests passing; 92 total project ML tests passing with 100% success.

### Phase 6: Hybrid Detection Engine (Completed & Validated)
- [x] Implement modular hybrid architecture (`ml/src/hybrid/`):
  - `ml_adapter.py`: `MLModelAdapter` with safe artifact loading, probability extraction, operating threshold $\tau^* = 0.21$, and graceful failure containment.
  - `rule_adapter.py`: `RuleEngineAdapter` wrapping Phase 5 `RuleEngine` with severity base scoring and category diversity extraction.
  - `evidence_merger.py`: `EvidenceMerger` consolidating overlapping character spans and classifying primary, supporting, and conflicting signals.
  - `risk_scorer.py`: `HybridRiskScorer` implementing Priority-Aware Soft-Max Fusion preventing artificial signal dampening.
  - `decision_engine.py`: `DecisionEngine` evaluating deterministic overrides and policy thresholds into `ALLOW`, `MONITOR`, `REVIEW`, and `BLOCK`.
  - `hybrid_engine.py`: `HybridDetectionEngine` public entry point with `analyze()` and `analyze_batch()`.
  - `risk_result.py`: Unified JSON-serializable result contracts with structured metadata and execution timing.
- [x] Implement Priority-Aware Soft-Max risk scoring formula:
  $$\text{BaseScore} = \max(\text{MLScore}, \text{RuleScore})$$
  $$\text{Synergy} = \min(15.0, 0.15 \times \min(\text{MLScore}, \text{RuleScore})) + 0.15 \times \text{CategoryBonus}$$
  $$\text{Score} = \min(100.0, \max(0.0, \text{BaseScore} + \text{Synergy}))$$
- [x] Enforce deterministic high-severity override policy:
  - High-confidence ($\ge 0.90$) matches on CRITICAL rules (`RULE-SQLI-002`, `004`, `005`, `008`, `009`, `010`, `011`) force immediate `BLOCK`.
- [x] Implement decision policy mapping:
  - $0.0 - 19.9 \rightarrow$ **ALLOW**
  - $20.0 - 39.9 \rightarrow$ **MONITOR**
  - $40.0 - 69.9 \rightarrow$ **REVIEW**
  - $70.0 - 100.0 \rightarrow$ **BLOCK**
- [x] Comprehensive evaluation on Dataset A (Validation & Locked Test Set):
  - Validation (9,023 samples): **99.21% Accuracy, 98.78% Precision, 99.91% Recall, 99.34% F1, 1.80% FPR**.
  - Held-Out Test (10,484 samples, evaluated strictly once): **99.23% Accuracy, 98.76% Precision, 99.86% Recall, 99.31% F1, 1.56% FPR, 0.999960 ROC-AUC, 0.999968 PR-AUC**.
- [x] Out-of-Distribution Diagnostic Evaluation on Dataset D (54,792 samples):
  - Four-way overlap identity satisfied: $\text{Both } (24,191) + \text{Rules Only } (22,725) + \text{ML Only } (1,020) + \text{Neither } (6,856) = 54,792$.
  - Rules incremental gain over ML: **+22,725 attacks (+41.48% absolute recall gain)**.
  - ML incremental gain over rules: **+1,020 attacks (+1.86% absolute recall gain)**.
  - Hybrid diagnostic recall: **87.09% (47,719 attacks caught)** vs 46.01% for ML alone.
- [x] Latency and batch throughput benchmarking (QPS reconciled):
  - Single-query latency: ML: 6.49 ms; Rules: 0.34 ms; Hybrid End-to-End: 6.95 ms (P50: 6.44 ms, P95: 10.71 ms).
  - Batch throughput: **1,688.47 QPS** (batch size 100) and **1,880.69 QPS** (batch size 500).
- [x] Fault tolerance & degraded mode handling:
  - ML-only mode, Rule-only mode, and both-unavailable handling (returns `REVIEW` with warning, never `ALLOW`).
- [x] Complete documentation deliverables:
  - `ml/phase6_full_evaluation_report.md`, `ml/hybrid_engine_documentation.md`, `ml/hybrid_risk_scoring_documentation.md`, `ml/hybrid_disagreement_analysis.md`, `ml/phase6_completion_report.md`.
- [x] Full test suite passing:
  - 156 of 156 tests passing ($100\%$ pass rate across Phase 3, Phase 4, Phase 5, and Phase 6).

### Phase 7: Anomaly Detection and Explainable AI (Completed & Validated)
- [x] Implement unsupervised Anomaly Detection using Isolation Forest (`ml/src/anomaly/`):
  - `anomaly_config.py`: Configuration with $n=100$ estimators, $\gamma=0.05$ contamination, $52$ engineered features.
  - `anomaly_result.py`: Standardized `AnomalyDetectionResult` exposing `raw_score`, paper score $s(x, n) \in [0.0, 1.0]$, `normalized_score` $[0.0, 1.0]$, `is_anomaly`, threshold ($s^* = 0.5042$), and top z-score deviating features.
  - `isolation_forest_detector.py`: `IsolationForestDetector` core class with safe artifact loading, single/batch prediction, score normalization, and outlier detection.
  - `train_isolation_forest.py`: Offline training pipeline fitted strictly on Dataset A training partition (44,665 samples) without target labels.
  - Model serialization to `ml/artifacts/anomaly/isolation_forest_model.joblib` and `isolation_forest_metadata.json`.
- [x] Implement Explainable AI using SHAP (`ml/src/explainability/`):
  - `shap_config.py`: Explainer hyperparameters and background dataset configuration.
  - `explanation_result.py`: `FeatureAttribution`, `QueryExplanationResult`, and `GlobalFeatureImportance` contracts.
  - `shap_explainer.py`: `SQLShieldSHAPExplainer` wrapping ensemble linear surrogate ($\bar{w}, \bar{b}$) across calibrated folds with exact mathematical additivity: $|\sum \phi_i + \phi_0 - \bar{f}(x)| < 10^{-14}$.
  - Generates top positive drivers (pushing malicious), top negative drivers (anchoring benign), and human-readable narrative explanations without claiming proof of attack.
  - `generate_shap_artifacts.py`: Offline global importance calculator and summary chart generator (`global_importance.json`, `shap_summary_plot.png`, `representative_explanations.json`).
- [x] Integrate Anomaly Detection into Hybrid Engine in Observation Mode (`ml/src/hybrid/`):
  - `anomaly_adapter.py`: Modular `AnomalyDetectorAdapter` implementing fault-tolerant execution.
  - `hybrid_engine.py`: Runs anomaly detection alongside ML and Rules in **Observation Mode**; preserves Phase 6 risk scores, weights, and policy decisions 100% unaltered.
  - Fault tolerance: Anomaly failure or missing artifact is caught gracefully, leaves decision intact, and returns degraded status.
- [x] Comprehensive evaluation & benchmarking:
  - Held-out test set: **98.45% Precision, 99.83% Specificity, 0.17% FPR, 37,402 QPS batch throughput**.
  - Diagnostic Dataset D: Flags **52,626 / 54,792 (96.05%)** samples as structural anomalies, catching zero-day style structural outliers.
  - Performance benchmarks: ML single: 4.38 ms; Rules single: 0.11 ms; Hybrid single: 4.59 ms; IF batch: **2,772.8 QPS**; Hybrid observation batch: **394.7 QPS**; SHAP: 26.8 ms single.
- [x] Complete documentation deliverables:
  - `ml/phase7_completion_report.md`
  - `ml/phase7_anomaly_detection_documentation.md`
  - `ml/phase7_shap_explainability_documentation.md`
  - `ml/phase7_evaluation_report.md`
  - `ml/phase7_architecture_update.md`
- [x] Full test suite passing:
  - **171 of 171 tests passing (100% pass rate across Phase 3, Phase 4, Phase 5, Phase 6, and Phase 7).**

### Phase 8: FastAPI Backend Development and ML Integration (Completed & Validated)
- [x] Implement layered FastAPI backend architecture (`backend/app/`):
  - `core/config.py`: Thresholds (20/40/70), risk weights (0.70 ML / 0.30 Rule / 0.00 Anomaly), max query length (8192), max batch size (100).
  - `core/middleware.py`: `RequestIDAndTimingMiddleware` (`X-Request-ID`, `X-Process-Time-Ms`), `RateLimitMiddleware` (sliding-window 120 req/min per IP, HTTP 429 with `Retry-After: 60`).
  - `schemas/`: Pydantic v2 validation models (`HealthResponse`, `ReadinessResponse`, `DetectionRequest`, `DetectionResponse`, `BatchDetectionRequest`, `BatchDetectionResponse`, `ExplainRequest`, `ExplainResponse`, `RuleCatalogResponse`, `ModelInfoResponse`).
  - `services/detection_service.py`: Singleton `DetectionService` managing single-load lifespan initialization, graceful degradation, and model isolation.
  - `api/v1/`: Versioned API routers (`/health`, `/ready`, `/detect`, `/detect/batch`, `/explain`, `/rules`, `/models`).
  - `main.py`: Lifespan context manager, global exception sanitization, and OpenAPI documentation (`/docs`, `/redoc`, `/openapi.json`).
- [x] Integrate all detection capabilities directly in-process:
  - Phase 4 Calibrated Linear SVM ($\tau^* = 0.21$, 15,052 features).
  - Phase 5 Deterministic Rule Engine (15 registered rules, 36 compiled regexes).
  - Phase 6 Priority-Aware Soft-Max Hybrid Scorer and Policy Engine (ALLOW, MONITOR, REVIEW, BLOCK).
  - Phase 7 Isolation Forest Anomaly Detector in Observation Mode ($\nu = 0.05$, weight = 0.00).
  - Phase 7 SHAP explainer on uncalibrated linear decision margin $\bar{f}(x) = \bar{w}^T x + \bar{b}$.
- [x] Threadpool execution for CPU-bound ML and regex workloads (`run_in_threadpool`).
- [x] Strict security controls and text-only analysis (zero database SQL execution).
- [x] Empirical performance benchmarking (`scratch/benchmark_phase8_api.py`):
  - Liveness `/health`: 5.71 ms Mean, 175.0 QPS.
  - Readiness `/ready`: 6.77 ms Mean, 147.7 QPS.
  - Single detection `/detect`: 28.78 ms Mean (21.26 ms ML engine, 7.52 ms framework overhead), 34.6 QPS.
  - Vectorized batch `/detect/batch`: 1.53 ms/query at batch 100, 652.1 effective queries/sec (18.8x speedup).
  - SHAP explainability `/explain`: 55.48 ms median, 11.93 QPS.
- [x] Comprehensive testing:
  - 202 of 202 total tests passing (31 backend tests + 171 ML tests, 100% pass rate).
  - Ruff linting checks pass with 0 errors.
- [x] Complete documentation deliverables:
  - `ml/phase8_completion_report.md`
  - `ml/phase8_backend_architecture.md`
  - `ml/phase8_api_documentation.md`
  - `ml/phase8_testing_report.md`
  - `ml/phase8_performance_report.md`
  - `ml/phase8_benchmark_results.json`

### Phase 9: PostgreSQL Integration, Authentication & Persistent Storage (Completed & Validated)
- [x] Implement dual-engine database layer (`backend/app/db/session.py`):
  - Asynchronous engine via `asyncpg` (`postgresql+asyncpg://`) with connection pooling for FastAPI runtime.
  - Synchronous engine via `psycopg2` (`postgresql://`) for Alembic migrations.
  - `NullPool` integration for isolated test runner execution without cross-loop proactor errors.
- [x] Configure versioned database migrations via Alembic:
  - Baseline migration: `44d34a9250be` (Phase 1).
  - Phase 9 migration: `c5b1e9d8f7a2` adding `full_name` and `last_login_at` to `admin_users`, adding `user_id` FK and `request_id` to `detection_logs`, and creating `refresh_tokens`.
  - Verified migration upgrade to head, current status check, and reversible downgrade.
- [x] Implement secure authentication with RFC 9106 Argon2id and JWT:
  - Argon2id password hashing ($m=64\text{ MiB}, t=2, p=2, \text{salt}=16\text{ bytes}$) via `argon2-cffi`.
  - HMAC-SHA256 JWT access tokens (60-minute lifetime).
  - Stateful cryptographic refresh token rotation and replay detection in `refresh_tokens` table.
  - Initial administrator bootstrap workflow (`init_db.py`).
- [x] Implement Role-Based Access Control (RBAC):
  - 5 roles (`admin`, `analyst`, `developer`, `ml_engineer`, `viewer`) and 10 granular permissions.
  - Enforced via FastAPI dependencies (`get_current_user`, `require_role`, `require_permission`).
  - IDOR prevention and self-lockout safeguards (admin cannot demote/deactivate own account).
- [x] Implement detection history persistence with strict privacy:
  - Submissions to `/detect` and `/detect/batch` are persistently logged to `detection_logs`.
  - Default privacy policy: `STORE_RAW_PAYLOADS = False`. Raw queries redacted (`[REDACTED_BY_POLICY]`).
  - SHA-256 query fingerprinting (`input_hash`) and IP hashing (`client_ip_hash`).
  - Resilient persistence boundaries: database failure logs a warning without interrupting detection response or altering verdict.
- [x] Implement SOC audit logging (`audit_logs`):
  - Append-only audit records for logins, logouts, token refresh, user creation, role changes, and record deletion.
  - Automated credential sanitization preventing password or token leakage in metadata.
- [x] Implement and test 13 REST API endpoints across auth, users, history, and audit logs.
- [x] Full test suite passing:
  - **221 of 221 total tests passing (100% pass rate: 171 ML tests + 50 Backend tests).**
- [x] Complete documentation deliverables:
  - `ml/phase9_completion_report.md`
  - `ml/phase9_database_architecture.md`
  - `ml/phase9_er_diagram.md`
  - `ml/phase9_authentication_documentation.md`
  - `ml/phase9_api_documentation.md`
  - `ml/phase9_migration_report.md`
  - `ml/phase9_security_report.md`
  - `ml/phase9_testing_report.md`
  - `ml/phase9_performance_report.md`

### Phase 10: React Frontend Development (Completed & Validated)
- [x] Build SOC-grade cybersecurity platform in React 18.3.1 + TypeScript 5.4.5 + Vite 5.3.1:
  1. **SOC Operations Dashboard (`DashboardPage.tsx`):** Real-time telemetry, genuine health/readiness from `/health` and `/ready`, 5 KPI summary cards, Subsystem Engine Health Matrix, and Threat Distribution Analytics.
  2. **Detection Playground (`DetectionPage.tsx`):** Interactive SQL query analyzer with 8,192 character counter, 5 attack presets, DBMS context selector, radial RiskMeter gauge, and detailed subsystem breakdown.
  3. **Batch Detection (`BatchDetectionPage.tsx`):** High-throughput multi-query evaluator (up to 100 queries) with sample loader, batch KPI summary cards, and filterable results table.
  4. **Detection History Explorer (`HistoryPage.tsx`):** Server-paginated query log explorer consuming `/history` with verdict filtering and administrative deletion.
  5. **Forensic Inspection View (`DetectionDetailPage.tsx`):** Forensic inspection showing Detection UUID, HMAC-SHA256 IP hash, input hash, redacted raw sample, and component breakdown.
  6. **SHAP Explainability Studio (`ExplainabilityPage.tsx`):** On-demand linear feature attribution explorer with Top-K selector and mathematical attribution banner ($f(x) = w^T x + b$).
  7. **Rules Catalog (`RulesPage.tsx`):** Searchable and filterable catalog of all 15 deterministic detection rules (`RULE-001` through `RULE-015`).
  8. **Model Information (`ModelsPage.tsx`):** Technical architecture specifications for all 4 subsystems, Phase 6 hybrid fusion formula ($0.70 \cdot S_{\text{ml}} + 0.30 \cdot S_{\text{rule}} + 0.00 \cdot S_{\text{anomaly}}$), 4 decision thresholds, and offline benchmark disclaimer.
  9. **Authentication & User Management (`LoginPage.tsx`, `ProfilePage.tsx`, `UsersPage.tsx`, `AuditLogsPage.tsx`):** In-memory access token security, sessionStorage single-use refresh token rotation, single-flight refresh mutex, session epoch protection, RBAC permission route guards, self-demotion prevention, and immutable audit logs.
- [x] Responsive layout across 1440px desktop, 1280px laptop, 768px tablet, and 375px mobile viewports.
- [x] Complete Vitest testing: 92 of 92 tests passing across 16 test files (100% pass rate).
- [x] TypeScript compilation: `npx tsc --noEmit` exits with code 0 (zero errors).
- [x] Production build: `npm run build` exits with code 0 (bundle generated in 5.41s).
- [x] Backend regression suite: 59 of 59 tests passing (zero regressions).
- [x] Multi-stage Docker build & Nginx deployment: HTTP 200 on port 3000, proxied health/readiness operational.
- [x] Complete documentation deliverables:
  - `ml/phase10_completion_report.md`
  - `ml/phase10_ui_implementation_report.md`
  - `ml/phase10_api_integration_report.md`
  - `ml/phase10_authentication_security_report.md`
  - `ml/phase10_rbac_verification_report.md`
  - `ml/phase10_dashboard_data_integrity_report.md`
  - `ml/phase10_responsive_testing_report.md`
  - `ml/phase10_frontend_testing_report.md`
  - `ml/phase10_docker_verification_report.md`
  - `frontend/README.md`
  - `plan.md`

### Phase 11: Integration and Prevention Demonstration
- [x] Implement a separate loopback-only protected catalog application in `demo/protected_app`.
- [x] Authenticated fail-closed detector gateway with bounded transport and authoritative response validation.
- [x] Parameterized disposable SQLite lookup after explicit healthy ALLOW/MONITOR only.
- [x] Execution-spy and in-memory SQLite tests prove blocked/held/failed requests never invoke the protected operation.
- [x] Minimal safe UI, configuration/startup documentation, isolated CI selection and implementation report.
- Intentionally vulnerable application excluded by the approved Phase 11 scope.
- Real detector/model, proxy/TLS and deployed end-to-end verification remain pending;
  source-level implementation is not a production-readiness claim. See `PHASE11_IMPLEMENTATION.md`.

### Phase 12: Testing and Evaluation
- [ ] Execute comprehensive test suite:
  - Unit tests (>85% code coverage across backend core).
  - API endpoint integration tests.
  - Regression testing on 500+ diverse SQLi payloads and 500+ benign complex inputs.
  - False positive and false negative analysis report.
  - Latency and throughput benchmarks under simulated load.

### Phase 13: Deployment and Documentation
- [ ] Write multi-stage Dockerfiles for backend and frontend.
- [ ] Write `docker-compose.yml` orchestrating PostgreSQL, Backend API, and Frontend UI.
- [ ] Document full system setup in `README.md`.
- [ ] Document API reference, Model Training playbook, and Security Architecture.
- [ ] Prepare live project demonstration script.

---

## 4. Initial Implementation Checklist

- [x] **Phase 0: Project Analysis and Planning**
- [x] **Phase 1: Project Initialization**
- [x] **Phase 2: Dataset Collection and Exploration**
- [x] **Phase 3: Data Preprocessing and Feature Engineering**
- [x] **Phase 4: Machine Learning Model Development**
- [x] **Phase 5: Rule-Based Detection Engine**
- [x] **Phase 6: Hybrid Detection Engine**
- [x] **Phase 7: Anomaly Detection and Explainable AI**
- [x] **Phase 8: FastAPI Backend Development**
- [x] **Phase 9: PostgreSQL Integration, Authentication & Persistent Storage**
- [ ] **Phase 10: React Frontend Development**
- [ ] **Phase 11: Integration and Prevention**
- [ ] **Phase 12: Testing and Evaluation**
- [ ] **Phase 13: Deployment and Documentation**


## Owner-authorized Phase 17 - November 25, 2026

The original plan above defines Phases 0-13, not a Phase17. Later implementation
and Phase16.5 runtime evidence supersede stale planning checkboxes only within their
recorded scopes. The owner explicitly authorized Phase17 deployment preparation,
light enterprise UI and product finalization on November25.

- [x] Shared light design tokens, branding/favicon and local-font presentation.
- [x] Responsive shell/login and consistent existing pages, preserving route/RBAC.
- [x] Real-data dashboard/detection/SHAP/monitoring/history/audit presentation.
- [x] Verified isolated frontend release and frontend-only rollback preparation.
- [x] README, architecture/API/training references and demonstration workflow.
- [x] Targeted TypeScript/build/frontend/browser checks and real screenshots.

See [Phase17 acceptance/evidence](docs/PHASE_17_COMPLETION.md) and
isolated operations (private/historical reference not distributed). **Phase16.5 COMPLETE;
Phase17 COMPLETE; professional UI redesign COMPLETE; production deployment NO-GO.**
No subsequent mandatory numbered phase is defined here. Historical test totals,
coverage targets and original dataset metrics are not newly verified measurements.
Original production default credentials, privilege/exposure and the replacement's
20.28% false-positive rate remain documented release limitations.
