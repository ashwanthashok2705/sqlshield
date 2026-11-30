> Publication context: this document describes its historical design/tooling scope. Current replacement-model results and accepted project status are in the root README and public completion summaries. Private evidence is not distributed.

# SQLShield – System Architecture Document

**Version:** 1.0  
**Status:** Architecture Baseline  
**Project:** SQLShield – Intelligent Hybrid Machine Learning-Based SQL Injection Detection and Prevention Platform  
**Authors:** Senior AI/ML Engineer & Cybersecurity Architect  

---

## 1. Executive Architecture Summary

SQLShield is an enterprise-grade, defense-in-depth cybersecurity platform engineered to detect, explain, log, and prevent SQL Injection (SQLi) attacks in web applications and database interfaces. It implements a **Hybrid Detection Architecture** that synergistically merges deterministic signature/rule-based heuristics with probabilistic supervised machine learning and unsupervised anomaly detection.

The implemented Phase 12 gateway protects explicit application-operation boundaries.
Applications supply untrusted inputs to an authenticated detection client and invoke
protected callbacks only through a scoped authorization context after a healthy
**ALLOW** or **MONITOR** result. **REVIEW**, **BLOCK**, degradation and failures deny
that callback. It does not automatically intercept every database call. Application
authorization, parameterized SQL and least-privilege credentials remain required.
The diagrams below describe the broader architecture; verified source behavior and
runtime limitations are detailed in `PHASE12_GATEWAY_IMPLEMENTATION.md`.

```
                  +-------------------------------------------------------------+
                  |                     Client / Browser                        |
                  +-------------------------------------------------------------+
                                      |                     |
                     Protected Traffic|                     | SOC Analyst / Admin
                                      v                     v
                  +-----------------------+     +-------------------------------+
                  | Demo Web Application  |     | React + TS Security Dashboard |
                  |  (FastAPI Endpoint)   |     |  (Vite + Recharts / Lucide)   |
                  +-----------------------+     +-------------------------------+
                              |                                 |
                     ASGI / Middleware                          | REST APIs & WS
                              v                                 v
        +-------------------------------------------------------------------------------+
        |                            SQLShield Backend Service                           |
        |                                (FastAPI Core)                                 |
        +-------------------------------------------------------------------------------+
        |                                                                               |
        |  +---------------------+   +---------------------+   +---------------------+  |
        |  |  Request Inspector  |-->| Preprocessing Engine|-->| Feature Engineering |  |
        |  |  (Bounds & Decoder) |   |  (Safe Normalizer)  |   | (TF-IDF + Structural|  |
        |  +---------------------+   +---------------------+   +---------------------+  |
        |                                                                 |             |
        |                                                                 v             |
        |  +-------------------------------------------------------------------------+  |
        |  |                         Hybrid Detection Engine                         |  |
        |  |                                                                         |  |
        |  |  +--------------------+  +--------------------+  +--------------------+ |  |
        |  |  | Rule-Based Engine  |  |   Supervised ML    |  |  Anomaly Detector  | |  |
        |  |  | (Deterministic SQLi|  | (XGBoost / LogReg /|  | (Isolation Forest  | |  |
        |  |  |  Signatures & AST) |  |  Linear SVM / RF)  |  |   Unseen Patterns) | |  |
        |  |  +--------------------+  +--------------------+  +--------------------+ |  |
        |  |            \                       |                      /             |  |
        |  |             +----------------------+---------------------+              |  |
        |  |                                    v                                    |  |
        |  |                  +-----------------------------------+                  |  |
        |  |                  |    Risk Scoring & Policy Engine   |                  |  |
        |  |                  | (Calibrated Risk [0-100] & Action)|                  |  |
        |  |                  +-----------------------------------+                  |  |
        |  |                                    |                                    |  |
        |  |                  +-----------------------------------+                  |  |
        |  |                  |  Explainable AI (SHAP / Tokens)   |                  |  |
        |  |                  +-----------------------------------+                  |  |
        |  +-------------------------------------------------------------------------+  |
        |                                       |                                       |
        |                                       v                                       |
        |  +---------------------+   +---------------------+   +---------------------+  |
        |  | Policy Enforcer     |   | Alert & Audit Log   |   | Model Registry      |  |
        |  | (Allow/Review/Block)|   | (PII Redaction/Hash)|   | (Metadata & Metrics)|  |
        |  +---------------------+   +---------------------+   +---------------------+  |
        +-------------------------------------------------------------------------------+
                                                |
                                                v
                  +-------------------------------------------------------------+
                  |                 PostgreSQL Relational Store                 |
                  |  (admin_users, detection_logs, attack_events, alerts, etc.) |
                  +-------------------------------------------------------------+
```

---

## 2. Core Architectural Principles

1. **Defense in Depth:** The ML detection engine serves as an active barrier and telemetry sensor, but **never** as an excuse to relax secure coding. The protected application enforces parameterized SQL queries (`prepared statements`) regardless of detection decisions.
2. **Deterministic & Probabilistic Synergy:**
   - Obvious, high-confidence exploits (e.g. `UNION SELECT`, stacked queries, tautological `OR 1=1 --`) match high-severity deterministic rules for sub-millisecond blocking.
   - Subtle, obfuscated, or evasion-crafted variants (e.g., whitespace bypass, hex/unicode alterations, novel boolean expressions) are caught by the supervised ML classifier.
   - Novel or out-of-distribution inputs trigger the anomaly detector as an informational / review signal.
3. **Zero Untrusted Execution:** No untrusted SQL input is ever executed dynamically to determine its safety.
4. **Data Minimization & Privacy:** Raw payloads are hashed (SHA-256) and sensitive parts redacted prior to audit logging to prevent secondary credential leakage or PII exposure in security telemetry.
5. **Decoupled Configuration & Policies:** Rule weights, risk scoring parameters, thresholds, and action policies are maintained in database configuration and environment overrides—never hardcoded into model or inspection code.
6. **Reproducibility & Traceability:** Preprocessing scalers, vectorizers, and ML models are versioned and bundled. Every prediction references its specific `model_version`, `policy_version`, and `preprocessing_version`.

---

## 3. High-Level System Components & Responsibilities

### 3.1 Request Inspector & Safe Normalizer (`sqlshield.core.inspector`)
- **Input Validation:** Enforces strict payload size constraints (e.g. 8KB max length) and structural schema validation.
- **Safe Decoding:** Handles bounded multi-layer decoding (URL encoding `%20`, Unicode representations, Hex encodings) without recursive expansion traps.
- **Context Tagging:** Labels input origin context: `http_parameter`, `form_field`, `json_value`, or `sql_query`.

### 3.2 Preprocessing & Feature Engineering Pipeline (`sqlshield.ml.features`)
- **Text Features:** Dual TF-IDF representations:
  - Word n-grams (1-2) with a custom SQL-aware tokenizer that preserves SQL operators (`=`, `<`, `>`, `!=`, `--`, `/*`, `;`).
  - Character n-grams (2-5) to capture token fragments and obfuscation tactics.
- **Structural & Statistical Numerical Features:**
  - Length and token count.
  - Character entropy (Shannon entropy to catch obfuscated/hex strings).
  - Special character ratios (quotes `'`, `"`, backticks, semicolons, dashes, slashes, percent, parentheses).
  - SQL keyword frequency metrics (e.g., `SELECT`, `UNION`, `DROP`, `INSERT`, `EXEC`, `WAITFOR`, `SLEEP`, `INFORMATION_SCHEMA`).
  - Arithmetic and logical operator density (`AND`, `OR`, `XOR`, `NOT`, `LIKE`, `||`, `&&`).
- **Pipeline Preservation:** Sklearn `ColumnTransformer` / `Pipeline` fitted exclusively on training data and exported as a serialized, immutable artifact for inference.

### 3.3 Rule-Based Detection Engine (`sqlshield.rules.engine`)
- **Signature Catalog:** Formatted with standardized rule identifiers:
  - `RULE-SQLI-BOOL`: Boolean tautologies and logic inversion (`OR 1=1`, `'a'='a'`, `LIKE '%'`).
  - `RULE-SQLI-UNION`: Union-based injections (`UNION SELECT`, `UNION ALL SELECT`).
  - `RULE-SQLI-ERR`: Error-based payloads (`CONVERT`, `CAST`, `EXTRACTVALUE`, `UPDATEXML`).
  - `RULE-SQLI-TIME`: Time-based blind payloads (`SLEEP()`, `BENCHMARK()`, `pg_sleep()`, `WAITFOR DELAY`).
  - `RULE-SQLI-STACK`: Stacked queries and multi-statement separators (`; DROP`, `; INSERT`).
  - `RULE-SQLI-COMM`: Comment boundary delimiters (`--`, `/*...*/`, `#`, `;--`).
  - `RULE-SQLI-OBFUSC`: Obfuscation methods (inline comments `UN/**/ION`, string concatenation `CHAR()`, hex literals `0x...`).
- **Outputs:** Matched Rule IDs, highest severity, combined rule confidence score $[0.0, 1.0]$, and safe redacted evidence snippet.

### 3.4 Supervised ML Classification Engine (`sqlshield.ml.predictor`)
- Evaluates models trained and benchmarked across candidate algorithms:
  1. Logistic Regression (calibrated linear baseline).
  2. Linear Support Vector Machine (with Platt scaling / probability calibration).
  3. Random Forest (ensemble decision trees).
  4. XGBoost (gradient boosted trees, primary candidate for structured/dense features).
- Produces a calibrated probability $P_{\text{SQLi}} \in [0.0, 1.0]$.
- Provides latency tracking and model metadata tagging.

### 3.5 Anomaly Detection Engine (`sqlshield.ml.anomaly`)
- Implements Isolation Forest trained exclusively on benign / normal request patterns.
- Yields a normalized anomaly score $S_{\text{anomaly}} \in [0.0, 1.0]$.
- Categorizes novel, out-of-distribution inputs for security analyst review without erroneously conflating "novel" with "confirmed attack".

### 3.6 Current Hybrid Scoring Contract

Normal fusion uses `max(100 * P_malicious, rule_score)`, plus synergy
`min(15, 0.15 * min(100 * P_malicious, rule_score))` and a category bonus
`0.15 * min(15 * extra_categories, 30)`, clamped to [0,100]. The rule adapter
also incorporates its configured category bonus into `rule_score` before fusion.
Anomaly detection is observation-only. ML-only/rules-only fallback uses the
available component score. Both unavailable yields REVIEW, not permission to execute.

Default score decision bands are ALLOW below 20, MONITOR from 20 to below 40,
REVIEW from 40 to below 70, and BLOCK at 70+. Deterministic overrides can BLOCK
below 70; minor rule matches can MONITOR below 20. Risk categories are a separate
contract: LOW below 20, MEDIUM below 50, HIGH below 75, otherwise CRITICAL.
The backend decision field is authoritative; risk score alone is not enforcement.

`DEFAULT_ML_WEIGHT`, `DEFAULT_RULE_WEIGHT`, `DEFAULT_ANOMALY_WEIGHT` and
`THRESHOLD_MONITOR/REVIEW/BLOCK` in application Settings are legacy declarations,
not runtime engine overrides. They must not be activated without a separate
behavior-changing approval and ML evaluation. Current engine configuration is
in `ml/src/hybrid`; no database policy is automatically applied to it.

### 3.7 Explainable AI (XAI) Component (`sqlshield.ml.explain`)
- Utilizes SHAP (SHapley Additive exPlanations) / TreeExplainer and token-importance attributions.
- Identifies top contributing tokens and structural indicators driving the ML probability.
- Formats evidence for human analysts in the Security Dashboard.

### 3.8 FastAPI Backend Service (`sqlshield.api`)
- High-performance asynchronous API service built with FastAPI and Pydantic v2.
- Handles authentication (JWT with OAuth2 password bearer), RBAC, detection routing, database persistence, and analytics aggregation.
- Exposes health, readiness, and metrics endpoints (`/health`, `/ready`, `/metrics`).

### 3.9 Demonstration & Prevention Applications (`sqlshield.demo`)
- **Vulnerable Test Application:** Isolated, local-only micro-app intentionally containing insecure SQL concatenation for proof-of-concept testing.
- **Protected Application:** Integrated with SQLShield ASGI Middleware. Validates input prior to database dispatch; enforces parameterized queries. Blocks malicious requests with standard HTTP 403 Forbidden and structured security event metadata.

### 3.10 Frontend SOC Dashboard (`frontend/`)
- Single Page Application (SPA) built with React 18, TypeScript, Vite, and modern SOC aesthetics (dark-mode first, glassmorphism accents, crisp data density).
- Built with responsive CSS architecture, Lucide icons, and Recharts for interactive analytics.
- 9 dedicated views providing end-to-end operational visibility.

---

## 4. Proposed Database Schema (PostgreSQL)

```
 +-------------------------------------------------------------+
 |                         admin_users                         |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | username (VARCHAR(64), UNIQUE, INDEX)                       |
 | email (VARCHAR(255), UNIQUE)                                |
 | password_hash (VARCHAR(255))                                |
 | role (VARCHAR(32)) [admin, analyst, developer, ml_engineer] |
 | is_active (BOOLEAN)                                         |
 | created_at (TIMESTAMPTZ)                                    |
 | updated_at (TIMESTAMPTZ)                                    |
 +-------------------------------------------------------------+
                               |
                               | 1:N
                               v
 +-------------------------------------------------------------+
 |                         audit_logs                          |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | actor_id (UUID, FK -> admin_users.id, NULLABLE)             |
 | action (VARCHAR(64), INDEX)                                 |
 | entity_type (VARCHAR(64))                                   |
 | entity_id (VARCHAR(64))                                     |
 | details (JSONB)                                             |
 | ip_address (VARCHAR(45))                                    |
 | timestamp (TIMESTAMPTZ, INDEX)                              |
 +-------------------------------------------------------------+

 +-------------------------------------------------------------+
 |                       detection_logs                        |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | input_hash (VARCHAR(64), INDEX) -- SHA256 of normalized text|
 | input_type (VARCHAR(32)) -- http_param, form_field, etc.    |
 | input_length (INTEGER)                                      |
 | raw_sample_redacted (TEXT)                                  |
 | prediction (VARCHAR(32)) -- NORMAL / SQL_INJECTION          |
 | ml_confidence (FLOAT)                                       |
 | rule_score (FLOAT)                                          |
 | anomaly_score (FLOAT, NULLABLE)                             |
 | risk_score (FLOAT, INDEX)                                   |
 | decision (VARCHAR(32), INDEX) -- ALLOW, MONITOR, REVIEW, etc|
 | matched_rules (JSONB)                                       |
 | explanation_summary (JSONB)                                 |
 | model_version (VARCHAR(32))                                 |
 | policy_version (VARCHAR(32))                                |
 | client_ip_hash (VARCHAR(64))                                |
 | latency_ms (FLOAT)                                          |
 | created_at (TIMESTAMPTZ, INDEX)                             |
 +-------------------------------------------------------------+
                               |
                               | 1:1
                               v
 +-------------------------------------------------------------+
 |                        attack_events                        |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | detection_id (UUID, FK -> detection_logs.id, UNIQUE)        |
 | category (VARCHAR(64), INDEX) -- UNION, BOOLEAN, TIME, etc. |
 | severity (VARCHAR(32), INDEX) -- LOW, MEDIUM, HIGH, CRITICAL|
 | status (VARCHAR(32)) -- DETECTED, BLOCKED, MITIGATED        |
 | attack_signature (VARCHAR(128))                             |
 | timestamp (TIMESTAMPTZ, INDEX)                              |
 +-------------------------------------------------------------+
                               |
                               | 1:N
                               v
 +-------------------------------------------------------------+
 |                       security_alerts                       |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | event_id (UUID, FK -> attack_events.id)                     |
 | alert_type (VARCHAR(64))                                    |
 | severity (VARCHAR(32), INDEX)                               |
 | message_redacted (TEXT)                                     |
 | is_resolved (BOOLEAN, INDEX)                                |
 | resolved_by (UUID, FK -> admin_users.id, NULLABLE)          |
 | resolved_at (TIMESTAMPTZ, NULLABLE)                         |
 | resolution_notes (TEXT, NULLABLE)                           |
 | created_at (TIMESTAMPTZ, INDEX)                             |
 +-------------------------------------------------------------+

 +-------------------------------------------------------------+
 |                      security_policies                      |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | name (VARCHAR(64), UNIQUE)                                  |
 | description (TEXT)                                          |
 | rule_weight (FLOAT)                                         |
 | ml_weight (FLOAT)                                           |
 | anomaly_weight (FLOAT)                                      |
 | monitor_threshold (FLOAT)                                   |
 | review_threshold (FLOAT)                                    |
 | block_threshold (FLOAT)                                     |
 | is_active (BOOLEAN, INDEX)                                  |
 | version (VARCHAR(32))                                       |
 | updated_by (UUID, FK -> admin_users.id)                     |
 | updated_at (TIMESTAMPTZ)                                    |
 +-------------------------------------------------------------+

 +-------------------------------------------------------------+
 |                       model_registry                        |
 +-------------------------------------------------------------+
 | id (UUID, PK)                                               |
 | model_name (VARCHAR(64))                                    |
 | version (VARCHAR(32), UNIQUE, INDEX)                        |
 | algorithm (VARCHAR(64))                                     |
 | metrics (JSONB) -- accuracy, precision, recall, f1, pr_auc  |
 | artifact_path (VARCHAR(255))                                |
 | feature_schema (JSONB)                                      |
 | is_active (BOOLEAN, INDEX)                                  |
 | created_by (UUID, FK -> admin_users.id)                     |
 | created_at (TIMESTAMPTZ)                                    |
 +-------------------------------------------------------------+
```

---

## 5. Security & Isolation Architecture

1. **Vulnerable Fixture Isolation:** The deliberately vulnerable testing endpoint is bound strictly to `localhost` / internal docker network and clearly documented as a sandbox.
2. **PII and Secret Redaction:** Regex-based sanitizers replace password values, credit cards, emails, and session tokens with `[REDACTED]` prior to logging.
3. **No Direct User SQL Execution:** Testing playground only parses and classifies queries; it does not execute them against any database.
4. **Rate Limiting & DoS Protection:** Redis/in-memory token bucket limiter protects `/api/v1/detect` from volumetric spam.
5. **Secure Authentication & RBAC:**
   - Password hashing with `bcrypt` (12 rounds).
   - JWT tokens signed with HMAC-SHA256, expired after 60 minutes with refresh token rotation.
   - Enforced by FastAPI dependency injection (`Depends(get_current_active_user)`).

---

## 6. Deployment Architecture

```
                               +-------------------------------------+
                               |         Docker Compose Host         |
                               |                                     |
                               |  +-------------------------------+  |
                               |  |        Nginx / Vite UI        |  |
                 Port 80/3000  |  |    (React Static Assets)      |  |
             -------------------->|  +-------------------------------+  |
                               |                 | (Reverse Proxy /api)
                               |                 v
                               |  +-------------------------------+  |
                 Port 8000     |  |      FastAPI App Service      |  |
             -------------------->|  |   (Gunicorn/Uvicorn Workers)  |  |
                               |  +-------------------------------+  |
                               |            |            |           |
                               |            v            v           |
                               |  +-------------+  +--------------+  |
                               |  | PostgreSQL  |  | Model Volume |  |
                               |  | Database    |  |  (Pickles /  |  |
                               |  | (Port 5432) |  |   Artifacts) |  |
                               |  +-------------+  +--------------+  |
                               +-------------------------------------+
```

---
*End of Architecture Document.*
