# SQLShield Phase 11 — protected catalog demonstration

This is a separate local FastAPI application, not a new route in the SQLShield
backend. It searches three seeded products using parameterized SQLite. There is
no generic SQL execution endpoint and no vulnerable application implementation.

Phase 12: the demo consumes the reusable [SQLShield gateway](../../sqlshield_gateway/README.md).
`gateway.py` is a thin settings/legacy-test adapter. Shared validation/policy lives
in `sqlshield_gateway/policy.py`; the route uses its request-bound, single-use
operation context. The real demo lifespan opens one pooled client and closes it
on shutdown. Search decisions, failure statuses, counters and parameterized SQL
remain covered by the original demo tests. Runtime/model integration remains gated.

## Architecture and contract

```mermaid
flowchart LR
    B[Browser search form] --> A[Protected FastAPI /api/search]
    A --> G[Server-side Gateway]
    G -->|service key; fresh request ID| D[SQLShield POST /api/v1/detect]
    D --> V[Strict DetectionResponse validation]
    V --> P{Enforcement gate}
    P -->|healthy ALLOW or MONITOR| Q[Parameterized catalog lookup]
    P -->|BLOCK / REVIEW / failure| N[No protected database call]
    Q --> S[Disposable SQLite]
```

The browser submits `{"search":"Notebook"}`. The gateway sends the same string
as the existing `query` field, with `dbms=ANY` and a fresh server-generated
`request_id`. It calls **only** `/detect`; batch classification is unnecessary for
one catalog search. A batch-shaped/incomplete result is rejected rather than
interpreted as a single verdict. No batch client is implemented.

`sqlshield_gateway.schemas.DetectionResponse` is shared with the backend, which
re-exports it at `backend/app/schemas/detection.py`. The authoritative field is `decision`, never low risk score,
`predicted_class`, or `is_blocked=false`. Alias disagreement, duplicate JSON keys,
unknown fields/types, nonfinite values and inconsistent flags fail closed. This
client intentionally rejects unknown schema extensions until reviewed.

ML and rule status must both be `available`, `degraded_mode` false, and warnings
empty. If the optional anomaly result is present, it must be available, have no
error, and remain observation-only with zero weight. Its absence is permitted
because the authoritative schema makes it optional. SHAP is not part of this
response or lookup; it is not invoked. Explicit optional-component degradation
still blocks this conservative demo client.

The returned ID must match the fresh request ID and input length must match the
exact search string. Timestamps must be timezone-aware and within 60 seconds of
the gateway clock. Numeric aliases and blocking flags must agree. The gateway
does not reimplement scoring/thresholds or reclassify rounded probabilities.

## Authentication and trust

The **server** sends exactly one `X-SQLShield-Service-Key` header. Provision the
same independently generated private key in the backend's `DETECTION_SERVICE_KEYS`
and this demo's `DEMO_SERVICE_KEY`. See ../../backend/detection_access.md for the
two-key backend rotation window and all-instance reload/revocation requirements.
An unconfigured, wrong or revoked key produces no database execution. Restart the demo process after changing its key or other environment configuration. There is no
JWT mixing, anonymous retry, local heuristic, or redirect following.

HTTPX environment proxies/credentials are disabled (`trust_env=False`). HTTPS uses
certificate verification. Plain HTTP is accepted only for explicit loopback
detector hosts. Configuration is trusted server-side input, never a browser field.
Neither a service key nor a database path is embedded in HTML/JavaScript.
HTTPX/httpcore transport loggers are filtered in the demo process to prevent DEBUG
header/exception disclosure. Application logs contain only server-owned decision
events and UUIDs; no search text, raw detector response, credentials or exceptions.

## Fail-closed enforcement table

| Detector/client condition | Internal action | Demo HTTP | Catalog.search calls |
|---|---|---|---|
| Valid healthy ALLOW | PERMIT | 200 | Exactly 1 |
| Valid healthy MONITOR | PERMIT + monitoring event | 200 | Exactly 1 |
| Valid healthy REVIEW | HOLD | 409 | 0 |
| Valid healthy BLOCK | DENY | 403 | 0 |
| Degraded, unavailable, error or warning-bearing result | UNAVAILABLE | 503 | 0 |
| Detector 401/403/422/429 or other non-200 below 500, including redirects | DENY | 403 | 0 |
| Detector 500/503/other 5xx | UNAVAILABLE | 503 | 0 |
| Connection/TLS/timeout/protocol failure | UNAVAILABLE | 503 | 0 |
| Truncated HTTP body/content-length mismatch | UNAVAILABLE | 503 | 0 |
| Invalid JSON/schema/health/decision, oversized body, unexpected media/encoding | DENY | 403 | 0 |
| Invalid demo search | Rejected before detector | 422 | 0 |
| Oversized incoming body / unsupported media | Rejected before detector | 413 / 415 | 0 |

The outer route also rejects internal PERMIT results paired with BLOCK/REVIEW or
a missing decision. A lost browser response or local execution exception has an
**unknown** execution state, not a false claim that SQL never ran. The UI does not
automatically retry. Search is read-only; no automatic REVIEW approval/queue exists.

## Local configuration and startup

Use the already installed Python environment from the repository root. The
environment example documents variables; dotenv files are **not** loaded here.
Do not paste real credentials into source, shell history, shared logs or commands.

| Variable | Default / requirement |
|---|---|
| `DEMO_SERVICE_KEY` | Required, no fallback; 43–128 URL-safe characters with nontrivial diversity; provision privately |
| `DEMO_DETECTOR_API_URL` | `http://127.0.0.1:8001/api/v1`; includes the backend API prefix |
| `DEMO_DATABASE` | `:memory:`; optional `.sqlite3` filename confined to `demo/protected_app/data/` |
| `DEMO_CONNECT_TIMEOUT` | 1 second; positive, at most total timeout |
| `DEMO_TOTAL_TIMEOUT` | 3 seconds, maximum 30; covers full detector exchange including streaming body |
| `DEMO_MAX_RESPONSE_BYTES` | 65536, configurable 1024–1048576; compressed bodies rejected |
| `DEMO_ENVIRONMENT` | `demo`; only demo/development/testing accepted |
| `DEMO_HOST` | `127.0.0.1`; only this IPv4 address or `localhost` accepted (direct IPv6 Host syntax is not supported by the installed trusted-host middleware) |
| `DEMO_PORT` | 8011 |

With a separately authorized SQLShield detector already running and a private
matching service key supplied to the process:

```powershell
$env:DEMO_ENVIRONMENT = 'demo'
$env:DEMO_DETECTOR_API_URL = 'http://127.0.0.1:8001/api/v1'
$env:DEMO_DATABASE = ':memory:'
# DEMO_SERVICE_KEY must already be supplied privately by the operator/secret store.
.\.venv\Scripts\python.exe -B -m demo.protected_app
```

Open `http://127.0.0.1:8011`. Missing/invalid configuration aborts startup with a
sanitized message. The launcher disables access logs, binds loopback and does not
start SQLShield, Docker, PostgreSQL, migrations or model loading. No such server
startup is required for the tests below. Do not use the main Compose stack as a
test sandbox; its backend command performs migrations and real model startup.
The production Compose files are unchanged by Phase 11.

Do not override the launcher to expose this demo publicly or place it behind a
public proxy. The demo has no end-user identity system: loopback access is its
local-user boundary, not production authorization. Host validation, JSON-only
requests, CSP, no CORS and text-node rendering provide additional local safeguards.

## SQLite and parameterization

Database access occurs only inside `Catalog.search`, after a verified PERMIT.
Startup does not open SQLite. A permitted operation creates/seeds the tiny local
catalog if needed; it performs no destructive migration. The default in-memory
database is recreated and closed for each search. Optional on-disk files persist
only inside the dedicated demo directory and are never the backend PostgreSQL DB.

Search SQL has a constant structure:

```sql
SELECT id, name, price FROM products
WHERE name LIKE ? ESCAPE '\' ORDER BY id LIMIT ?
```

The search pattern and limit are separate bound parameters. LIKE metacharacters
are escaped in the **bound value**, not concatenated into SQL. Seed inserts use
bound parameters; schema DDL is a fixed server-owned string with no user input.
Tests verify malicious-looking text cannot change query structure or select all
products, and that the same constant SQL is used.

Blocking demonstrates an additional policy gate **before a parameterized operation**.
It does not prove the input could have exploited the parameterized query. No
dangerous unparameterized comparison endpoint is provided.

## Safe tests and deterministic demonstrations

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
.\.venv\Scripts\python.exe -B -m pytest -c demo/protected_app/tests/pytest.ini --confcutdir=demo/protected_app/tests demo/protected_app/tests -q
```

The suite reuses Phase 10.5 isolation guards for PostgreSQL, sockets, subprocesses,
production startup and artifacts, and additionally refuses non-memory SQLite.
The HTTP client uses MockTransport only. Tests are deliberately separate from
backend DB integration and ML artifact suites. CI includes this isolated selection.

For deterministic **mocked** ALLOW/MONITOR/REVIEW/BLOCK demonstrations:

```powershell
.\.venv\Scripts\python.exe -B -m pytest -c demo/protected_app/tests/pytest.ini --confcutdir=demo/protected_app/tests demo/protected_app/tests/test_protection.py -k decisions_gate_execution -v
```

Other parameterized tests simulate auth errors, transport/TLS/read failures,
stream deadlines, oversized/invalid/missing/contradictory responses, malicious
search text and degraded health. Execution spies assert zero calls on denial,
not merely an HTTP error status. Two tests use real disposable in-memory SQLite
through the whole in-process API/gateway flow with **mocked detector results**.
UI jsdom tests live in frontend/src/__tests__/protectedDemoUI.test.ts; all fetches
are mocked and no browser or detector network server is started.

Try normal search text in a separately authorized real-model demo, but do not
promise particular payloads yield specific decisions. No real model predictions
were verified in this implementation task. There is no user-accessible mock mode
or header that can force a production permit decision.

## Limitations and deployment prerequisites

- This is a loopback demo, not a production gateway or WAF. No user auth, distributed
  quota, durable REVIEW workflow, circuit breaker or connection pool is provided.
- The configured detector and TLS trust are part of the security boundary. A
  compromised authenticated detector can lie; schema validation is not attestation
  of model execution. Correlation/freshness prevent accidental mismatching, not
  a malicious trusted server. Synchronize clocks for the 60-second freshness check.
- New schema fields fail closed until reviewed. Response/body size limits can
  reject large legitimate evidence. Optional reported degradation conservatively
  reduces availability. Scores are never used to override decisions.
- Detector history remains best-effort under the existing backend contract. This
  client cannot verify durable audit storage and does not change that policy.
- SQLite seeds/searches are demo-only. Persistent-file behavior, real HTTP/TLS,
  reverse proxies, real service credential rotation and actual model outcomes
  need separate verification; only memory SQLite and mocked HTTP were exercised.
- Protect external telemetry too: application filtering does not control proxy
  logs, packet captures or failures before application import. Do not log headers
  or put credentials in URLs. Keep environment values/secret stores private.
- Before any production integration: end-user authorization, secret management,
  TLS/proxy/redaction tests, operational limits, runtime failure/load tests and
  a deliberate deployment review are required. Do not merely bind this app publicly.
