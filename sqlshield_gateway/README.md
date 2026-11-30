# SQLShield Python gateway

Production-oriented source, **not a verified production deployment**. Python 3.12+,
HTTPX 0.27.0 and Pydantic 2.7.4+ are required; FastAPI integration is an optional
extra. The repository's installed environment already contains these dependencies.
No installation or wheel build was executed for Phase 12. Root `pyproject.toml`
describes an SDK-only distribution; backend, models, demo and tests are excluded.

This is an explicit application-operation guard. It is additional protection,
alongside parameterized SQL, application authentication/authorization and
least-privilege database credentials. It does not intercept arbitrary database
calls, sanitize executable SQL or guarantee detection accuracy.

## FastAPI integration

Configure credentials from your application's private secret source. The SDK reads
no environment or dotenv automatically. Never use browser/VITE settings for keys.
This example is a factory, not an import-time server or startup command:

```python
from typing import Annotated
from fastapi import Depends, FastAPI, Request
from pydantic import SecretStr
from sqlshield_gateway import DetectionClient, EnforcementContext, GatewaySettings, Protection
from sqlshield_gateway.fastapi import protect_json


def build_app(endpoint: str, private_service_key: str, current_user, search_catalog):
    settings = GatewaySettings(
        endpoint=endpoint,  # full POST /api/v1/detect URL
        service_key=SecretStr(private_service_key),
        transport_security="verified_https",  # TLS verification always on
    )
    client = DetectionClient(settings)
    protection = Protection(client)
    app = FastAPI(lifespan=protection.lifespan)
    require_search = protect_json(protection, field="search", max_body_bytes=2048)

    @app.post("/search", dependencies=[Depends(current_user)])
    async def search(request: Request, context: Annotated[EnforcementContext, Depends(require_search)]):
        # search_catalog(text) must use bound values and approved SQL identifiers.
        rows = await context.execute(request, search_catalog)
        return {
            "results": rows,
            "correlation_id": context.correlation_id,
            "decision": context.verdict.decision.value,
            "executed": True,
        }

    return app
```

`examples/fastapi_gateway.py` is a tested embeddable example with a required
application-auth dependency and real parameterized memory-only SQLite. Importing
it creates no application, network, database or credentials.

`protect_json` reads a bounded UTF-8 JSON object and extracts a specified top-level
string field. It rejects duplicate keys, malformed/nonfinite JSON, unsupported
media/encoding, wrong input types and body deadline/size overruns before detection.
Extra JSON fields are not interpreted as enforcement overrides. There is no
user-controlled endpoint, key, decision or permission field.

Use it on routes without separate FastAPI Body parameters: FastAPI may parse those
before dependencies. Set ingress/body/header limits in the server/proxy as well.
Other normal application dependencies remain the application's responsibility.
Do not put protected SQL in an extractor, pre-route dependency or middleware.

For a typed existing route, validate its payload first and use the explicit guard:

```python
async def protected_search(protection, request, validated_search, search_catalog):
    async with protection.authorize(request, validated_search) as context:
        return await context.execute(request, search_catalog)
```

`ProtectionDenied` means no callback started during that authorization attempt.
FastAPI dependency denials return safe 403 (BLOCK/invalid response/auth/HTTP error),
409 (REVIEW), or 503 (degraded/unavailable/timeout/unexpected failure). Extractor
errors are 422. Details contain a generated correlation UUID, not request data.
`OperationFailed` and `ContextRejected` map to 503 with `executed: null`: execution
can be ambiguous or a previous use may already have occurred. Explicit-guard users
must map these safe exceptions themselves; never retry protected work automatically.

## Context lifetime and protected execution

`EnforcementContext` has no public constructor. Each grant is registered by identity,
bound to the exact Request object, originating asyncio task, active scope, inspected
input and short monotonic TTL. It is consumed before the first callback/await and
removed on scope exit. A copied/forged, expired, cross-request/task, nested foreign
scope or reused context cannot invoke the callback. Context metadata and Verdict
objects are observations; a caller-supplied ALLOW/Verdict is not an authorization API.
Issuer/context classes are opaque and not subclass extension points; compose them.
Queued synchronous work rechecks expiry/revocation at worker entry. An expired
grant cannot become usable merely because an executor queue delayed the callback.

Use `execute` in the same task as the dependency; do not pass grants to background
tasks or `asyncio.gather`. An async callback may itself perform legitimate concurrent
work. Synchronous callbacks run in `asyncio.to_thread`; both kinds receive exactly
the inspected string, not replacement arguments. Acquire a fresh grant for another
operation/input. Grants are not serializable bearer tokens or cross-service tickets.

The callback is the operation boundary, not necessarily one SQL statement. This
library cannot stop trusted Python code from calling a database directly, ignoring
the supplied text, monkeypatching the guard or replacing dependencies/transports.
Keep database adapters behind reviewed service boundaries. Python private attributes
are not a sandbox against malicious application code.

## Configuration

`GatewaySettings` is frozen, rejects unknown values and is revalidated at client
construction (including Pydantic trusted-copy bypasses). There are no default keys
or endpoints. `GatewayConfigurationError` has a fixed, value-free message.

| Field | Default / bounds |
|---|---|
| endpoint | Required full detection URL; <=2048 ASCII characters, simple path, no userinfo/query/fragment/redirect reliance |
| service_key | Required SecretStr, 43–128 URL-safe characters, nontrivial diversity, obvious placeholders rejected; excluded from dumps/repr |
| transport_security | loopback_http by default (only http://127.0.0.1, localhost or [::1]); remote calls require explicit verified_https |
| connect_timeout | 1s; >0, <=10s and <=response_timeout; also pool/write wait bound |
| response_timeout | 3s; >0, <=30s; total awaited detector exchange deadline including streamed body |
| max_input_chars | 8192; 1–8192, exact string, no SQL normalization |
| max_input_bytes | 32768; 1–32768 UTF-8 bytes |
| max_request_bytes | 65536; 256–65536 bytes including JSON escaping/envelope |
| max_response_bytes | 65536; 1024–1048576 body bytes |
| max_connections / max_keepalive_connections | 32 / 16; 1–128 / 0–128, keepalive <=total |
| authorization_ttl | 5s; >0, <=30s, starts before optional telemetry; governs callback admission, not SQL duration |
| emit_events | true; false disables optional SDK event delivery |

`protect_json` additionally accepts field (approved identifier), max_body_bytes
(default 65536, 1–65536) and body_timeout (default 3s, >0–30s). Its deadline covers
reading the incoming body, independent of the detector deadline.

The built-in client always uses `verify=True`, `trust_env=False`, no redirects and
no retries. It does not forward browser Authorization or other incoming headers.
Explicit HTTPS uses the platform trust store; custom CA/proxy/mTLS configuration
is not exposed in this version. Provision a valid certificate for the configured
trusted hostname; never weaken verification to make a test pass. Standard custom
network transports are rejected. The `transport=` seam supports trusted in-process
test transports; arbitrary custom code remains trusted and is not a production
TLS-policy escape hatch or a request/configuration field.

Provision the same independently generated key in the backend's server-only
DETECTION_SERVICE_KEYS configuration. See `backend/detection_access.md`. Rotation
requires new client instances and coordinated backend reloads; shared static keys
do not establish unique per-application durable identities. No anonymous fallback.

## Lifecycle, validation and policy

Use one DetectionClient per application worker/event loop, opened once by
`async with client` or `FastAPI(lifespan=protection.lifespan)`. Compose this lifespan
with existing startup logic rather than replacing application initialization.
Calls outside its lifetime or from another loop fail closed. Closing is explicit;
a closed client cannot reopen. A response does not execute application SQL.

`schemas.py` owns the unchanged shared detection response models; the backend
re-exports them. `policy.py` owns strict validation and the sole permit predicate.
Validation requires success, matching generated ID/input length, aware timestamp
within 60 seconds, known decisions/classes/statuses, finite bounded numeric values,
consistent aliases/blocked flags/matches, no errors/warnings/degradation and healthy
ML/rules. Anomaly is optional; when present it must be healthy, observation-only
and zero weight. No SHAP or separate readiness endpoint is called. Optional backend
fields remain optional; unknown extensions fail closed until reviewed.

| Validated detector outcome | Enforcement | Callback |
|---|---|---|
| Healthy ALLOW / MONITOR | PERMIT | Once, with active context |
| REVIEW | HOLD | Never |
| BLOCK | DENY | Never |
| Degraded, unavailable, timeout, transport/unexpected failure | UNAVAILABLE | Never |
| Invalid JSON/UTF-8/schema/health/decision/size, authentication/other HTTP failure | DENY | Never |

A ready=true health probe alone is insufficient. `decision` is authoritative;
the SDK does not recompute hybrid weights, risk buckets, anomaly thresholds or
predicted class from rounded probabilities. JSON parsing rejects duplicate keys
and nonfinite numbers; streamed bytes, encodings and content lengths are checked.

## Safe events and execution uncertainty

Pass a synchronous, fast `event_sink(event)` to Protection, or use its default
`sqlshield.gateway` structured logger. Frozen EnforcementEvent exposes only UUID,
UTC timestamp, known decision/outcome/status/failure category, execution state and
latency clamped to 0–60000ms. It contains no input, SQL, request headers, raw detector
body or exception objects. Async sinks are rejected; Phase 14 can add a queued
adapter. Sink exceptions are ignored without changing enforcement. Slow sinks can
delay requests but cannot extend grant TTL or convert a denial into a permit.

NOT_STARTED means the callback has not begun; SUCCEEDED means it returned locally;
UNKNOWN means it may have performed effects. Cancellation of a thread/HTTP request
does not roll back SQL. A lost response remains ambiguous to the caller even if a
local SUCCEEDED event exists. No execution receipt, transaction or exactly-once
cross-process guarantee is provided. Rejected reuse events conservatively say UNKNOWN.

HTTPX/httpcore's known transport logs are filtered at client construction, including
existing descendants. This process-wide filtering trades transport detail for
credential safety. Custom logging, newly introduced loggers/instrumentation, APM,
tracing exporters, proxies and secret-store adapters are outside the SDK boundary:
configure header/body redaction there and verify it before deployment. No credentials
or sensitive inputs are emitted as SDK event fields or metric labels.

## Verification and release gate

Run the guarded `gateway_tests` command in TESTING.md. Tests use MockTransport,
ASGITransport, blocked external I/O and disposable memory SQLite. Backend, demo,
frontend and Phase 11.5 regressions remain separate guarded processes.

Artifact provenance and real runtime integration remain unverified. No library
test establishes real model predictions, PostgreSQL durability, Docker networking,
live TLS/proxies, deployment behavior or production readiness. Follow the retained
Phase 11.5 origin/approval gates before those operations. No startup, migrations,
administrator bootstrap, model load or infrastructure provisioning occurs here.
# Phase 14 observability extension

`Protection` retains its existing optional synchronous `event_sink`. Events now
have random event IDs and an explicit phase (`decision`, `operation`, `context`,
`audit`, `audit_intent`). `sqlshield_gateway.telemetry` supplies `SecurityEvent`,
`Collector`, and `EventQueue`; none performs import-time I/O. Decision latency
and operation duration are separate. Gateway overhead excludes the detector-client
call and includes required audit acknowledgement, ending before optional delivery.

```python
from sqlshield_gateway import Protection
from sqlshield_gateway.telemetry import Collector, EventQueue

metrics = Collector(capacity=10000)
queue = EventQueue(capacity=1000)


def local_sink(event):
    metrics.gateway_sink(event)
    queue(event)


def protect(client):
    return Protection(client, event_sink=local_sink)
```

This configures local memory only. An operator may explicitly schedule
`await queue.flush(approved_delivery)` using their own authenticated async transport.
The callback takes at most 50 validated `SecurityEvent` objects and returns exactly
`True` only after durable acknowledgement from `POST /api/v1/monitoring/gateway-events`.
Serialize with `event.model_dump(mode="json")` inside `{"events": [...]}`. Delivery
requires existing administrator JWT `system:config`; detection service keys are
rejected. Do not place broad administrator credentials in untrusted applications.
Keep credential custody and transport in the trusted operator adapter. No networking,
credential acquisition, worker or retry loop is started by this example.

For a required **durable pre-execution intent** guarantee, configure
`Protection(client, required_audit=approved_async_audit)`. That callback receives
an `EnforcementEvent` with phase `audit_intent`; project it using `gateway_event`
before sending to the audit endpoint. It must acknowledge durable storage with
exactly `True`. Exception, false/ambiguous acknowledgement or the five-second
deadline denies the grant. Cancellation propagates without a grant. This callback
must be cooperative async I/O and must not swallow cancellation or block the event
loop. Optional queue acceptance is NOT durable acknowledgement and cannot satisfy it.

Intent is not confirmed permission or execution. Lost acknowledgements can leave
an intent row even when execution is denied. Terminal events remain best effort;
no atomic database-execution/audit transaction is promised. Applications requiring
durable terminal outcomes need an approved transactional outbox in their operation
database before enabling such a compliance guarantee. Callback failures after entry
remain UNKNOWN, never retried or reported as definitely unexecuted.

The demo `create_app` accepts the same `event_sink` and `required_audit` injection
points. Nothing enables a remote bridge by default. See
Phase 14 (private/historical reference not distributed) for RBAC, limits and evidence.
