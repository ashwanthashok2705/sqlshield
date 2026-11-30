# Detection access and gateway credentials

Phase 10.5 Task 5B supersedes the anonymous gateway policy in the historical
Phase 9 RBAC clarification. The policy applies equally to `POST /api/v1/detect`
and `POST /api/v1/detect/batch`.

## Access policy

Anonymous detection is disabled by default in every environment. Production
rejects `ALLOW_ANONYMOUS_DETECTION=true` at configuration load. Only the explicit
`development`, `demo`, and isolated `testing` environments may enable it. A
missing, empty or unsupported credential is never treated as a valid identity.

Dashboard clients use the existing `Authorization: Bearer <access token>` header.
Administrators, analysts, developers and ML engineers retain `detection:submit`;
viewers receive HTTP 403. Expired/invalid tokens and nonexistent/inactive users
receive HTTP 401. The dashboard already refreshes access tokens on 401 and ends
the session when refresh fails; no frontend changes are required.

Trusted server-side clients send exactly one header:

```text
X-SQLShield-Service-Key: <key provisioned privately to this gateway>
```

Do not also send `Authorization`. Duplicate headers, comma-combined values,
whitespace, malformed keys and conflicting authentication methods receive 401.
Authentication failures use the existing generic credentials error and Bearer
challenge. Do not retry failures by silently removing credentials.

Service keys grant detection access only. Requests presenting the service header
are rejected on every other v1 router, including explanation, users, history,
model metadata, rules and authentication. They never create a user session,
carry a user role, or bypass user RBAC. Public health/metadata routes retain their
preexisting behavior when no service header is present; service authentication
does not make public metadata confidential or introduce model-management APIs.

## Provisioning and deployment

`DETECTION_SERVICE_KEYS` is an optional backend-only JSON array of zero, one or
two keys. An empty array disables service authentication and still permits valid
dashboard JWTs. No service key is generated automatically or accepted by default.

Generate each key independently with a secret manager or Python
`secrets.token_urlsafe(32)`, delivering it privately rather than printing it to
shared consoles. Keys must contain 43–128 URL-safe characters (`A–Z`, `a–z`, digits,
`_`, `-`), satisfy the existing nondefault-secret checks, and differ from JWT,
IP-hashing, bootstrap and database password settings. Length checks do not prove
randomness. Never reuse JWT signing secrets as service credentials.

Supply the JSON array through the backend's secret-managed environment or an
untracked local configuration. Production Compose forwards it only to the backend.
Keep existing R1 JWT/IP/database secrets and bootstrap controls in place.
Do not publish resolved Compose configuration, environment dumps, request headers,
or Settings dumps. Never use a `VITE_` setting, browser storage, browser-side API
client, public reverse-proxy configuration, or frontend bundle for service keys.
Use HTTPS between trusted clients and the API. Configure proxies and tracing
systems to redact `X-SQLShield-Service-Key` and `Authorization`; application
redaction cannot control external access logs or telemetry agents.

There is no implemented gateway client/service in this repository; the demo
directories are currently empty. Provision keys only for actual trusted
server-side integrations. Do not add a shared key at the dashboard Nginx proxy:
that would turn all browser callers into a trusted service.

## Rotation and revocation

1. Generate a new independent key privately. Deploy `[old_key, new_key]` to every
   backend instance and restart/recreate those instances. These names are symbolic;
   literal placeholders do not pass validation.
2. Update trusted gateway secret stores to use the new key, sending the single
   service header. Verify successful detection without logging header values.
3. Deploy `[new_key]` to every backend instance and restart/recreate them. The old
   credential now receives 401. To revoke all service access deploy `[]` everywhere.

Configuration is read at process startup; editing a file alone does not update
running processes. Revocation completes when all instances have the updated
configuration. Use a coordinated rollout; this is not a central revocation store.
At most two keys are supported for controlled overlap, not unlimited identities.

## Local development and demo compatibility

Set `ENVIRONMENT=development` and intentionally set
`ALLOW_ANONYMOUS_DETECTION=true` in your untracked local environment when running
an anonymous demo. Leave it false for JWT/service authentication testing.
Request validation, batch/input size limits and the existing rate limiter still
apply to anonymous requests. This change does not raise any limits or disable
middleware.

`compose.development.yml` still starts only a loopback-published database by
default, for a host-run backend. Its optional `api` profile also starts the
existing backend on loopback and forwards the anonymous flag, defaulting false:

```powershell
$env:ALLOW_ANONYMOUS_DETECTION = 'true'
docker compose -f compose.development.yml --profile api up --build
```

This is a deployment example, not an instruction to run services during isolated
security testing. The separate development file must not be merged as a production
override. Production Compose fixes `ENVIRONMENT=production` and forwards the flag
so an accidental true value aborts startup instead of weakening access.

Existing anonymous gateway clients must acquire a service key, keep it on their
server, send the service header on single and batch requests, and handle 401 as
an authentication failure. User clients should use login/refresh and preserve 403
as a permission denial. Do not use anonymous opt-in to migrate production clients.

Legacy integration fixtures explicitly enable anonymous local-demo mode to retain
their detection correctness and prediction-invariance assertions. They still
require real infrastructure and must not be run as isolated security tests.

## Attribution and limits

Existing authenticated records keep their real `user_id` and `input_type` of
`http_parameter`. Explicitly allowed anonymous demo records keep a null `user_id`
and that same input type. Service records use null `user_id` and the existing
free-form input type `service_http_parameter` (within its 32-character column).
Thus records distinguish user, anonymous and service origins without new user
accounts, schema changes, key material, or key-derived identifiers in history.
Single and batch routes apply the same attribution. Consumers filtering input
types must accept the new service-origin value.

All configured service keys share one detection-only scope; individual gateway
names and key IDs are not durably recorded. Per-gateway attribution, centralized
instant revocation, secret-manager adapters and credential-management UI remain
future design choices. Persistence retains its existing best-effort behavior.
The existing in-memory IP limiter is per-process, not a distributed gateway quota.

## Isolated validation

Run from the repository root in a fresh process:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
.\.venv\Scripts\python.exe -B -m pytest -c backend/security_tests/pytest.ini --confcutdir=backend/security_tests backend/security_tests -q
```

Guards block real database/network connections, production startup, migrations,
subprocesses and ML/artifact loading before application import. Tests use synthetic
keys and process-local configuration patches only.
