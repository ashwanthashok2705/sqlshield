# Safe testing and operational verification

These workflows are separate. No command below provisions a database, starts
Docker, runs migrations, rotates credentials, or deploys the application.
Use the installed dependencies; dependency installation requires separate approval.

## Phase 16 adversarial checks

The existing safe suites automatically collect the new credential/claim/body/RBAC,
gateway reentrancy/forged-verdict and frontend hostile-event tests. Focused commands:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
& .\.venv\Scripts\python.exe -B -m pytest -c backend/security_tests/pytest.ini --confcutdir=backend/security_tests backend/security_tests/test_phase16.py backend/security_tests/test_production_config.py -q
& .\.venv\Scripts\python.exe -B -m pytest -c gateway_tests/pytest.ini --confcutdir=gateway_tests gateway_tests/test_phase16.py -q
```

No real JWT/credential values are needed. All keys/markers are synthetic; body-limit
tests have bounded explicit IDs to avoid printing oversized payloads. Real PostgreSQL,
serialized artifacts, live services, scanners and external attacks remain excluded.
See Phase 16 (private/historical reference not distributed) for exact fresh regression evidence and
Phase 16.5 preparation (private/historical reference not distributed) for unexecuted runtime checks.

## Phase 15 performance and resource safety

Existing safe suites include the new bounded admission, cancellation, cleanup,
batch query-count and frontend race tests. Timing benchmarks have no CI speed gate.
For a small artifact-free fixture benchmark (no record overwrite), from root:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
Remove-Item Env:SQLSHIELD_BENCHMARK_RECORD -ErrorAction SilentlyContinue
& .\.venv\Scripts\python.exe -B -m pytest -c gateway_tests/pytest.ini --confcutdir=gateway_tests gateway_tests/test_performance_baseline.py -q
```

The bounded injected-workload framework is `performance/benchmark.py`; retained
raw reports are in `performance/results`. Output recording (`baseline`, `after`,
`final`) refuses existing files. Never delete evidence simply to improve a timing.
Run without the optional record flag for repeat validation. These measurements
include allocation tracing and mocks, not real model/network/database timings.
See Phase 15 (private/historical reference not distributed) for exact regression commands,
corrected failure evidence, resource configuration and runtime limitations.

## Phase 14 observability checks

New tests are selected automatically by the existing safe security, gateway and
frontend suite commands and CI. Focused commands, each in a fresh process:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
& .\.venv\Scripts\python.exe -B -m pytest -c backend/security_tests/pytest.ini --confcutdir=backend/security_tests backend/security_tests/test_monitoring.py -q
& .\.venv\Scripts\python.exe -B -m pytest -c gateway_tests/pytest.ini --confcutdir=gateway_tests gateway_tests/test_observability.py -q
# From frontend/:
.\node_modules\.bin\vitest.cmd run src/__tests__/monitoringPage.test.tsx
```

These validate telemetry contracts, retained windows, authorization, idempotent
SQL statement construction with mocked sessions, fail-closed required audit,
optional telemetry failure, alert transitions and real frontend response mapping.
No audit inserts, model deserialization, external notifications or HTTP services
run. PostgreSQL commit/rollback, cross-process gateway delivery and visual browser
verification remain runtime checks, not source-test evidence. No migration was
created or executed. See the Phase 14 report (private/historical reference not distributed)
for the complete regression results and delivery/retention limits.

## Phase 13 evaluation checks

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$evalTemp = Join-Path ([IO.Path]::GetTempPath()) ('sqlshield-p13-tests-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $evalTemp) { throw 'Refuse existing temporary directory' }
& .\.venv\Scripts\python.exe -B -m pytest -c evaluation_tests/pytest.ini --confcutdir=evaluation_tests evaluation_tests --basetemp=$evalTemp -q
```

Run separately from legacy `ml/tests`: the new guard permits only `ml.evaluation`
and reviewed source-only rules. It blocks models, arrays, all database access,
network, subprocesses and migration startup. Metrics/splits/calibration use stdlib
fixtures. The separate offline CLI may explicitly audit bounded local CSV/HTTP
text and stored **dataset metadata Parquet** with installed PyArrow; it never
loads model objects or NPZ/NPY arrays. See ml/evaluation/README.md for commands
and interpretation. Source rules on the controlled corpus are not production ML
accuracy. CI selects only artifact-free tests, not the repository/Parquet audit.

## Phase 12 reusable gateway checks

Run in a separate process, never combined with database/ML collection:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
& .\.venv\Scripts\python.exe -B -m pytest -c gateway_tests/pytest.ini --confcutdir=gateway_tests gateway_tests -q
```

The suite installs the existing fail-closed security guard before collection,
blocks real DB/network/subprocess/model access and allows only memory SQLite.
It covers strict transport/response policy, lifecycle, immutable configuration,
one-shot task/request/input-bound contexts, expiry/reuse/forgery, telemetry faults,
parameterized execution and concurrent in-process FastAPI requests. Keep the
existing security, unit, demo and frontend checks below as separate invocations.
CI also selects this suite explicitly, without runtime opt-in flags. CI execution,
wheel building and real infrastructure/model integration remain separate evidence.

## Safe local checks

From the repository root, in PowerShell:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
.\.venv\Scripts\python.exe -B -m pytest -c backend/security_tests/pytest.ini --confcutdir=backend/security_tests backend/security_tests -q
.\.venv\Scripts\python.exe -B -m pytest -c backend/unit_tests/pytest.ini --confcutdir=backend/unit_tests backend/unit_tests -q
.\.venv\Scripts\python.exe -B -m pytest -c demo/protected_app/tests/pytest.ini --confcutdir=demo/protected_app/tests demo/protected_app/tests -q
```

The first suite blocks database drivers, network connections, subprocesses,
production lifespan, ML imports and artifact reads before app imports. The second
contains pure test-admission policy tests with no production application imports.
The third suite uses the same network/PostgreSQL/artifact guards and allows only
in-memory SQLite. It tests the protected demo using mocked detector HTTP responses.
Do not mix these collections with backend integration or ML tests.

Frontend, from `frontend/`, with dependencies already installed:

```powershell
.\node_modules\.bin\vitest.cmd run
.\node_modules\.bin\tsc.cmd --noEmit
```

The setup rejects real Axios transport; individual tests must supply explicit
mocks/adapters. This is not a network sandbox for arbitrary future test code.
No frontend lint command/package is currently defined. Type checking is separate
from building (which writes generated assets).

## Disposable PostgreSQL integration — separately authorized environment only

Default `pytest` collection is refused before Settings, engine or app imports.
To admit database tests, an operator must explicitly set
`SQLSHIELD_RUN_DB_TESTS=1` and `SQLSHIELD_TEST_DATABASE_URL` privately. Normal
`DATABASE_URL` and `.env` are never used to select this target. Admission requires:

- PostgreSQL with an explicit loopback host and explicit port.
- Dedicated `sqlshield_test` role and a database named `sqlshield_test_<suffix>`.
- Explicit password; no URL query/fragment overrides.
- An actual disposable server/database, confirmed by the operator; a loopback
  tunnel must never lead to a production/shared server.

The test role must be restricted to that disposable database. Names are admission
checks, not proof of physical isolation or server privileges. No production roles,
real user data or credentials belong in this environment. Tests commit writes and
some delete records; there is no per-test transaction rollback guarantee.
The opt-in acknowledges those test-data effects only. No fixture creates/drops a
database, truncates tables or executes migrations. Schema creation/migrations and
destructive cleanup still need separate explicit authorization and target review.

The policy overrides sync/async Settings URLs with this one admitted test target,
forces testing mode, and disables automatic administrator bootstrap. Provision
synthetic test users and schema separately in that disposable environment; legacy
auth integration tests require a test administrator matching their test settings.

Once those prerequisites have been independently satisfied, database-only tests
can be selected explicitly, e.g. `python -B -m pytest backend/tests/test_db.py`.
This command is intentionally not part of the safe local check block above.
Production-lifespan API tests additionally require
`SQLSHIELD_RUN_ARTIFACT_TESTS=1`, because their client starts the real ML service.
Do not misrepresent them as artifact-free database tests.

## Artifact-enabled ML evaluation — separate job

`ml/tests/conftest.py` refuses collection unless
`SQLSHIELD_RUN_ARTIFACT_TESTS=1`. Review the selected tests before opting in:
some load serialized models, train, or save artifacts. Use only trusted artifacts,
copies of evaluation data and an isolated writable output directory. Whole-suite
ML execution is not part of security CI or the Phase 10.5 safe checks.

## Docker/proxy integration — separate deployment job

Never use the normal Compose stack as a test sandbox. The backend Dockerfile runs
Alembic migrations automatically before Uvicorn and loads real ML artifacts.
Such a job needs separately approved disposable infrastructure, secrets, ports,
volumes and explicit teardown. No such job has been run for Phase 10.5.

The checked-in Nginx proxy forwards client headers and does not inject a gateway
key for browser callers. Keep service keys entirely on trusted server-side clients.
Do not put keys in Nginx config, URL query strings, `VITE_` variables or telemetry.
The default access log contains request lines: never send credentials in URLs.
External log agents must redact Authorization and X-SQLShield-Service-Key.
Before production, verify TLS termination, header forwarding, duplicate/conflicting
header rejection, logger-filter installation, all-instance rotation and revocation.
Real forwarding/redaction/TLS behavior is unverified by mocked tests.

## Operational integrity

Bootstrap stages the administrator and USER_BOOTSTRAP event with flush-only
repository calls, then commits once. Audit/commit failure triggers rollback and
sanitized failure reporting. Normal repository callers keep their existing commit
ownership. An ambiguous database disconnect during COMMIT still requires operator
reconciliation; controlled simulations cannot establish real server durability.
Concurrent first-start races may cause one explicit bootstrap attempt to fail;
uniqueness constraints and manual reconciliation remain important.

Detection persistence remains best-effort: success describes analysis, not a
guarantee that history was stored. Failures emit bounded operation_failed events
with persist_single/persist_batch operations, database_failure category, event ID,
and hashed correlation references. Monitor these events and alert on sustained
failure. No response persistence-status field was added.

See backend/detection_access.md for key provisioning and the two-key rotation
window. Revocation completes only when every backend instance reloads configuration.
Per-gateway durable identity and centralized immediate revocation are not provided.

## CI

CI must select the two safe Python suites and mocked frontend tests explicitly,
with plugin autoload disabled for Python. Never run bare pytest, Docker startup,
migrations, or ML evaluation in the same security job. Repository workflows do not
provision or contact PostgreSQL. Runtime integration evidence remains a separate
release gate even when all source-level checks pass.

`.github/workflows/safe-checks.yml` defines those two jobs with no database/Docker
services and no integration/artifact opt-in flags. Dependency provisioning occurs
only on the future disposable CI runner; the workflow itself has not been executed
in this session. It uses only read access to repository contents.
