# Isolated security tests

Run this suite alone in a fresh process, from the repository root:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
.\.venv\Scripts\python.exe -B -m pytest -c backend/security_tests/pytest.ini --confcutdir=backend/security_tests backend/security_tests/test_smoke.py -q
```

No installation, PostgreSQL, Docker, migrations, or model artifacts are required.
The separate configuration does not alter the root pytest configuration or the
existing `backend/tests/conftest.py`. Mixed collection is rejected before imports.
Third-party plugin autoload is disabled; pytest-asyncio is explicitly enabled by
the dedicated configuration. Bytecode and pytest cache writes are disabled.

## Isolation boundaries

The configure hook runs before test collection. It replaces Settings environment
inputs with process-local synthetic values and suppresses dotenv loading. It blocks
SQLAlchemy engine/pool connections, PostgreSQL driver connections, outbound socket
connections, subprocesses, migration/ML imports, joblib loading and binary artifact
reads. Only stdlib socketpair construction is allowed for Windows event-loop plumbing.
Guard errors inherit BaseException so production `except Exception` fallbacks cannot
silently convert isolation violations into successful responses. Guard diagnostics
never include arguments, credentials, payloads or connection strings.

Production modules are imported under those guards to reuse actual route functions,
authentication dependencies, schemas and exception handlers. Engine objects remain
lazy and cannot connect. Logging basicConfig is suppressed during the main import.
The production application's lifespan and real service initialization are blocked.
Every client uses a new FastAPI instance without production startup/shutdown hooks.
All process patches are restored when this separate pytest run exits.

## Reusable fixtures

- `app_factory(*routers)` / `client_factory(*routers)`: attach selected real routers
  under `/api/v1`, production validation/error handlers and request-ID middleware.
- `db_session`: strict autospecced AsyncSession; configure expected calls explicitly.
- `repositories.user`, `.history`, `.audit`: AsyncMocks for production repository
  methods. Set `side_effect = None` and an explicit return value for expected calls.
- `service_stub`: autospecced detection/explanation service; methods fail unless
  explicitly configured. No model initialization occurs.
- `user_factory(role, active)` / `authenticate(role, active)`: in-memory ORM identities
  and real JWT validation with a mocked database lookup. Headers are synthetic;
  never print them. These fixtures do not override authentication or permission checks.
- `security_modules`: real modules for focused dependency/handler tests.
- `isolation_guard`: interception diagnostics and deliberate guard checks.
- `anonymous_detection`: explicit isolated local-demo opt-in for compatibility scenarios.
- `detection_route` / `detection_results`: both detection routes and synthetic service responses.
- Standard `caplog` captures production logging for security regression tests.

Keep future security tests here and use the same dedicated command/configuration.
Do not use the integration `client` fixture or production TestClient. Direct session
factories other than the detection route's explicit seam remain guarded. For future
R1 settings tests, construct Settings with explicit arguments and `_env_file=None`;
real dotenv loading is intentionally disabled. Bootstrap repository/session calls
must be stubbed explicitly. Changes in production initialization may require harness
updates; the guards should fail closed rather than start external services.

The smoke tests establish the harness; focused tests cover R1–R4 and the detection
access policy. Anonymous detection defaults to disabled, including in the harness;
legacy anonymous scenarios explicitly request local-demo opt-in. Explanation
requires its existing user permission. No ML output or database persistence
correctness is claimed by synthetic service responses.
