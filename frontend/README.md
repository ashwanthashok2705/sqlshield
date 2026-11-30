# SQLShield – React Frontend Architecture

## 1. Overview

The **SQLShield Frontend** is an enterprise-grade single-page application built with React 18, TypeScript 5, Vite, and React Router v6. It provides a comprehensive Security Operations Center (SOC) dashboard, detection playground, high-throughput batch evaluation, detection history explorer, forensic inspection, SHAP explainability studio, deterministic rule catalog, machine learning specifications, user management, and security audit logs.

---

## 2. Technology Stack

- **Framework:** React 18.3.1
- **Language:** TypeScript 5.4.5 (strict mode enabled, zero `any` shortcuts in services)
- **Build Tool:** Vite 5.3.1 / 5.4.21
- **Routing:** React Router v6.30.6
- **HTTP Client:** Axios 1.7.2 with single-flight token rotation & session epoch guards
- **Testing:** Vitest 1.6.1 + React Testing Library 15.0.7 + jsdom
- **Icons:** Lucide React 0.395.0
- **Visualizations:** Custom SVG Radial Risk Meter, SVG Waterfall contribution bars, distribution progress bars
- **Styling:** Vanilla CSS with custom SOC cyber design tokens (`src/index.css`)

---

## 3. Directory Structure

```text
frontend/
├── Dockerfile                  # Multi-stage production Docker build with Nginx
├── nginx.conf                  # Nginx reverse proxy configuration for port 80 -> backend:8001
├── package.json                # Project dependencies and npm scripts
├── tsconfig.json               # Strict TypeScript configuration
├── vite.config.ts              # Vite + Vitest testing configuration
└── src/
    ├── __tests__/              # 16 Vitest test suites (92 tests, 100% passing)
    │   ├── adminAndAuditPages.test.tsx  # UsersPage, role update, AuditLogsPage explorer
    │   ├── apiClient.test.ts            # Axios interceptors, single-flight refresh, 401/403
    │   ├── authContext.test.tsx         # Session bootstrap, login, logout, expiration
    │   ├── commonComponents.test.tsx    # Card, Modal, PageHeader, RiskMeter gauge
    │   ├── dashboardPage.test.tsx       # SOC Dashboard telemetry, readiness, threat stream
    │   ├── detectionPages.test.tsx      # DetectionPage playground, BatchDetectionPage
    │   ├── errors.test.ts               # FastAPI detail & 422 parser, token sanitization
    │   ├── explainabilityPage.test.tsx  # SHAP waterfall feature attribution studio
    │   ├── historyPages.test.tsx        # HistoryPage table, DetectionDetailPage forensics
    │   ├── loginPage.test.tsx           # Authentication form, error handling, redirect
    │   ├── logoutIntegration.test.tsx  # Logout teardown, header trigger, refresh race guard
    │   ├── profilePage.test.tsx         # Profile inspector, name/email update, password change
    │   ├── rbac.test.ts                 # Role permissions matrix verification (all permissions)
    │   ├── routingGuards.test.tsx       # ProtectedRoute & PermissionRoute access checks
    │   ├── rulesAndModels.test.tsx      # RulesPage catalog, ModelsPage architecture
    │   └── tokens.test.ts               # In-memory access token & sessionStorage refresh
    ├── components/
    │   ├── common/             # Card, Modal, PageHeader, RiskMeter, LoadingSpinner
    │   ├── layout/             # AppShell, Header, Sidebar
    │   └── routing/            # ProtectedRoute, PermissionRoute
    ├── context/
    │   ├── AuthContext.tsx     # Centralized authentication & RBAC provider
    │   └── ToastContext.tsx    # Application-wide alert notifications
    ├── pages/
    │   ├── admin/
    │   │   ├── AuditLogsPage.tsx        # Immutable audit trail explorer with action filters
    │   │   └── UsersPage.tsx            # User accounts, role assignment, status toggles
    │   ├── auth/
    │   │   ├── LoginPage.tsx            # Cybersecurity login portal
    │   │   └── ProfilePage.tsx          # Account settings and password rotation
    │   ├── dashboard/
    │   │   └── DashboardPage.tsx        # Central SOC operations overview & health matrix
    │   ├── detection/
    │   │   ├── BatchDetectionPage.tsx   # High-throughput multi-query evaluator (up to 100)
    │   │   └── DetectionPage.tsx        # Interactive SQL playground with presets & gauge
    │   ├── error/
    │   │   ├── ForbiddenPage.tsx        # SOC 403 access denied surface
    │   │   └── NotFoundPage.tsx         # 404 route missing surface
    │   ├── explain/
    │   │   └── ExplainabilityPage.tsx   # SHAP waterfall feature attribution studio
    │   ├── history/
    │   │   ├── DetectionDetailPage.tsx  # Forensic deep inspection view
    │   │   └── HistoryPage.tsx          # Paginated query detection explorer
    │   ├── models/
    │   │   └── ModelsPage.tsx           # Architecture specs, fusion formula, thresholds
    │   └── rules/
    │       └── RulesPage.tsx            # 15 deterministic detection rules catalog
    ├── routes/
    │   └── index.tsx           # Route tree with granular RBAC permission gates
    ├── services/
    │   ├── adminService.ts     # User management & audit logs API
    │   ├── apiClient.ts        # Axios client with single-flight silent refresh & epoch guard
    │   ├── authService.ts      # Authentication endpoints (/auth/login, /logout, /me)
    │   ├── catalogService.ts   # Rules catalog & model info endpoints
    │   ├── detectionService.ts # Single and batch detection endpoints
    │   ├── explainService.ts   # SHAP explainability endpoint
    │   └── historyService.ts   # Detection history & forensic detail endpoints
    ├── types/                  # Typed interfaces mirroring backend Pydantic schemas
    └── utils/
        ├── errors.ts           # FastAPI error parsing and sanitization
        ├── rbac.ts             # Permission check helpers matching backend RBAC matrix
        ├── risk.ts             # Decision and risk level styling token resolvers
        └── tokens.ts           # Token storage & lifecycle management
```

---

## 4. Key Security & Functional Features

1. **Authentication & Token Protection:**
   - **Access Token:** Held strictly in-memory closure scope (`tokenManager`). Never written to disk, localStorage, or cookies.
   - **Refresh Token:** Stored in `sessionStorage` (tab-scoped). Rotated on every single refresh.
   - **Single-Flight Refresh:** Queues concurrent 401 calls and executes a single atomic `/api/v1/auth/refresh`.
   - **Session Epoch Guard:** Monotonic counter invalidates delayed responses after logout or user switch.
2. **SOC Cyber Theme Aesthetics:**
   - Deep slate surfaces (`#07090e`, `#0d121c`, `#111827`) with glowing neon status indicators (`#00d4ff`, `#10b981`, `#f59e0b`, `#f97316`, `#f43f5e`).
   - Clean typography using Plus Jakarta Sans for UI and JetBrains Mono for technical telemetry.
3. **Execution Safety Guaranteed:**
   - The application executes **zero** SQL queries against any database. All detection is performed in-process via AST parsing, regex heuristics, and Linear SVM vectorization.
4. **Data Integrity Standard:**
   - Dashboard statistics, charts, and subsystem health indicators are powered exclusively by authentic backend APIs (`/api/v1/health`, `/api/v1/ready`, `/api/v1/history`). Zero mock data in production.

---

## 5. Development & Testing Scripts

```bash
# Start Vite development server on port 5173
npm run dev

# Run Vitest test suite (92 tests across 16 suites)
npm test

# Type-check TypeScript code
npx tsc --noEmit

# Compile TypeScript and build production bundle into dist/
npm run build

# Preview production bundle locally
npm run preview
```
