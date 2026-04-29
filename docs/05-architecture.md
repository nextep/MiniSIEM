# 05 — Architecture

How MiniSIEM works under the hood.

---

## Data Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                        YOUR APPLICATION                         │
│                                                                 │
│  ┌──────────┐   ┌──────────┐   ┌──────────────────────────┐   │
│  │ Route    │   │ Middleware│   │ Business Logic           │   │
│  │ Handler  │   │          │   │                          │   │
│  │          │   │  if bad  │   │  if (amount > 10000)     │   │
│  │ req.siem │   │  input   │   │    siem.track(...)       │   │
│  │ .alert() │   │  alert() │   │                          │   │
│  └────┬─────┘   └────┬─────┘   └────────────┬─────────────┘   │
│       │              │                       │                  │
│       └──────────────┼───────────────────────┘                  │
│                      │                                          │
│                      ▼                                          │
│            ┌──────────────────┐                                 │
│            │   MiniSIEM Core  │                                 │
│            │                  │                                 │
│            │ 1. Build event   │                                 │
│            │ 2. Auto-severity │                                 │
│            │ 3. Redact PII    │                                 │
│            │ 4. Send          │                                 │
│            └────────┬─────────┘                                 │
└─────────────────────┼───────────────────────────────────────────┘
                      │
          ┌───────────┼────────────┐
          │           │            │
          ▼           ▼            ▼
    ┌───────────┐ ┌─────────┐ ┌──────────────────┐
    │ Console   │ │  GCP    │ │ Security Command │
    │ (stdout)  │ │ Cloud   │ │ Center (SCC)     │
    │           │ │ Logging │ │                  │
    │ Always on │ │         │ │ Only for         │
    │ in dev    │ │ If GCP  │ │ CRITICAL+ERROR   │
    │           │ │ is set  │ │ + blocked        │
    └───────────┘ └────┬────┘ └──────────────────┘
                       │
                       │ reads
                       ▼
                 ┌───────────────┐
                 │ MiniSIEM      │
                 │ Console       │
                 │ Viewer (UI)   │
                 │               │
                 │ localhost:4000 │
                 └───────────────┘
```

---

## Component Breakdown

### 1. MiniSIEM Class (`src/index.ts`)

The main entry point. Provides `init()`, `alert()`, `audit()`, `track()`.

- Holds configuration
- Delegates to `sendEvent()` in the logger
- Provides the "stupid easy" API surface

### 2. Logger (`src/core/logger.ts`)

The engine that sends events to GCP.

- **Lazy initialization** — GCP clients are only loaded when the first event is fired
- **Graceful fallback** — If GCP isn't available, events go to console
- **Fire-and-forget** — Errors are logged but never thrown (your app never breaks)
- Handles both Cloud Logging and SCC finding creation

### 3. Categorizer (`src/core/categorizer.ts`)

Automatic severity and category mapping.

- Maps event types → severity levels (e.g. `security.command_injection` → CRITICAL)
- Maps event types → SCC categories (e.g. → "COMMAND_INJECTION")
- Supports developer overrides

### 4. Redactor (`src/core/redactor.ts`)

PII scrubbing before events leave your app.

- Recursively walks `additionalData` objects
- Replaces values with keys matching sensitive patterns (password, token, apiKey, etc.)
- Configurable with extra patterns

### 5. Express Helper (`src/helpers/express.ts`)

Optional middleware for Express apps.

- `fromRequest(req)` — Extracts IP, UA, path, method, body, query, userId
- `miniSIEMMiddleware(siem)` — Attaches `req.siem` to every request
- Handles `X-Forwarded-For` for proxy-aware IP extraction

### 6. Standalone Helper (`src/helpers/standalone.ts`)

For non-Express usage.

- `buildContext()` — Creates a minimal EventContext with defaults

### 7. Console Viewer (`console/`)

A separate Express app that reads logs from GCP and displays them.

- `server.ts` — Express server with Basic Auth + `/api/logs` endpoint
- `client/` — Vanilla HTML/CSS/JS single-page app
- Includes the Protobuf Struct normalizer from the admin site

---

## Event Lifecycle

```
1. Developer calls siem.alert("security.xss_attempt", { blocked: true })
   │
2. Build EventContext (from Express middleware or standalone helper)
   │
3. Resolve severity:
   │  a. Check developer override → not set
   │  b. Check built-in map → "security.xss_attempt" = ERROR
   │  c. Use ERROR
   │
4. Redact additionalData (remove passwords, tokens, etc.)
   │
5. Build MiniSIEMEvent object with timestamp, service name, etc.
   │
6. Write to console (if consoleOutput is enabled)
   │  → console.warn("[MiniSIEM Event]", JSON.stringify(event))
   │
7. Initialize GCP client (lazy, first time only)
   │
8. Write to Cloud Logging
   │  → loggingClient.log("my-app-security").write(entry)
   │
9. Check SCC criteria:
   │  Is security.* event? YES
   │  Is severity CRITICAL or ERROR? YES (ERROR)
   │  Is blocked? YES
   │  → Create SCC finding: "CROSS_SITE_SCRIPTING"
   │
10. Done (all async, non-blocking)
```

---

## Relationship to the Original System

MiniSIEM is extracted from the MumboJumbo application:

| MiniSIEM Component | Original Source |
|---|---|
| `core/logger.ts` | `AI_mainsite/server/gcpSecurityLogger.ts` |
| `core/events.ts` | `gcpSecurityLogger.ts` types + `auditLog.ts` types |
| `core/categorizer.ts` | `gcpSecurityLogger.ts` severity/SCC functions |
| `core/redactor.ts` | `auditLog.ts` `redactSensitiveData()` |
| `helpers/express.ts` | `gcpSecurityLogger.ts` `extractIP()` + `logEventToGCP()` req handling |
| `console/server.ts` | `AI_Admin_Site/admin-server/src/routes/logging.ts` + `services/logging.ts` |
| `console/client/` | `AI_Admin_Site/admin-client/src/pages/console-logs.tsx` (rebuilt as vanilla JS) |

The key difference: MiniSIEM is **framework-agnostic** and **self-contained**. The original system is tightly coupled to Express, the MumboJumbo database, and the admin auth system.
