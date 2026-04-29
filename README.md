# 🛡️ MiniSIEM

**Dead-simple security event monitoring for Node.js applications.**

Fire events with one line of code. See them in Google Cloud Logging. View them in the built-in Console.

---

## Why MiniSIEM?

You're writing code. You detect something weird — bad input, a failed login, an abnormal amount. You want visibility. MiniSIEM gives you a **one-liner** to capture that event, categorize it, and ship it to Google Cloud Logging where you (or your admin) can see it in real time.

**No infrastructure to set up. No agents to install. Just import, init, fire.**

---

## Quick Start (3 Steps)

### Step 1: Install

```bash
# From a local path (monorepo):
npm install ../MiniSIEM

# Or if published:
npm install minisiem
```

### Step 2: Initialize

```ts
import { MiniSIEM } from "minisiem";

const siem = MiniSIEM.init({
  gcpProjectId: "my-gcp-project",       // or env: GCP_PROJECT_ID
  gcpLogName: "my-app-security",         // or env: GCP_LOG_NAME
  serviceName: "my-api",                 // or env: SERVICE_NAME
});
```

### Step 3: Fire Events

```ts
// 🚨 Security alert — something malicious detected
siem.alert("security.xss_attempt", {
  ip: req.ip,
  blocked: true,
  matchedPattern: "<script>",
});

// 📝 Audit event — something normal worth tracking
siem.audit("audit.login_success", {
  userId: user.id,
  ip: req.ip,
});

// 📊 Custom event — your own business logic
siem.track("custom.high_value_order", {
  userId: user.id,
  severity: "WARNING",
  additionalData: { amount: 9999 },
});
```

**That's it.** Events appear in Google Cloud Logging (or console if GCP isn't configured).

---

## Express Middleware (Even Easier)

```ts
import { miniSIEMMiddleware } from "minisiem/express";

// Add once at startup
app.use(miniSIEMMiddleware(siem));

// Now every route has req.siem:
app.post("/login", (req, res) => {
  if (!validCredentials) {
    req.siem.alert("audit.login_failure");
    return res.status(401).send("Nope");
  }
  req.siem.audit("audit.login_success", { userId: user.id });
});
```

The middleware auto-captures IP, user agent, path, method, body, and query params.

---

## Console Viewer

Start the built-in log viewer to see your events:

```bash
npm run dev:console
# Open http://localhost:4000
```

Features:
- Real-time log viewing from Google Cloud Logging
- Severity filtering (DEBUG → EMERGENCY)
- Full-text search
- Expandable JSON detail view
- Pagination
- Basic auth protection

---

## Built-in Event Types

### Security Events (auto-elevated severity)

| Event Type | Auto Severity | Description |
|---|---|---|
| `security.xss_attempt` | ERROR | Cross-site scripting detected |
| `security.sql_injection` | ERROR | SQL injection detected |
| `security.command_injection` | CRITICAL | Command injection detected |
| `security.path_traversal` | WARNING | Path traversal detected |
| `security.ssrf_attempt` | CRITICAL | SSRF detected |
| `security.prompt_injection` | CRITICAL | LLM prompt injection detected |
| `security.brute_force` | ERROR | Brute force attack detected |
| `security.ip_blocked` | WARNING | IP address blocked |
| `security.rate_limit_exceeded` | WARNING | Rate limit hit |

### Audit Events (INFO/NOTICE severity)

| Event Type | Description |
|---|---|
| `audit.login_success` | User logged in |
| `audit.login_failure` | Login attempt failed |
| `audit.logout` | User logged out |
| `audit.token_issued` | Auth token created |
| `audit.scan_completed` | Scan/analysis finished |
| `audit.document_access` | Document was viewed |
| `audit.admin_action` | Admin performed action |

### Custom Events

Use any string you want:

```ts
siem.track("custom.payment_failed", { ... });
siem.alert("custom.anomaly_detected", { severity: "WARNING", ... });
```

---

## API Reference

### `MiniSIEM.init(config?)`

Create a new MiniSIEM instance.

| Config Option | Env Fallback | Default | Description |
|---|---|---|---|
| `gcpProjectId` | `GCP_PROJECT_ID` | — | GCP project for Cloud Logging |
| `gcpLogName` | `GCP_LOG_NAME` | `"minisiem"` | Log name in Cloud Logging |
| `serviceName` | `SERVICE_NAME` | `"app"` | Your service name (for labels) |
| `environment` | `NODE_ENV` | `"development"` | Environment label |
| `sccSourceId` | `SCC_SOURCE_ID` | — | Security Command Center source |
| `credentials` | `GCP_SERVICE_ACCOUNT_*` | — | GCP service account credentials |
| `consoleOutput` | — | `true` (dev) | Also log to console |
| `severityOverrides` | — | `{}` | Override auto severity per event |

### `siem.alert(eventType, options?, context?)`

Fire a security event. Options:

| Option | Type | Description |
|---|---|---|
| `ip` | string | Client IP |
| `blocked` | boolean | Was the request blocked? |
| `attackType` | string | Attack label (e.g. "xss") |
| `matchedPattern` | string | What pattern matched |
| `severity` | Severity | Override auto severity |
| `userId` | string | User ID |
| `additionalData` | object | Any extra data |

### `siem.audit(eventType, options?, context?)`

Fire an audit event. Same options as `alert()`.

### `siem.track(eventType, options?, context?)`

Fire a custom tracking event. Same options as `alert()`.

### `siem.checkHealth()`

Returns `{ cloudLogging: boolean, securityCenter: boolean }`.

---

## Architecture

```
Your App                    Google Cloud
┌──────────────┐           ┌──────────────────┐
│              │           │                  │
│  siem.alert()├──────────►│  Cloud Logging   │
│  siem.audit()│           │  (structured)    │
│  siem.track()│           │                  │
│              │     ┌────►│  Security Center │
└──────────────┘     │     │  (findings)      │
                     │     └────────┬─────────┘
  Critical+Blocked───┘              │
                                    │ reads
                          ┌─────────▼─────────┐
                          │  MiniSIEM Console  │
                          │  (log viewer)      │
                          └───────────────────┘
```

---

## Detailed Guides

- [01 — Setup Guide](docs/01-setup-guide.md) — GCP project setup, credentials, env vars
- [02 — Developer Guide](docs/02-developer-guide.md) — Where to put events, patterns, best practices
- [03 — Event Catalog](docs/03-event-catalog.md) — All built-in events with descriptions
- [04 — Console Guide](docs/04-console-guide.md) — Running and using the viewer
- [05 — Architecture](docs/05-architecture.md) — How it all works under the hood

---

## License

MIT
