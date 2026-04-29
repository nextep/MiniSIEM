# 04 — Console Guide

How to run and use the MiniSIEM Console — your built-in security event viewer.

---

## Starting the Console

```bash
# From the MiniSIEM directory:
npm run dev:console

# Or directly:
npx tsx console/server.ts
```

The Console starts on port **4000** by default (configurable via `CONSOLE_PORT`).

```
  ┌─────────────────────────────────────────┐
  │                                         │
  │   🛡️  MiniSIEM Console                  │
  │   http://localhost:4000                  │
  │   Username: admin                        │
  │                                         │
  └─────────────────────────────────────────┘
```

---

## Authentication

The Console uses HTTP Basic Auth. Set credentials in your `.env`:

```env
CONSOLE_USERNAME=admin
CONSOLE_PASSWORD=your-secure-password
```

Your browser will prompt for username/password on first visit.

---

## Interface

### Header
- **Health indicator** — Green dot = connected to GCP, Red = disconnected
- **Refresh button** — Re-fetch logs from GCP

### Filters
- **Severity dropdown** — Filter by minimum severity (e.g. "WARNING" shows WARNING, ERROR, CRITICAL, etc.)
- **Search box** — Full-text search across log payloads

### Log Table
Each row shows:
| Column | Description |
|---|---|
| **Timestamp** | When the event was fired |
| **Severity** | Color-coded badge (green=info, yellow=warning, red=error/critical) |
| **Event** | Event type (e.g. `security.xss_attempt`) |
| **IP Address** | Client IP from the event |
| **Details** | User ID (if present) + summary of the event |

### Expanding Rows
Click any row to expand it and see the full JSON payload. This includes:
- Full request body (for evidence)
- Query parameters
- User agent
- Attack type and matched pattern
- Any additional data the developer attached

### Pagination
Use the Previous/Next buttons at the bottom to page through results.

---

## GCP Requirements

The Console reads logs using the same service account as the writer. Ensure it has:

- **`roles/logging.viewer`** — Required to read logs
- **`GCP_PROJECT_ID`** — Must be set in env

If GCP is not configured, the Console shows "Disconnected" and no logs.

---

## Running Alongside Your App

The Console runs on a separate port from your app. A typical setup:

```bash
# Terminal 1: Your app
npm run dev
# → http://localhost:3000

# Terminal 2: MiniSIEM Console
cd MiniSIEM && npm run dev:console
# → http://localhost:4000
```

Or add it to your `package.json` scripts:

```json
{
  "scripts": {
    "dev:siem": "cd ../MiniSIEM && npm run dev:console"
  }
}
```
