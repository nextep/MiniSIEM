# 03 — Event Catalog

Complete reference of all built-in event types, their auto-assigned severity, and SCC categories.

---

## Security Events

These represent detected attacks or threats. They get elevated severity automatically.

| Event Type | Auto Severity | SCC Category | When to Use |
|---|---|---|---|
| `security.xss_attempt` | ERROR | CROSS_SITE_SCRIPTING | XSS pattern detected in input |
| `security.sql_injection` | ERROR | SQL_INJECTION | SQL injection pattern detected |
| `security.command_injection` | CRITICAL | COMMAND_INJECTION | OS command injection detected |
| `security.path_traversal` | WARNING | PATH_TRAVERSAL | `../` or similar traversal patterns |
| `security.ssrf_attempt` | CRITICAL | SERVER_SIDE_REQUEST_FORGERY | Internal IP/metadata URL detected |
| `security.prompt_injection` | CRITICAL | PROMPT_INJECTION | LLM jailbreak/manipulation attempt |
| `security.brute_force` | ERROR | BRUTE_FORCE_ATTEMPT | Too many failed auth attempts |
| `security.ip_blocked` | WARNING | EXPLOIT_DETECTED | IP was blocked due to prior attacks |
| `security.rate_limit_exceeded` | WARNING | EXPLOIT_DETECTED | Client exceeded rate limit |

### SCC Finding Creation

Security events with severity **CRITICAL** or **ERROR** that are marked `blocked: true` automatically create Security Command Center findings. This means your security team gets native GCP alerts.

---

## Audit Events

These represent normal operations worth tracking for compliance and forensics.

| Event Type | Auto Severity | When to Use |
|---|---|---|
| `audit.login_success` | INFO | User authenticated successfully |
| `audit.login_failure` | NOTICE | Authentication attempt failed |
| `audit.logout` | INFO | User logged out |
| `audit.token_issued` | INFO | Access/refresh token created |
| `audit.token_refreshed` | INFO | Token was refreshed |
| `audit.token_revoked` | NOTICE | Token was revoked (logout, rotation) |
| `audit.scan_completed` | INFO | Analysis/scan operation finished |
| `audit.document_access` | INFO | User viewed a document/resource |
| `audit.document_created` | INFO | New document/resource created |
| `audit.document_deleted` | NOTICE | Document/resource deleted |
| `audit.admin_action` | WARNING | Admin performed a privileged action |

---

## Custom Events

You can use any event type string. We recommend a `category.name` convention:

```ts
// Business logic
siem.track("custom.high_value_order", { ... });
siem.track("custom.account_deleted", { ... });
siem.track("custom.subscription_changed", { ... });

// System events
siem.track("system.database_slow_query", { ... });
siem.track("system.external_api_timeout", { ... });
siem.track("system.memory_threshold_exceeded", { ... });

// Domain-specific
siem.track("payment.refund_processed", { ... });
siem.track("kyc.verification_failed", { ... });
```

Custom events default to **INFO** severity. Override with:

```ts
siem.track("custom.anomaly", { severity: "WARNING" });
```

### Registering Custom Severity Defaults

```ts
const siem = MiniSIEM.init({
  severityOverrides: {
    "custom.high_value_order": "WARNING",
    "custom.account_deleted": "NOTICE",
    "system.memory_threshold_exceeded": "ERROR",
  },
});
```

---

## Severity Reference

| Level | Numeric | Use Case |
|---|---|---|
| DEBUG | 100 | Verbose diagnostic (dev only) |
| INFO | 200 | Normal operations |
| NOTICE | 300 | Notable but non-error |
| WARNING | 400 | Potential issues |
| ERROR | 500 | Errors needing attention |
| CRITICAL | 600 | Critical attacks/failures |
| ALERT | 700 | Immediate action required |
| EMERGENCY | 800 | System unusable |

---

## Event Payload Reference

Every event sent to GCP has this structure:

```json
{
  "event": "security.xss_attempt",
  "timestamp": "2026-04-28T20:00:00.000Z",
  "severity": "ERROR",
  "serviceName": "my-api",
  "environment": "production",
  "ipAddress": "203.0.113.42",
  "userAgent": "Mozilla/5.0...",
  "requestPath": "/api/search",
  "requestMethod": "POST",
  "requestPayload": "{\"query\":\"<script>...\"}",
  "requestQuery": null,
  "userId": "user_abc123",
  "attackType": "xss",
  "matchedPattern": "<script>",
  "blocked": true,
  "reportOnly": false,
  "blockDuration": null,
  "additionalData": {
    "endpoint": "/api/search"
  }
}
```
