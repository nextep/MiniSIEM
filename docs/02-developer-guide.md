# 02 — Developer Guide

**Where to put MiniSIEM events in your code.**

This guide gives you copy-paste patterns for the most common scenarios. The goal: you're coding a function, you hit an `if` branch that means "something is wrong" — you drop in a MiniSIEM one-liner.

---

## The Mental Model

Think of MiniSIEM events like `console.log` statements, but instead of printing to your terminal, they go to a centralized dashboard where your whole team can see them.

```
If bad thing → siem.alert()
If normal thing worth tracking → siem.audit()
If custom business thing → siem.track()
```

---

## Pattern 1: Input Validation

**When:** You're validating user input and find something suspicious.

```ts
function validateSearchQuery(query: string, req: Request) {
  // Check for SQL injection
  if (/'.*OR.*'.*=.*'/i.test(query)) {
    req.siem.alert("security.sql_injection", {
      blocked: true,
      attackType: "sql_injection",
      matchedPattern: "' OR '='",
      additionalData: { rawQuery: query },
    });
    throw new Error("Invalid input");
  }

  // Check for XSS
  if (/<script/i.test(query)) {
    req.siem.alert("security.xss_attempt", {
      blocked: true,
      attackType: "xss",
      matchedPattern: "<script>",
    });
    throw new Error("Invalid input");
  }
}
```

---

## Pattern 2: Authentication

**When:** Login succeeds or fails.

```ts
app.post("/login", async (req, res) => {
  const user = await authenticate(req.body.email, req.body.password);

  if (!user) {
    // Failed login — track it
    req.siem.audit("audit.login_failure", {
      additionalData: {
        email: req.body.email,
        reason: "invalid_credentials",
      },
    });
    return res.status(401).json({ error: "Invalid credentials" });
  }

  // Successful login — track it
  req.siem.audit("audit.login_success", {
    userId: user.id,
    additionalData: { method: "password" },
  });
  return res.json({ token: generateToken(user) });
});
```

---

## Pattern 3: Rate Limiting

**When:** A client hits your rate limit.

```ts
if (requestCount > MAX_REQUESTS) {
  req.siem.alert("security.rate_limit_exceeded", {
    blocked: true,
    additionalData: {
      requestCount,
      limit: MAX_REQUESTS,
      window: "60s",
    },
  });
  return res.status(429).json({ error: "Too many requests" });
}
```

---

## Pattern 4: Abnormal Business Logic

**When:** Something is technically valid but unusual.

```ts
// High-value transaction
if (amount > 10000) {
  siem.track("custom.high_value_transaction", {
    severity: "WARNING",
    userId: user.id,
    additionalData: { amount, currency, recipient },
  });
}

// Unusual access pattern
if (documentsAccessedThisMinute > 50) {
  siem.alert("custom.data_scraping_suspected", {
    severity: "WARNING",
    userId: user.id,
    additionalData: {
      documentsAccessed: documentsAccessedThisMinute,
      timeWindow: "1min",
    },
  });
}

// Account deletion (always worth tracking)
siem.audit("custom.account_deleted", {
  userId: user.id,
  severity: "NOTICE",
  additionalData: { reason: user.deletionReason },
});
```

---

## Pattern 5: Third-Party API Errors

**When:** An external service returns unexpected results.

```ts
try {
  const result = await paymentGateway.charge(amount);
} catch (error) {
  siem.track("custom.payment_gateway_error", {
    severity: "ERROR",
    userId: user.id,
    additionalData: {
      gateway: "stripe",
      errorMessage: error.message,
      amount,
    },
  });
  throw error;
}
```

---

## Pattern 6: Prompt Injection (LLM Apps)

**When:** You detect attempts to manipulate AI behavior.

```ts
const INJECTION_PATTERNS = [
  /ignore.*previous.*instructions/i,
  /you are now.*unrestricted/i,
  /system\s+prompt/i,
];

function checkPromptInjection(input: string, req: Request) {
  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.test(input)) {
      req.siem.alert("security.prompt_injection", {
        blocked: true,
        attackType: "prompt_injection",
        matchedPattern: pattern.source,
      });
      throw new Error("Invalid input");
    }
  }
}
```

---

## Without Express (Standalone)

If you're not using Express, just call methods on the `siem` instance directly:

```ts
import { MiniSIEM } from "minisiem";

const siem = MiniSIEM.init({ serviceName: "cron-job" });

// No req object needed — just pass what you have
siem.alert("custom.anomaly_detected", {
  ip: "10.0.0.5",
  userId: "batch-processor",
  severity: "WARNING",
  additionalData: { anomalyScore: 0.95, metric: "cpu_usage" },
});
```

---

## Best Practices

1. **Be specific with event names.** `security.sql_injection` is better than `security.attack`.
2. **Always include `blocked: true/false`.** This tells you if the attack was stopped.
3. **Include `additionalData`.** The more context, the easier to investigate.
4. **Don't include passwords or tokens.** MiniSIEM auto-redacts known patterns, but don't rely on it.
5. **Use consistent severity.** Let the auto-mapper handle it when possible.
6. **Fire events even in report-only mode.** Use `reportOnly: true` to track without blocking.

---

## Decision Framework

```
Is the input malicious?
  → siem.alert("security.*", { blocked: true })

Is the input suspicious but not conclusive?
  → siem.alert("security.*", { blocked: false, reportOnly: true })

Is this a normal user action worth tracking?
  → siem.audit("audit.*")

Is this business logic worth monitoring?
  → siem.track("custom.*")

Is this a system error or external failure?
  → siem.track("custom.*", { severity: "ERROR" })
```
