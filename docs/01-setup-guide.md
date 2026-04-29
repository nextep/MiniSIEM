# 01 — Setup Guide

How to get MiniSIEM working from scratch. Takes about 10 minutes.

---

## Prerequisites

- Node.js 18+ installed
- A Google Cloud Platform account (free tier works fine)
- A GCP project with billing enabled

---

## Step 1: GCP Project Setup

### 1.1 Create a Project (skip if you have one)

1. Go to [console.cloud.google.com](https://console.cloud.google.com)
2. Click the project selector → **New Project**
3. Name it (e.g. "my-app-security")
4. Note the **Project ID** — you'll need it

### 1.2 Enable the Cloud Logging API

```bash
gcloud services enable logging.googleapis.com --project YOUR_PROJECT_ID
```

Or via the Console: **APIs & Services → Library → Search "Cloud Logging API" → Enable**

### 1.3 (Optional) Enable Security Command Center

If you want SCC findings for critical security events:

```bash
gcloud services enable securitycenter.googleapis.com --project YOUR_PROJECT_ID
```

---

## Step 2: Create a Service Account

MiniSIEM needs a service account to write logs and (optionally) read them back in the Console viewer.

### 2.1 Create the Account

```bash
gcloud iam service-accounts create minisiem-logger \
  --display-name "MiniSIEM Logger" \
  --project YOUR_PROJECT_ID
```

### 2.2 Grant Permissions

**For writing logs (required):**
```bash
gcloud projects add-iam-policy-binding YOUR_PROJECT_ID \
  --member "serviceAccount:minisiem-logger@YOUR_PROJECT_ID.iam.gserviceaccount.com" \
  --role "roles/logging.logWriter"
```

**For reading logs (needed for the Console viewer):**
```bash
gcloud projects add-iam-policy-binding YOUR_PROJECT_ID \
  --member "serviceAccount:minisiem-logger@YOUR_PROJECT_ID.iam.gserviceaccount.com" \
  --role "roles/logging.viewer"
```

**For SCC findings (optional):**
```bash
gcloud projects add-iam-policy-binding YOUR_PROJECT_ID \
  --member "serviceAccount:minisiem-logger@YOUR_PROJECT_ID.iam.gserviceaccount.com" \
  --role "roles/securitycenter.findingsEditor"
```

### 2.3 Download the Key File

```bash
gcloud iam service-accounts keys create ./gcp-service-account.json \
  --iam-account minisiem-logger@YOUR_PROJECT_ID.iam.gserviceaccount.com
```

> ⚠️ **Never commit this file to git!** Add it to `.gitignore`.

---

## Step 3: Configure Environment Variables

Copy the example and fill in your values:

```bash
cp .env.example .env
```

### Minimum Required

```env
GCP_PROJECT_ID=my-gcp-project-id
GCP_LOG_NAME=my-app-security
SERVICE_NAME=my-api
NODE_ENV=development
```

### Authentication (pick one method)

**Method A — JSON key file (simplest for local dev):**
```env
GOOGLE_APPLICATION_CREDENTIALS=./gcp-service-account.json
```

**Method B — Individual env vars (for Docker/CI):**
```env
GCP_SERVICE_ACCOUNT_CLIENT_EMAIL=minisiem-logger@project.iam.gserviceaccount.com
GCP_SERVICE_ACCOUNT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
```

### Console Viewer

```env
CONSOLE_PORT=4000
CONSOLE_USERNAME=admin
CONSOLE_PASSWORD=your-secure-password
```

---

## Step 4: Install Dependencies

```bash
cd MiniSIEM
npm install
```

---

## Step 5: Verify Connection

```ts
import { MiniSIEM } from "minisiem";

const siem = MiniSIEM.init();
const health = await siem.checkHealth();
console.log(health);
// { cloudLogging: true, securityCenter: false }
```

If `cloudLogging: false`, check:
1. Is `GCP_PROJECT_ID` set?
2. Are your credentials valid?
3. Is the Cloud Logging API enabled?

---

## Local Development (No GCP)

MiniSIEM works fine without GCP — events just go to `console.log` instead. This is the default behavior when `GCP_PROJECT_ID` is not set.

```
[MiniSIEM] No GCP_PROJECT_ID — events will only be logged to console
[MiniSIEM Event] {"event":"security.xss_attempt","severity":"ERROR",...}
```

This means you can start using MiniSIEM immediately during development and add GCP later.

---

## Production Checklist

- [ ] `NODE_ENV=production`
- [ ] GCP credentials configured (env vars, not key file)
- [ ] `CONSOLE_PASSWORD` is strong and unique
- [ ] Service account has minimal required permissions
- [ ] `.env` and `gcp-service-account.json` are in `.gitignore`
