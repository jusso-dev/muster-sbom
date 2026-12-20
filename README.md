<p align="center">
  <img src="assets/banner.png" alt="Muster — Continuous SBOM, Threat Intelligence & Team Remediation for Azure DevOps" width="100%" />
</p>

<h1 align="center">Muster</h1>

<p align="center">
  <img src="assets/logo.png" alt="Muster Logo" width="72" />
</p>

<p align="center">
  <strong>Make every dependency pass muster.</strong><br/>
  Continuous SBOM generation, multi-source threat-intelligence enrichment, and team-based vulnerability remediation tracking across <strong>Azure DevOps</strong> repositories.
</p>

Built with **React 19 + TypeScript + Vite + Tailwind CSS**, **C# on .NET 11 Native AOT** (`<PublishAot>true</PublishAot>` with zero trim/AOT warnings), and **PostgreSQL**.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete repository layout, PostgreSQL schema, and Native AOT dependency design.

---

## Screenshots

| Overview | Findings |
|---|---|
| ![Overview: key metrics, remediation aging, MTTR and per-team SLA compliance](docs/screenshots/overview.png) | ![Findings ranked by KEV, exploitation intel, EPSS and reachability](docs/screenshots/findings.png) |
| **Finding detail** | **Repositories & SBOMs** |
| ![Finding detail drawer with priority breakdown, triage and tickets](docs/screenshots/finding-detail.png) | ![Repository components and scan-to-scan dependency diff](docs/screenshots/repositories.png) |
| **Team reports** | **Project access isolation** |
| ![Team remediation inbox](docs/screenshots/team-reports.png) | ![Per-project access grants for teams, users and Entra groups](docs/screenshots/project-isolation.png) |
| **Schedules** | **CVE sources & MTTR definition** |
| ![Built-in scheduler with cron presets, time zones, next runs and run history](docs/screenshots/schedules.png) | ![Built-in and custom CVE sources and the MTTR clock-start setting](docs/screenshots/cve-sources.png) |
| **Fix verification (proof of remediation)** | **Tamper-evident audit log** |
| ![A claimed mitigation waiting for the security team to confirm or reject it](docs/screenshots/fix-verification.png) | ![Hash-chained audit log with chain verification and signed checkpoints](docs/screenshots/audit-log.png) |
| **SIEM forwarding (Sentinel, Splunk, webhook)** | **Sessions** |
| ![Sentinel destination using the Azure VM managed identity, and a Splunk HEC destination](docs/screenshots/siem.png) | ![Active sessions with idle timeout, concurrent-session cap and revocation](docs/screenshots/sessions.png) |
| **API tokens** | |
| ![Scoped, expiring API tokens shown once at creation](docs/screenshots/api-tokens.png) | |
| **Sign in** | **Mobile (TeamLead, scoped to one project)** |
| ![Entra ID SAML sign-in with local dev personas](docs/screenshots/login.png) | <img src="docs/screenshots/mobile-overview.png" alt="Mobile overview" width="280" /> |

Screenshots use fictional demo data (Contoso) served by the Playwright API mock in `frontend/e2e/fixtures.ts`. Regenerate them with `cd frontend && npm run screenshots`.

---

## Key Capabilities

- **Native AOT .NET 11 Minimal APIs**: `WebApplication.CreateSlimBuilder`, source-generated `System.Text.Json` (`AppJsonSerializerContext`), explicit typed `Npgsql` data access (zero reflection), and advisory-locked embedded SQL migrations.
- **Microsoft Entra ID SAML 2.0 SSO**: Pure managed AOT-safe Exclusive C14N + XML DSIG verifier (with XSW protections), SP-initiated & IdP-initiated login, SP Metadata XML (`/api/auth/saml/metadata`), Single Logout, group-to-role RBAC (`SecurityAdmin`, `SecurityAnalyst`, `TeamLead`, `TeamMember`, `ReadOnly`), and Microsoft Graph group overage resolution (`>150` groups).
- **Azure DevOps Repository Polling**: Multi-org discovery via PAT, Entra Service Principal, or Workload Identity (encrypted at rest using AES-256-GCM envelope encryption), include/exclude project/repo filters, commit-SHA deduplication, and bounded-concurrency background scan workers with exponential backoff and per-job logs.
- **Multi-Ecosystem SBOM & Diffing**: Standardised **CycloneDX 1.6 JSON** and **SPDX 2.3 JSON** via `ISbomGenerator` / `IVulnerabilityScanner` wrapping `syft`, `trivy`, and `osv-scanner` plus a native built-in multi-ecosystem manifest/lockfile parser (`.NET`, `Python`, `Node.js/TS`, `Go`, `Rust`, `PHP`, `Ruby`, `Java/Maven/Gradle`, `Swift/CocoaPods`, `Dart/Pub`, `GitHub Actions`, `Azure Pipelines`, and `Dockerfiles`) with snapshot-to-snapshot dependency diffs (`Added`, `Removed`, `Upgraded`, `Downgraded`).
- **Threat-Intelligence Enrichment & Zero-Reclone Re-evaluation**: Pluggable `IThreatIntelFeed` supporting **OSV / NVD / GHSA**, **CISA KEV**, **FIRST EPSS**, **pwn.watch**, **cve.now**, and custom JSON feeds (e.g., ACSC advisories). Cached in PostgreSQL; feed refreshes automatically re-evaluate all existing SBOMs and recompute priority scores (0–100) without re-cloning repos.
- **Team Remediation, MTTR, Project Isolation & ACS Email**: Strict per-project access grants (`User`, `EntraGroup`, `Team`) so teams cannot see each other's Azure DevOps projects; global & per-team **Outstanding Remediation Aging & MTTR** scorecards; **Azure Communication Services** HMAC-SHA256 email reminders/nagging with a **Custom Themed Email Template Studio** + live preview; one-click CycloneDX/SPDX/CSV/Printable HTML-PDF exports; **ServiceNow** & **Jira (Cloud/Data Center)** two-way ticketing + auto-ticket rules; and **Webhook / Teams / Slack / SMTP** notifications.
- **Enterprise controls**: a **tamper-evident, hash-chained audit log** with signed checkpoints, **SIEM forwarding** to Microsoft Sentinel (Azure managed identity, no stored secret), Splunk HEC and signed webhooks, **session governance** (idle timeout, concurrent-session cap, revocation), **scoped API tokens** for automation, and **VEX** exports (OpenVEX and CycloneDX 1.6). See [Enterprise controls](#enterprise-controls).
- **3 Deployment Modes**:
  1. **Full-Stack Web App** (Docker Compose / Homelab / Container Apps)
  2. **Serverless Azure Functions** ([backend/src/SbomTracker.Functions](backend/src/SbomTracker.Functions)) — timer-triggered scanning, SLA/KEV reminder emails, and weekly team MTTR summary digests
  3. **Headless `.NET 11` Native AOT CLI** (`SbomTracker.Api scan`, `poll-and-scan`, `send-reminders --weekly-digest`) — drop straight into **Azure DevOps Pipelines** ([pipelines/azure-pipelines.yml](pipelines/azure-pipelines.yml)) with KEV quality gates and ACS email alerting!

---

## Quick Start (Local Development)

### Option A: Docker Compose (Recommended)

```bash
cp .env.example .env
# Optional: generate a 32-byte AES-256 master key (required in Production)
# openssl rand -base64 32
docker compose up --build
```

Open **http://localhost:3000**. Because `ASPNETCORE_ENVIRONMENT=Development` and `ENABLE_DEV_MODE=true` are enabled in `.env.example`, you will see the **Local Development Mode** persona picker with 5 pre-mapped Entra ID test personas (`SecurityAdmin`, `SecurityAnalyst`, `TeamLead`, `TeamMember`, `ReadOnly`) and seeded demo repositories, SBOMs, and KEV/pwn.watch/cve.now findings.

> **Production Safety**: `Auth:EnableDevMode` is hard-rejected at startup if `ASPNETCORE_ENVIRONMENT=Production`. The default compose file publishes the UI and API on `127.0.0.1` only and does not publish PostgreSQL, so the dev persona login is not reachable from your network. Do not expose this Development stack on a shared network.

### Option B: Run Locally Without Docker

Prerequisites: `.NET 11 SDK`, `Node.js 22+`, `PostgreSQL 16+` (and optionally `syft`, `trivy`, `osv-scanner`, `git`).

1. **Start PostgreSQL** and create database `sbom_tracker` (matching `backend/src/SbomTracker.Api/appsettings.Development.json`).
2. **Run the .NET 11 backend**:
   ```bash
   cd backend/src/SbomTracker.Api
   dotnet run
   ```
   The API starts on `http://localhost:5000` / `http://localhost:8080`, runs embedded SQL migrations automatically, and seeds demo data when `App:EnableDemoSeed=true`.
3. **Run the React frontend**:
   ```bash
   cd frontend
   npm install
   VITE_API_PROXY_TARGET=http://localhost:8080 npm run dev
   ```
   Open **http://localhost:5173**.

---

### Frontend tests

```bash
cd frontend
npm test                    # Vitest unit tests
npx playwright install chromium
npm run test:e2e            # Playwright e2e (desktop + mobile), API mocked, no backend needed
npm run screenshots         # regenerate docs/screenshots/*.png
```

The e2e suite covers sign-in, the overview, KEV filtering, the finding drawer, repositories, settings tabs, mobile navigation, horizontal-overflow checks on every page, and team segmentation: a TeamLead and a TeamMember only see their own project's repositories and findings, and cannot reach Settings.

## Native AOT Build & Verification

Verify the backend compiles and publishes cleanly as a self-contained `.NET 11` Native AOT binary with **zero trim or AOT warnings**:

```bash
dotnet test backend/SbomTracker.slnx -c Release
dotnet publish backend/src/SbomTracker.Api/SbomTracker.Api.csproj -c Release -o backend/publish-aot /p:TreatWarningsAsErrors=true
```

Run the frontend test suite and production bundle:

```bash
cd frontend
npm test
npm run build
```

---

## Configuring Microsoft Entra ID Enterprise Application (SAML 2.0)

1. In the **Microsoft Entra admin center**, go to **Enterprise applications → New application → Create your own application** (Non-gallery).
2. Under **Single sign-on → SAML**:
   - Download SP Metadata from `https://<your-domain>/api/auth/saml/metadata` and upload it, **or** set:
     - **Identifier (Entity ID)**: `https://<your-domain>/saml/metadata`
     - **Reply URL (ACS)**: `https://<your-domain>/api/auth/saml/acs`
     - **Logout URL (SLS)**: `https://<your-domain>/api/auth/saml/sls`
3. Under **Attributes & Claims → Add a group claim**:
   - Select **Security groups** (or **Groups assigned to the application**).
   - Source attribute: **Group ID** (Object ID GUIDs).
   - Claim URI matches the default `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`.
4. Download the **Certificate (Base64 PEM)** and copy the **Login URL**, **Microsoft Entra Identifier**, and **Logout URL**.
5. In SBOM Sentinel, sign in as `SecurityAdmin`, open **Admin Settings → Entra ID SAML & Roles**:
   - Paste the IdP Entity ID, SSO URL, SLO URL, and IdP Signing Certificate PEM.
   - *(Optional — Group Overage)*: If users belong to >150 Entra ID groups, Entra emits a `groups.link` overage claim. Enter a Graph App Registration's **Tenant ID**, **Client ID**, and **Client Secret** (with `GroupMember.Read.All` application permission) so SBOM Sentinel resolves full group membership via Microsoft Graph.
   - Add **Entra Group-to-Role Mappings** mapping each Entra Group Object ID to `SecurityAdmin`, `SecurityAnalyst`, `TeamLead`, `TeamMember`, or `ReadOnly` (and optional Team scope).
6. In production, set:
   ```env
   ASPNETCORE_ENVIRONMENT=Production
   Auth__EnableDevMode=false
   Auth__RequireSecureCookie=true
   SBOM_MASTER_KEY=<32-byte-base64-key>
   ```

---

## Connecting Azure DevOps Organisations

1. Open **Admin Settings → Azure DevOps Orgs**.
2. Add an organisation URL (`https://dev.azure.com/<org>`) and choose an auth method:
   - **PAT**: Create a Personal Access Token with **Code (Read)** & **Project and Team (Read)** scope. Encrypted at rest using envelope encryption.
   - **Entra Service Principal**: Provide `TenantId`, `ClientId`, and `ClientSecret` (acquires a token for Azure DevOps resource `499b84ac-1321-427f-aa17-267ca6975798/.default`).
   - **Entra Workload Identity**: Mount `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID`, and `AZURE_TENANT_ID` (e.g., AKS Workload Identity).
3. Configure optional comma-separated wildcard filters (`Core*,Payments-*`) and poll interval (minutes). Click **Poll Now** to trigger immediate discovery and scanning.

---

## Connecting GitHub (github.com and GitHub Enterprise Server)

GitHub is a second source provider next to Azure DevOps. In **Settings → Source connections**, choose **GitHub** and enter the organisation or user URL, for example `https://github.com/my-org` or `https://ghes.example.com/my-org`.

- **Personal access token:** a fine-grained PAT with *Contents: read* and *Metadata: read* on the repositories to scan. For a *user* account, a PAT lists only that user's public repositories; use an organisation connection or a GitHub App for private repositories.
- **GitHub App (recommended):** create an app with *Contents: read* and *Metadata: read*, install it on the organisation, then enter the app's **client ID**, the **installation ID** and the app's **private key (PEM)**. Muster signs an RS256 JWT and uses short-lived (1 hour) installation tokens.
- GitHub repositories are grouped by owner, so **project access grants apply per GitHub organisation or user**. The repo include/exclude filters and an optional **topic** filter narrow what is polled. Archived and empty repositories are skipped.
- Clone URLs must be https on the connection's own host, and the token reaches git only through the environment of the git child process, never its arguments.
- Each poll makes one API call per repository to read its HEAD commit. Very large organisations (thousands of repositories) should use a GitHub App and a longer poll interval.

To scan from GitHub Actions instead, copy [`pipelines/github-actions-muster-scan.yml`](pipelines/github-actions-muster-scan.yml) to `.github/workflows/` in the repository. It reads `GITHUB_REPOSITORY`, `GITHUB_REF_NAME` and `GITHUB_SHA` automatically.

## Scheduling (built in, configured in the UI)

The Docker deployment schedules its own work, so it needs no external cron. A .NET background service (`JobSchedulerService`) reads the `scheduled_jobs` table every 15 seconds and runs whatever is due. Admins change schedules in **Settings → Schedules**:

| Job | Default | What it does |
|---|---|---|
| Fetch CVE data: *each source* | per source (KEV every 2 h, OSV every 3 h, EPSS every 6 h, …) | Downloads the source and re-scores existing findings, with no re-clone |
| Poll repositories | every 15 min | Azure DevOps + GitHub discovery; scans repos with new commits |
| SLA breaches and risk-acceptance expiry | every 15 min | Flags overdue findings and reopens expired risk acceptances |
| Verify claimed fixes | every 30 min | Rescans repos with Resolved claims waiting for proof (see MTTR below) |
| Remediation reminder emails | weekdays 09:00 | ACS reminder emails |
| Weekly team MTTR digest | Mondays 08:00 | One digest per team |
| Sync ServiceNow / Jira ticket status | every 10 min | Two-way status sync by polling |
| Purge expired sessions | hourly | Housekeeping |

- Pick a preset ("Every 6 hours", "Weekdays at 09:00") or enter any 5-field cron. Choose an IANA **time zone**, for example `Australia/Sydney`; daylight saving is handled. The editor shows the next run times before you save.
- **Run now** starts a job within 15 seconds. **History** lists each run with its trigger, its result and any error.
- Guard rails: CVE sources can run at most every 15 minutes and repository polling at most every 5 minutes, so a schedule can't flood an external API.
- Runs are leased in PostgreSQL, so you can run several Muster containers against one database and each job still runs once. A run that crashes gives up its lease after 30 minutes.
- Only SecurityAdmins can edit schedules. SecurityAnalysts can view them and use **Run now**. Every change is written to the audit log.
- Set `Workers__EnableBackgroundWorkers=false` to switch the scheduler off, for example when the Azure Functions host or the CLI does the work instead.

## CVE sources (built-in and your own)

**Settings → CVE sources & MTTR** lists the built-in sources (OSV/NVD/GHSA, CISA KEV, FIRST EPSS, pwn.watch, cve.now). Built-in sources can be paused but not deleted. Use **Add source** to add your own with no code:

1. Enter a name, an `https://` URL and, if needed, an API key. The key is encrypted at rest and never sent along a redirect.
2. Pick a format preset: **NVD CVE API 2.0**, **CVE JSON 5**, **KEV-style list**, **OSV list**, or **Generic JSON**. For Generic JSON, map dot-paths to the CVE ID, title, severity, CVSS, published date, advisory URL and optional known-exploited / actively-exploited flags, for example `vulnerabilities` → `cve.id`.
3. **Test source** fetches once and shows the first records, without saving anything.
4. Choose a fetch schedule and save. The source then appears under **Schedules** like any other job.

Published dates from every source become the finding's **disclosed** date, which MTTR can start from.

## How MTTR is calculated

**MTTR = mean time to remediate, counting only fixes that have been proven.**

```
 disclosed / found ──► team marks Resolved or Mitigated ──► proof ──► counts towards MTTR
   (clock starts)          (clock stops here)            ├─ clean rescan (automatic)
                                                         └─ security team confirms
                         still detected / rejected ──► reopened, clock keeps running
```

- **Clock start:** set in **Settings → CVE sources & MTTR**.
  - *Disclosed or found, whichever is earlier* (default): the advisory's public disclosure date, or the first Muster scan that found it in the repository if that was earlier.
  - *Public disclosure*: the disclosure date, falling back to first detection when no source knows it.
  - *Found by a scan*: when a Muster scan first found it.
- **Clock stop:** when the team marked the finding **Resolved** or **Mitigated** in Muster. A Jira or ServiceNow ticket closing also counts as a claim. The fix only counts towards MTTR once it is **proven**:
  - **Automatic proof:** the next scan of the repository on a newer commit no longer detects the vulnerable package. The claim is verified and its time-to-remediate counts. The **Verify claimed fixes** job (default every 30 minutes, under **Schedules**) rescans repositories with unproven claims, so teams don't have to wait for their next commit.
  - **Disproved automatically:** if a scan of a newer commit still detects the package, the claim is rejected, the finding is reopened, and the clock keeps running. A scan of the *same* commit the fix was claimed on just waits; the fix may not be pushed yet.
  - **Confirmed by a person:** a scan can't prove a mitigation (a WAF rule, a disabled feature). Those claims wait for a SecurityAdmin or SecurityAnalyst to **Confirm fix** or **Reject and reopen** (a reason is required) in the finding drawer. Nobody can verify a fix they claimed themselves.
- **Verification policy** (Settings → CVE sources & MTTR):
  - *Automatic rescan, or security team confirms* (default).
  - *Automatic rescan only*: code fixes must be proven by a scan; mitigations still need a person.
  - *Security team confirms every fix*: scan results are shown as evidence only.
- **Review window:** claims still unproven after this time (default 72 hours) are flagged on the dashboard as needing review.
- **Queue:** **Findings → Fix proof: Fixes awaiting verification** lists every unproven claim. The dashboard links to it.
- **Average:** over verified fixes only. Open findings, unproven claims and rejected claims are excluded and shown as separate counts. **Mean time to acknowledge** (disclosure or detection → first assignment or triage) is reported next to it as a responsiveness metric.
- **Per finding:** each finding's drawer shows its **Remediation timeline** (disclosed → found → acknowledged → fix claimed → proof) and its own time to remediate. Team MTTR, emails and the weekly digest use the same rules.
- **Upgrading:** migration `007` marks findings that were already Resolved or Mitigated as *awaiting verification*, so old unproven closures don't inflate MTTR. The next verification scan proves or reopens them; mitigations need a person.

## Enterprise controls

### Tamper-evident audit log
Every audit entry (sign-ins and failed sign-ins, triage, risk acceptances, fix verification, every settings change, exports, token and session actions) is chained: its SHA-256 hash covers its own fields and the previous entry's hash. PostgreSQL computes the hash in a trigger and **refuses `UPDATE`, `DELETE` and `TRUNCATE`** on the audit table, so the application itself can't rewrite history.

- **Verify:** **Settings → Audit log → Verify chain** recomputes every hash and reports the first entry that was changed, inserted, reordered or deleted.
- **Signed checkpoints:** an hourly job (`audit-checkpoint`) signs the chain head with an HMAC key that is stored only in encrypted form (wrapped by the app's key-encryption key). Each checkpoint also signs the previous one and is announced in the chain. Deleting the newest entries, deleting checkpoints, or swapping the signing key all fail verification. Someone with database access but without the KEK can't rewrite history and re-sign it.
- **Independent copy:** forwarding to a SIEM (below) keeps a second copy with every entry's hash and the previous hash, so the SIEM can prove the sequence too.
- **Search and export:** filter by actor, action, entity and date; export as CSV or JSON Lines (exports are audited).
- **Upgrading:** migration `008` chains existing entries in order and records an `AuditChainSealed` entry saying how many were chained retroactively.

### SIEM forwarding
**Settings → SIEM** streams the audit log in order to one or more destinations. Each destination has its own cursor: delivery is at-least-once, resumes after an outage, and never skips. The `siem-forward` job runs every minute (configurable in **Schedules**); **Send now** and **Test** are on each destination.

| Destination | Endpoint | Authentication |
|---|---|---|
| **Microsoft Sentinel** | Azure Monitor **Logs Ingestion API** (DCR logs-ingestion endpoint or a DCE), stream `Custom-MusterAudit` | **Managed identity** (recommended) or an Entra app registration client secret |
| **Splunk** | HTTP Event Collector, `https://host:8088/services/collector/event` | HEC token |
| **Webhook** | Any HTTPS URL | `X-Muster-Signature: sha256=<HMAC-SHA256 of "{X-Muster-Timestamp}.{body}">` |

**Managed identity, no stored secret.** When Muster runs on Azure, choose *Managed identity* and leave the secret empty:

- **Azure VM or VM scale set** (including Docker on the VM): Muster gets tokens from the Instance Metadata Service (`169.254.169.254`). Enable a system-assigned identity on the VM, or attach a user-assigned identity and put its client ID on the destination. The container must be able to reach `169.254.169.254` (the default for Docker bridge networking).
- **App Service, Container Apps, Functions:** uses `IDENTITY_ENDPOINT` / `IDENTITY_HEADER` automatically.
- **AKS:** uses workload identity (`AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`).

**Sentinel setup (once):**
1. In the Log Analytics workspace behind Sentinel, create a custom table `MusterAudit_CL` with columns `TimeGenerated` (datetime), `EventId` (long), `Action`, `ActorEmail`, `ActorId`, `EntityType`, `EntityId` (string), `Details` (dynamic), `EntryHash`, `PrevHash`, `Product` (string).
2. Create a data collection rule (kind `Direct`) with stream `Custom-MusterAudit` (same columns), transform `source`, output `Custom-MusterAudit_CL`. Copy its **logs ingestion endpoint** and **immutable ID** (`dcr-…`).
3. Grant the VM's managed identity (or the app registration) **Monitoring Metrics Publisher** on the DCR. Role changes can take up to 30 minutes.
4. Add the destination in **Settings → SIEM**, press **Test**. The result shows which credential was used (for example *Azure VM managed identity (IMDS)*).

Changing a destination's URL, kind or auth mode requires entering its secret again, so a stored credential can't be redirected elsewhere. Sentinel endpoints must be Azure Monitor ingestion hosts for the chosen cloud, so the managed-identity token can't be sent anywhere else. Webhook and Splunk targets must be public hosts (no localhost, private, link-local or tailnet addresses). Tokens are never followed across redirects and never appear in errors.

### Sessions
**Settings → Sessions** lists every signed-in session (user, method, client IP, user agent, last activity) and lets an admin revoke one or **sign a user out everywhere**.
- **Idle timeout** (default 60 minutes, 0 = off) signs out sessions with no activity.
- **Maximum concurrent sessions** per user (default 0 = unlimited): when exceeded, the oldest sessions are signed out.
- The absolute lifetime stays `Auth:SessionLifetimeHours`.

### API tokens
**Settings → API tokens** issues tokens for pipelines and scripts: `Authorization: Bearer mst_…`.
- Each token has a fixed role (`ReadOnly`, `TeamMember`, `TeamLead` or `SecurityAnalyst`), the teams it may see, and an expiry of at most 365 days. **Tokens can't be SecurityAdmin and are refused on every `/api/admin` route.**
- The secret is shown once; Muster stores only its SHA-256 hash and the first characters for identification. Last use is recorded; tokens can be revoked at any time. Actions taken with a token are audited under the token's name.
- A token never inherits its creator's personal project grants, and **Sign out everywhere** on a user also revokes the tokens they created.

### VEX (Vulnerability Exploitability eXchange)
A team lead or the security team can record **why a finding doesn't affect the product** (OpenVEX justification and an impact statement) in the finding drawer. Each repository exports **OpenVEX v0.2.0** and **CycloneDX 1.6 VEX** from the export bar or `GET /api/repositories/{id}/vex?format=openvex|cyclonedx`:
- verified fixes → `fixed` / `resolved`; unverified fix claims stay `affected` with an action statement;
- False Positive or Accepted Risk **with a justification** → `not_affected`; Accepted Risk without one → `affected` with `will_not_fix`. Changing the finding's status clears its VEX statement, so an old justification never carries over;
- open findings → `affected` (or `under_investigation` while New).

## Upgrade notes (enterprise controls, December 2026)

- Migration `008` makes `audit_logs` **append-only** (triggers block `UPDATE`, `DELETE` and `TRUNCATE`). Retention can no longer be handled by deleting rows; archive by exporting instead. A DBA who must remove data has to drop the triggers, which the chain and checkpoints then reveal.
- `GET /api/admin/audit-logs` now returns a page `{ items, nextBeforeId }` instead of an array.
- Two new scheduled jobs: `audit-checkpoint` (hourly) and `siem-forward` (every minute; it does nothing until a destination is enabled).
- The session idle timeout defaults to **60 minutes**. Change it in **Settings → Sessions** (set 0 to turn it off).

## Upgrade notes (security audit, December 2026)

- **IdP-initiated SAML is now off by default.** Migration `004` turns `allow_idp_initiated` off, including on existing deployments. If users sign in from the Entra **My Apps** tile, turn it back on in **Settings → Entra ID SAML**. SP-initiated sign-in (the Muster login button) is not affected. Responses must now carry a bearer `SubjectConfirmation` whose Recipient is the ACS URL. Entra ID includes it by default.
- SP-initiated SAML sets a short-lived `Secure; SameSite=None` binding cookie, so serve Muster over **HTTPS** (for example Tailscale Serve or a TLS proxy). Over plain `http://` only dev-persona sign-in works.
- Inbound ServiceNow/Jira webhooks now **require a webhook secret**. Connectors without one keep two-way sync through polling only.
- Editing a source connection's URL host, provider, auth type, client ID or tenant/installation ID requires re-entering its secret.
- Project grants for a **User** are stored against the user's ID. Grants entered as an email address now require that the user has signed in once.

## Configuring ServiceNow & Jira Ticketing

1. Open **Admin Settings → ServiceNow & Jira** and add a connector:
   - **ServiceNow**:
     - Base URL: `https://<instance>.service-now.com`
     - Config JSON:
       ```json
       { "table": "incident", "category": "Security", "assignmentGroup": "AppSec" }
       ```
       (Use `"table": "sn_vul_vulnerable_item"` for ServiceNow Vulnerability Response.)
     - **Two-way sync**: Configure a ServiceNow Business Rule / Flow to POST `{ "sys_id": "...", "number": "...", "state": "..." }` to `/api/webhooks/servicenow/<connectorId>` with header `X-Webhook-Secret: <your-secret>`. Background polling also runs automatically.
   - **Jira (Cloud or Data Center)**:
     - Base URL: `https://<org>.atlassian.net` (Cloud) or `https://jira.internal.corp` (Data Center)
     - Config JSON:
       ```json
       { "projectKey": "SEC", "issueType": "Bug", "apiVersion": "2", "labels": ["sbom-security"] }
       ```
     - **Two-way sync**: Configure a Jira Webhook for `jira:issue_updated` targeting `/api/webhooks/jira/<connectorId>` with your webhook secret (`X-Webhook-Secret` or HMAC `X-Hub-Signature-256`).
2. Add **Auto-Ticketing Rules** (e.g., automatically open a Jira or ServiceNow ticket whenever any new **CISA KEV** or **pwn.watch** finding is discovered).

---

## Adding New Threat-Intelligence Feeds

### Option 1: Configure via Admin UI (No Code)
Add a new feed record with `feedType: "CustomJson"` pointing to any internal or third-party advisory endpoint (e.g., ACSC advisories proxy) returning `{ "items": [{ "cve": "CVE-...", "title": "...", "severity": "Critical", "url": "..." }] }`.

### Option 2: Implement `IThreatIntelFeed` in C#
1. Create a class implementing `IThreatIntelFeed` in `backend/src/SbomTracker.Api/Services/ThreatIntel/`:
   ```csharp
   public sealed class AcscAdvisoryFeed(IHttpClientFactory http) : IThreatIntelFeed
   {
       public string FeedType => "Acsc";
       public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(
           FeedSyncContext context, CancellationToken ct = default)
       {
           // Fetch & parse using source-generated JsonSerializerContext (AOT-safe)
       }
   }
   ```
2. Register any new DTOs with `[JsonSerializable]` on `AppJsonSerializerContext` to preserve Native AOT compatibility.
3. Register the provider in `Program.cs`:
   ```csharp
   builder.Services.AddSingleton<IThreatIntelFeed, AcscAdvisoryFeed>();
   ```
4. Insert or configure the feed in **Admin Settings → Threat-Intel Feeds**. Every sync automatically re-evaluates all existing SBOMs and priority scores in PostgreSQL without re-cloning repositories.
