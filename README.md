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

## Key Capabilities

- **Native AOT .NET 11 Minimal APIs**: `WebApplication.CreateSlimBuilder`, source-generated `System.Text.Json` (`AppJsonSerializerContext`), explicit typed `Npgsql` data access (zero reflection), and advisory-locked embedded SQL migrations.
- **Microsoft Entra ID SAML 2.0 SSO**: Pure managed AOT-safe Exclusive C14N + XML DSIG verifier (with XSW protections), SP-initiated & IdP-initiated login, SP Metadata XML (`/api/auth/saml/metadata`), Single Logout, group-to-role RBAC (`SecurityAdmin`, `SecurityAnalyst`, `TeamLead`, `TeamMember`, `ReadOnly`), and Microsoft Graph group overage resolution (`>150` groups).
- **Azure DevOps Repository Polling**: Multi-org discovery via PAT, Entra Service Principal, or Workload Identity (encrypted at rest using AES-256-GCM envelope encryption), include/exclude project/repo filters, commit-SHA deduplication, and bounded-concurrency background scan workers with exponential backoff and per-job logs.
- **Multi-Ecosystem SBOM & Diffing**: Standardised **CycloneDX 1.6 JSON** and **SPDX 2.3 JSON** via `ISbomGenerator` / `IVulnerabilityScanner` wrapping `syft`, `trivy`, and `osv-scanner` plus a native built-in multi-ecosystem manifest/lockfile parser (`.NET`, `Python`, `Node.js/TS`, `Go`, `Rust`, `PHP`, `Ruby`, `Java/Maven/Gradle`, `Swift/CocoaPods`, `Dart/Pub`, `GitHub Actions`, `Azure Pipelines`, and `Dockerfiles`) with snapshot-to-snapshot dependency diffs (`Added`, `Removed`, `Upgraded`, `Downgraded`).
- **Threat-Intelligence Enrichment & Zero-Reclone Re-evaluation**: Pluggable `IThreatIntelFeed` supporting **OSV / NVD / GHSA**, **CISA KEV**, **FIRST EPSS**, **pwn.watch**, **cve.now**, and custom JSON feeds (e.g., ACSC advisories). Cached in PostgreSQL; feed refreshes automatically re-evaluate all existing SBOMs and recompute priority scores (0–100) without re-cloning repos.
- **Team Remediation, MTTR, Project Isolation & ACS Email**: Strict per-project access grants (`User`, `EntraGroup`, `Team`) so teams cannot see each other's Azure DevOps projects; global & per-team **Outstanding Remediation Aging & MTTR** scorecards; **Azure Communication Services** HMAC-SHA256 email reminders/nagging with a **Custom Themed Email Template Studio** + live preview; one-click CycloneDX/SPDX/CSV/Printable HTML-PDF exports; **ServiceNow** & **Jira (Cloud/Data Center)** two-way ticketing + auto-ticket rules; and **Webhook / Teams / Slack / SMTP** notifications.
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

> **Production Safety**: `Auth:EnableDevMode` is hard-rejected at startup if `ASPNETCORE_ENVIRONMENT=Production`.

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
