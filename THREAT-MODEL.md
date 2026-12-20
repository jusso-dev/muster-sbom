# Threat model: Muster
<!-- threat-model-format: 1 -->

## System
Muster discovers repositories in Azure DevOps (AzDO) organisations. It shallow-clones them, generates CycloneDX/SPDX SBOMs
(syft, trivy, osv-scanner subprocesses and a built-in manifest parser), enriches findings from threat-intel feeds, and
tracks remediation per team. Notifications go out through ACS email, ServiceNow/Jira and webhooks. There are three hosts
built from one codebase: the .NET 11 Native AOT minimal API (`backend/src/SbomTracker.Api`, behind nginx serving the React
SPA in `frontend/`), an Azure Functions timer/HTTP host (`backend/src/SbomTracker.Functions`), and a headless CLI
(`backend/src/Muster.Cli`, `SbomTracker.Api scan|poll-and-scan|send-reminders`). PostgreSQL holds all state.
One deployment serves one organisation and one Entra ID tenant (assumed). Teams inside that organisation are the
segmentation boundary. The web app is reachable from the internet or the corporate network through nginx (assumed).
`docker-compose.homelab.yml` defaults to `Production`. `docker-compose.yml`/`.env.example` default to `Development` with
dev login on. Not shipped: `backend/tests/**`, `frontend/src/__tests__/**`, `scripts/**`, `DemoDataSeeder.cs`
(it runs only in Development).

## Principals
- P1 Anonymous network client: anyone who reaches nginx or the API. Controls: any HTTP request, including SAMLResponse
  form posts, RelayState, webhook bodies and headers, cookies, and Bearer tokens. Trusted for: nothing.
- P2 Repository author: anyone who can push to a repository in a polled AzDO org. Controls: file contents, manifests,
  lockfiles, symlinks, file sizes, and the repo, project and branch names returned by the AzDO API. These values flow into
  SBOMs, findings, emails, tickets and exports. Trusted for: nothing.
- P3 External data source: threat-intel feeds (OSV, KEV, EPSS, pwn.watch, cve.now, custom JSON), ServiceNow/Jira APIs,
  and webhook senders that know a connector ID. Controls: response bodies, advisory text, ticket states. Trusted for:
  advisory data only, not for authorisation.
- P4 ReadOnly user: SAML-authenticated with no mapped role, or mapped to ReadOnly. Controls: authenticated API requests.
  Trusted for: reading the projects and teams granted to them.
- P5 TeamMember: Controls: triage of findings, comments. Trusted for: contributing to their own team's or granted
  projects only.
- P6 TeamLead: Controls: report management, scans, tickets, and email nudges (including `OverrideRecipients` and
  `CustomNote`). Trusted for: managing their own team or projects where they hold a Lead grant.
- P7 SecurityAnalyst: global visibility, edits email templates, triggers polls and feed syncs. Trusted for: reading all
  teams' data. Not trusted for: SAML, connector, grant or role-mapping configuration.
- P8 SecurityAdmin: configures SAML, group->role mappings, project grants, AzDO orgs, connectors, ACS, and threat feeds.
  Trusted for: all configuration, including the outbound URLs it enters.
- P9 Entra ID IdP: Trusted for: assertions signed with the IdP certificate configured by P8.
- P10 Operator / pipeline: sets environment variables (`SBOM_MASTER_KEY`, `Auth__EnableDevMode`,
  `ASPNETCORE_ENVIRONMENT`), CLI arguments, Functions keys and cron settings. Trusted for: everything.

## Assets
- A1 Vulnerability data scoped to a project or team: repositories, SBOM snapshots, findings, reports, comments, linked
  tickets, MTTR/SLA dashboards, job logs. Disclosure to another team is the owners' top concern.
- A2 Stored secrets: AzDO PATs and service-principal secrets, ticketing credentials, webhook secrets, the ACS access key,
  the SAML SP signing key, the Graph client secret, threat-feed API keys, and the KEK (`SBOM_MASTER_KEY` or Key Vault).
- A3 Identity state: sessions, group->role mappings, team membership, project access grants.
- A4 Scanner host: it runs git and scanners on untrusted repository content while AzDO credentials are in memory.
- A5 Integrity of remediation state: finding status, risk acceptance, SLA, assignment, audit log.
- A6 The organisation's ACS sender identity and the recipients' trust in Muster emails.

## Wanted
- W1 Cross-project or cross-team data access, read or write. A user sees or changes another team's or another isolated
  project's repositories, findings, reports, SBOMs or job logs. This includes indirect paths: exports, dashboards and
  MTTR aggregates, comments, tickets pushed to a connector, email nudges or digests, bulk triage, list filters, IDs taken
  from another scope, and user or email enumeration. Where: S2, S3, S4, S6, S7. Why: owner-stated top priority
  ("teams can't see each others projects or vulnerabilities").
- W2 Authentication bypass. A forged, altered, replayed or wrapped SAML response is accepted. Dev persona login is
  reachable outside Development. A session token is accepted after logout or expiry. Where: S1. Why: owner-stated.
- W3 Privilege escalation across roles. ReadOnly or TeamMember performs a Lead action. TeamLead performs an
  Analyst/Admin action (risk acceptance, cross-team reassignment, grants, mappings). Analyst changes admin-only
  configuration. Where: S1, S2, S3. Why: owner-stated.
- W4 Secret disclosure. A2 values reach an API response, log, job log, error message, process list, email, ticket or
  export. Or they are stored unencrypted. Where: S3, S5, S6, S1. Why: owner-stated.
- W5 Command injection, argument injection, path injection or path traversal from repository content or names in the
  clone/scan pipeline. This includes symlink escape and writing or reading outside the scan workspace.
  Where: S5, S8. Why: owner-stated.
- W6 Stored XSS or HTML injection from P2-, P3- or P6-controlled text. Sinks: email templates and rendered emails,
  the printable HTML report export, and the SPA. Where: S7, S2, S9. Why: owner-stated.
- W7 SSRF through connector, feed, channel, ACS or AzDO org URLs, or through URLs that come back from external data.
  Where: S6, S3. Why: owner-stated.
- W8 Unauthenticated or cross-scope tampering with finding status through inbound ticket webhooks or ticket polling.
  Where: S4. Why: A5 integrity (assumed).

## Not wanted

## Validation
- V1 A W1 finding names two principals with concrete team mappings or project grants, the request one of them sends,
  and the handler path to the data. The path must get past `ProjectAccessResolver` and `ResolvedProjectAccess` (assumed).
- V2 A W2 finding shows a SAMLResponse that `Saml2Service.ValidateSamlResponse` accepts without the IdP private key,
  or the configuration under which dev login answers outside Development (assumed).
- V3 A W5 finding shows the repository layout, or the AzDO-returned name, and the path from
  `ScanWorkerService` / `AzureDevOpsClient.ShallowCloneAsync` to the sink under default `ScannerOptions` (assumed).
- V4 Check with `dotnet test backend/SbomTracker.slnx -c Release`. The segmentation tests are in
  `backend/tests/SbomTracker.Tests/ApiIntegrationAndRbacTests.cs`, the SAML/crypto tests in `SecurityAndSamlTests.cs`.
  Check the frontend with `cd frontend && npm test`.

## Surfaces
### S1 Authentication, SAML ACS and sessions
- paths: `backend/src/SbomTracker.Api/Endpoints/AuthEndpoints.cs`, `backend/src/SbomTracker.Api/Security/Saml/**`,
  `backend/src/SbomTracker.Api/Security/AuthSessionService.cs`, `backend/src/SbomTracker.Api/Security/EntraGroupOverageClient.cs`,
  `backend/src/SbomTracker.Api/Program.cs`, `backend/src/SbomTracker.Api/Database/Repositories/PostgresSbomStore.Identity.cs`
- reached by: P1, P9, P4-P8
- input: base64 SAMLResponse XML, RelayState, `returnUrl`, dev `PersonaKey`, session cookie or `Authorization: Bearer`.
- invariants:
  - I1 The XML is parsed with DTDs prohibited and no resolver. Enforced: `Saml2Service.cs` `ValidateSamlResponse`
    (`DtdProcessing.Prohibit`, `XmlResolver = null`).
  - I2 Exactly one direct-child Assertion is accepted, and an enveloped signature by the configured IdP certificate must
    verify on that Response or Assertion. The Reference URI must equal the signed element's `ID`. Enforced:
    `Saml2Service.cs` `ValidateSamlResponse`, `XmlDsigVerifier.cs` `VerifyEnvelopedSignature`.
  - I3 The trusted `InResponseTo` is the one covered by the signature (SubjectConfirmationData when the Assertion is
    signed) and consumes exactly that AuthnRequest, started from the same browser (`muster_saml_req` cookie). Bearer
    SubjectConfirmation (Recipient = ACS, NotOnOrAfter), Conditions NotOnOrAfter and Audience are required; each
    Assertion ID is accepted once; IdP-initiated login is off by default. Enforced: `Saml2Service.cs` `ValidateSamlResponse`,
    `AuthEndpoints.cs` `/saml/acs`, `PostgresSbomStore.Identity.cs` `TryConsumeSamlAssertionIdAsync`.
  - I4 Dev persona login works only when `EnableDevMode` is set and the environment is Development or Testing. Startup
    aborts if `EnableDevMode` is set in Production. Enforced: `AuthSessionService.cs` `IsDevModeActive`, `Program.cs`
    startup guard.
  - I5 Session tokens are 32 random bytes, stored as SHA-256 hashes, and accepted only before `expires_at`. The cookie is
    HttpOnly. Enforced: `AuthSessionService.cs` `CreateUserSessionAsync`/`AppendSessionCookie`,
    `PostgresSbomStore.Identity.cs` `GetSessionByTokenHashAsync`.
  - I6 Roles and teams come only from admin group mappings. Unmapped users get ReadOnly. Enforced:
    `AuthSessionService.cs` `ResolveRolesAndTeamsAsync`.
- sinks: session creation, role assignment, the post-login redirect.

### S2 Scoped data API (inventory, findings, reports, exports, tickets, nudges)
- paths: `backend/src/SbomTracker.Api/Endpoints/InventoryEndpoints.cs`, `backend/src/SbomTracker.Api/Endpoints/FindingsAndReportsEndpoints.cs`,
  `backend/src/SbomTracker.Api/Security/ProjectAccessResolver.cs`, `backend/src/SbomTracker.Api/Models/**`,
  `backend/src/SbomTracker.Api/Services/Reports/**`, `backend/src/SbomTracker.Api/Database/Repositories/**`
- reached by: P4, P5, P6, P7
- input: entity GUIDs (repository, snapshot, finding, report, team, connector), filters, triage bodies, bulk ID lists,
  comment bodies, export `format`, nudge `OverrideRecipients`/`CustomNote`.
- invariants:
  - I7 Every handler that reads a repository, snapshot, finding, report or job log first resolves the caller's scope and
    returns 403 unless `CanViewRepository` (or `CanViewReport`) passes for the owning repository. List endpoints filter
    by the same check. Enforced: `ProjectAccessResolver.cs` `ResolveForUserAsync`, `ResolvedProjectAccess.CanViewRepository`.
  - I8 A project with any grant is visible only to the principals granted on it. A user with any explicit grant sees
    only granted projects. Otherwise visibility falls back to the repository's default team and fails closed. Enforced:
    `ProjectAccessResolver.cs` `ResolvedProjectAccess.CanViewRepository`.
  - I9 Mutations need both an app role (`RequireRoles`) and a project/team level: comments and triage need
    `CanContributeToRepository`/`CanContributeToReport`, scans, tickets and nudges need
    `CanManageRepository`/`CanManageReport`. ReadOnly can never mutate. Enforced: `ProjectAccessResolver.cs`
    `ResolvedProjectAccess.CanManageRepository`/`CanContributeToRepository`, `AuthSessionService.cs`
    `RbacExtensions.RequireRoles`.
  - I10 Only global roles may set AcceptedRisk or reassign a finding to another team. Bulk triage validates every
    finding before it mutates any of them. Enforced: `FindingsAndReportsEndpoints.cs` `AuthorizeFindingMutation`,
    `/findings/bulk-triage` handler.
  - I11 A non-global nudge must target a finding, report or team that the caller manages. Enforced:
    `FindingsAndReportsEndpoints.cs` `/emails/nudge` handler.
  - I12 Printable HTML export encodes every interpolated field. Enforced: `ReportExporter.cs` `BuildPrintableHtmlSummary` (`enc`).
- sinks: exports (CycloneDX/SPDX/CSV/HTML), outbound tickets and emails, finding/report updates, the audit log.

### S3 Admin configuration API and secret storage
- paths: `backend/src/SbomTracker.Api/Endpoints/AdminEndpoints.cs`, `backend/src/SbomTracker.Api/Security/EnvelopeSecretProtector.cs`,
  `backend/src/SbomTracker.Api/Configuration/**`
- reached by: P6 (shared `/api/users`, `/api/teams`, `/api/ticketing-connectors`), P7, P8
- input: SAML settings and keys, group mappings, project grants, AzDO orgs and secrets, connector/feed/channel/ACS
  URLs and secrets, email templates.
- invariants:
  - I13 Every `/api/admin` route carries `RequireRoles`. SAML, mappings, grants, orgs, connectors, channels and ACS
    writes require SecurityAdmin. Enforced: `AdminEndpoints.cs` `MapAdminEndpoints`.
  - I14 Secrets are envelope-encrypted (AES-256-GCM DEK wrapped by the KEK) before storage. DTOs expose only
    `has*` booleans. Enforced: `EnvelopeSecretProtector.cs` `EnvelopeSecretProtector.ProtectAsync`, `AdminEndpoints.cs`
    `ToOrgDto`/`ToConnectorDto`/`ToFeedDto`/`ToSamlDto`.
  - I15 Non-global callers of `/api/users` get only themselves, and `/api/teams` returns only viewable teams. Enforced:
    `AdminEndpoints.cs` `/users` and `/teams` handlers.
- sinks: identity configuration, stored outbound URLs, decrypted secrets.

### S4 Inbound ticketing webhooks and ticket sync
- paths: `backend/src/SbomTracker.Api/Endpoints/FindingsAndReportsEndpoints.cs`, `backend/src/SbomTracker.Api/Services/Ticketing/**`
- reached by: P1, P3
- input: `connectorId` in the route, JSON body, `X-Webhook-Secret`, `X-Hub-Signature-256`.
- invariants:
  - I16 When the connector has a webhook secret, the request must present it or a valid HMAC-SHA256 of the body.
    Both comparisons are fixed-time. Only tickets linked to that connector are updated. Enforced:
    `FindingsAndReportsEndpoints.cs` `VerifyWebhookSecretAsync`, `FindLinkedTicketByExternalIdAsync`.
- sinks: `TicketingService.ApplyInboundTicketStatusAsync` (changes finding status).

### S5 Repository clone and scan pipeline
- paths: `backend/src/SbomTracker.Api/Services/AzureDevOps/**`, `backend/src/SbomTracker.Api/Services/Scanners/**`,
  `backend/src/SbomTracker.Api/Services/Workers/**`
- reached by: P2, P3 (AzDO API responses), P6/P7 (trigger scans)
- input: repository tree, file names and symlinks, manifest/lockfile/XML contents, `RemoteUrl`, `DefaultBranch`, repo
  and project names, scanner stdout.
- invariants:
  - I17 git and scanners are started with `UseShellExecute = false` and arguments go through `ArgumentList`, never a
    shell string. Enforced: `AzureDevOpsClient.cs` `ShallowCloneAsync`, `ExternalCliScanners.cs` `RunAsync`.
  - I18 Each scan uses a fresh GUID-named workspace, and every symlink in the clone is deleted before any scanner
    runs. Enforced: `ScannerAbstractions.cs` `IsolatedScanWorkspace.RemoveAllSymlinks`, called in `BackgroundWorkers.cs`.
  - I19 The manifest walk skips symlinked directories and files and files over `MaxManifestFileBytes`. The cloned tree
    is capped by `MaxRepositoryBytes` while git runs (a watchdog kills it). Subprocesses are bounded by
    `SubprocessTimeoutSeconds` (process tree killed on timeout); regexes have a match timeout. Enforced:
    `BuiltInManifestSbomGenerator.cs`, `AzureDevOpsClient.cs` `ShallowCloneAsync`, `SubprocessRunner.WaitOrKillAsync`.
  - I20 The AzDO credential goes to git only through `GIT_CONFIG_*` environment on the git child (never argv, never
    `.git/config`), and is removed from git error output. Hooks are disabled and only https is allowed. Enforced:
    `AzureDevOpsClient.cs` `ShallowCloneAsync`, `SanitizeGitOutput`.
- sinks: `Process.Start` (git, syft, trivy, osv-scanner), file reads, the scan job log, the stored SBOM JSON.

### S6 Outbound integrations (threat intel, ticketing, notifications, Graph)
- paths: `backend/src/SbomTracker.Api/Services/ThreatIntel/**`, `backend/src/SbomTracker.Api/Services/Ticketing/**`,
  `backend/src/SbomTracker.Api/Services/Notifications/NotificationService.cs`, `backend/src/SbomTracker.Api/Security/EntraGroupOverageClient.cs`
- reached by: P8 (configures URLs), P3 (responses), P6 (tickets on a chosen connector)
- input: stored `BaseUrl`/`EndpointUrl`/`EndpointOrHost`, external JSON, finding text in ticket bodies.
- invariants:
  - I21 External feed and ticketing responses are deserialised only through source-generated typed contexts.
    Enforced: `ThreatIntelFeeds.cs` (`AppJsonSerializerContext.Default.*`).
  - I22 Path components built into connector URLs are escaped. Enforced: `TicketingIntegrations.cs`
    (`Uri.EscapeDataString` on table, externalId).
- sinks: `HttpClient` requests to stored URLs that carry decrypted credentials, and ticket creation in external systems.

### S7 Email templates, rendering and ACS delivery
- paths: `backend/src/SbomTracker.Api/Services/Notifications/AzureCommunicationEmailService.cs`,
  `frontend/src/components/admin/AcsEmailTemplatesTab.tsx`
- reached by: P7, P8 (templates), P6 (nudges, `CustomNote`, `OverrideRecipients`), P2/P3 (repo, package and CVE text)
- input: template subject, body HTML, header, footer, colours, logo URL, substitution variables, finding fields.
- invariants:
  - I23 Header, footer, logo URL and every field in the findings table are HTML-encoded. Colours must match a hex
    pattern. Enforced: `AzureCommunicationEmailService.cs` `EmailTemplateRenderer.Render`, `BuildFindingsTableHtml`,
    `SanitizeColor`.
  - I24 The in-app preview renders in an iframe with `sandbox=""`. Enforced: `AcsEmailTemplatesTab.tsx` preview `srcDoc`.
  - I25 Scheduled nags and digests send each team only its own findings, to its own recipients. Enforced:
    `AzureCommunicationEmailService.cs` `RunAutomatedNaggingCycleAsync`, `SendNudgeAsync`.
- sinks: rendered HTML email to external mailboxes, the email dispatch log.

### S8 Headless CLI, Functions host and pipeline
- paths: `backend/src/SbomTracker.Api/Cli/**`, `backend/src/Muster.Cli/**`, `backend/src/SbomTracker.Functions/**`, `pipelines/**`
- reached by: P10, P2 (the scanned workspace in a pipeline), P1 (the Functions HTTP endpoint)
- input: CLI arguments, `BUILD_*` environment variables, workspace files, the Functions route `{task}`.
- invariants:
  - I26 The Functions HTTP trigger requires a function key. Unknown tasks are rejected. Enforced: `MusterFunctions.cs`
    `RunMusterTaskHttp` (`AuthorizationLevel.Function`).
- sinks: the same scan and email sinks as S5/S7, plus output files written to CLI-chosen paths.

### S9 Frontend SPA and edge
- paths: `frontend/src/**`, `frontend/nginx.conf`, `frontend/index.html`
- reached by: P1, P4-P8
- input: API data rendered in React, including P2/P3-controlled names and advisory text.
- invariants:
  - I27 The SPA has no `dangerouslySetInnerHTML`. The only raw HTML sink is the sandboxed preview iframe. Enforced:
    `AcsEmailTemplatesTab.tsx` (`sandbox=""`). API calls use same-origin cookies: `client.ts` `credentials: 'include'`.
- sinks: DOM rendering, links built from ticket and portal URLs.

### S10 Build and deployment configuration
- paths: `docker-compose*.yml`, `backend/Dockerfile`, `backend/src/SbomTracker.Functions/Dockerfile`, `frontend/Dockerfile`,
  `.github/workflows/**`, `.env.example`
- reached by: P10
- input: environment defaults (`ASPNETCORE_ENVIRONMENT`, `ENABLE_DEV_MODE`, master key, DB credentials).
- invariants:
  - I28 The production compose defaults to `Production` with dev mode off. Enforced: `docker-compose.homelab.yml`
    environment block, together with I4.
- sinks: dev login exposure, weak KEK, exposed ports.

### Enterprise controls (audit chain, SIEM, sessions, API tokens, VEX)
- principals: SecurityAdmin (configures everything here), SecurityAnalyst (reads the audit log, verifies the chain, publishes
  VEX), TeamLead (publishes VEX for their projects), API-token principals (scoped role, never admin), Azure identity
  endpoints (IMDS, App Service identity, Entra token endpoint), SIEM receivers.
- invariants:
  - I29 The audit log is append-only and hash-chained. Enforced: migration `008` triggers `audit_logs_chain` (computes
    `prev_hash`/`entry_hash` under an advisory lock, ignoring supplied values) and `audit_logs_append_only` /
    `audit_logs_no_truncate`; `AuditChain.ComputeHash` mirrors `muster_audit_hash` (checked by `PostgresAuditChainTests`).
  - I30 Tail deletion and history rewrites are detectable without trusting the database: checkpoints are HMAC-signed with
    a key stored only KEK-wrapped, each signature covers the previous one, every checkpoint is announced in the chain,
    unknown key ids are rejected, and verification never creates a key while checkpoints exist. Enforced:
    `AuditChainService.VerifyAsync` / `CreateCheckpointAsync` / `GetKeyAsync`.
  - I31 SIEM credentials are write-only, encrypted at rest, and invalidated when the endpoint, kind or auth mode
    changes. Azure Monitor tokens are only sent to `*.ingest.monitor.azure.{com,us,cn}` for the chosen cloud. Webhook
    and Splunk targets can't be loopback, private, link-local or CGNAT addresses (checked on save and again at
    connect time). HTTP clients never follow redirects; stored errors carry only Azure error codes, never response
    bodies or tokens. Enforced: `EnterpriseEndpoints.ValidateSiem` / `BuildSiemRecord`, `SiemNetwork`, `Program.cs`
    `siem` client `ConnectCallback`, `SiemForwarder.EnsureSuccessAsync` / `Redact`.
  - I32 API tokens can't be SecurityAdmin, are stored as SHA-256 hashes, expire within 365 days, are refused on
    `/api/admin/*`, never inherit their creator's personal (User) project grants, die with dev mode when created by a dev
    persona, and are revoked when their creator is signed out everywhere. Enforced: `EnterpriseEndpoints` create and
    revoke-sessions, `AuthSessionService.ValidateApiTokenAsync`, `ProjectAccessResolver` (`IsApiToken`),
    `AuthMiddlewareExtensions.UseMusterAuthentication`.
  - I33 Sessions expire after the idle timeout and are capped per user; revocation takes effect on the next request.
    Enforced: `AuthSessionService.AuthenticateAsync`, `CreateUserSessionAsync` (`TrimUserSessionsAsync`).
  - I34 Client IPs come from the bundled proxy's `X-Real-IP`, or the rightmost non-proxy `X-Forwarded-For` hop, and only
    when the direct peer is loopback or a private network. Enforced: `AuthSessionService.ClientIp`.
  - I35 Unauthenticated audit writes (failed SAML sign-ins) are capped per client IP and overall so the append-only log
    can't be flooded; suppressed counts are reported on the next entry for that IP. Enforced: `FailedLoginAuditBudget`.
  - I36 A `not_affected` VEX statement needs project Lead access or a security role; Accepted Risk needs a
    justification to be published as `not_affected`; a status change clears the statement (trigger
    `vulnerability_findings_clear_vex`); VEX exports only include findings the caller can see. Enforced: `EnterpriseEndpoints` `PUT /api/findings/{id}/vex` and
    `GET /api/repositories/{id}/vex`.
- sinks: audit tampering, SIEM credential exfiltration or redirection, token misuse, session hijack persistence,
  misleading VEX published to customers.

## Global invariants
- G1 Every `/api` route except `/api/health`, `/api/auth/*` and `/api/webhooks/*` is in a group with
  `RequireAuthenticated`. Enforced: `AuthSessionService.cs` `RbacExtensions.RequireAuthenticated` (applied in
  `InventoryEndpoints.cs`, `FindingsAndReportsEndpoints.cs`, `AdminEndpoints.cs`).
- G2 Only SecurityAdmin and SecurityAnalyst have global visibility. Team rights use the role mapped for that specific
  team, re-resolved from current mappings on every request. Enforced: `AuthSessionService.cs` `ResolveAccessAsync`,
  `DomainModels.cs` `AuthenticatedUser.CanManageTeam`/`CanContributeToTeam`.
- G3 Outside Development and Testing the process refuses to start without a 32-byte KEK. Enforced:
  `EnvelopeSecretProtector.cs` `MasterKeyKekProvider` constructor.
- G4 Database access uses parameterised Npgsql commands. Enforced: `PostgresSbomStore.*.cs` (`cmd.Parameters`).
