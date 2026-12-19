# Architecture, Repository Layout, Database Schema & AOT Dependency Choices

## 1. Repository Layout

```text
.
├── backend/
│   ├── SbomTracker.slnx
│   ├── Dockerfile                     # Multi-stage .NET 11 Native AOT + Syft/Trivy/OSV-Scanner runtime
│   ├── src/SbomTracker.Api/
│   │   ├── SbomTracker.Api.csproj     # net11.0, PublishAot=true, zero trim/AOT warnings
│   │   ├── Program.cs                 # WebApplication.CreateSlimBuilder, DI, Minimal APIs
│   │   ├── Configuration/             # Typed AOT-bound options classes
│   │   ├── Serialization/             # Source-generated JsonSerializerContext (all DTOs & API models)
│   │   ├── Security/
│   │   │   ├── EnvelopeSecretProtector.cs   # AES-256-GCM envelope encryption + KEK providers
│   │   │   ├── Saml/                        # Pure AOT-safe SAML 2.0 SP, Exclusive C14N & XML DSIG
│   │   │   ├── EntraGroupOverageClient.cs   # Microsoft Graph group overage resolution
│   │   │   ├── AuthSessionService.cs        # Signed HTTP-only cookie & DB session management
│   │   │   └── RbacAuthorization.cs         # Role + Team-scope enforcement filters
│   │   ├── Database/
│   │   │   ├── SqlMigrationRunner.cs        # Advisory-locked embedded SQL migration runner
│   │   │   ├── Migrations/                  # Versioned PostgreSQL SQL migrations
│   │   │   └── Repositories/                # Explicit typed Npgsql repositories (zero reflection)
│   │   ├── Models/                          # Domain records, enums, API request/response DTOs
│   │   ├── Services/
│   │   │   ├── AzureDevOps/                 # Org discovery, PAT/Workload Identity auth, repo poller
│   │   │   ├── Scanners/                    # ISbomGenerator, IVulnerabilityScanner, Syft/Trivy/OSV/Built-in
│   │   │   ├── ThreatIntel/                 # IThreatIntelFeed (OSV, CISA KEV, EPSS, pwn.watch, cve.now, Custom)
│   │   │   ├── Ticketing/                   # ITicketingIntegration (ServiceNow, Jira, Auto-ticketing)
│   │   │   ├── Notifications/               # Webhook, Teams, Slack, Email (SMTP)
│   │   │   ├── Workers/                     # Channel-backed scan queue, poller, feed sync & ticket sync
│   │   │   └── Reports/                     # CycloneDX, SPDX, CSV & printable HTML/PDF exporters
│   │   └── Endpoints/                       # Grouped Minimal API route handlers
│   └── tests/SbomTracker.Tests/             # xUnit unit & Minimal API integration tests
├── frontend/
│   ├── Dockerfile                     # Multi-stage Vite build -> unprivileged Nginx static + /api proxy
│   ├── nginx.conf
│   ├── package.json                   # React 19, Vite, TypeScript, Tailwind CSS v4, Lucide, Vitest
│   └── src/
│       ├── api/                       # Typed REST client
│       ├── auth/                      # Auth context, role guards, Dev Mode persona login
│       ├── components/ui/             # shadcn/ui-style primitives (Button, Badge, Card, Dialog, Drawer, Table...)
│       ├── pages/                     # Dashboard, Repositories, Vulnerabilities, AssignedReports, AdminSettings
│       └── __tests__/                 # Vitest + React Testing Library tests
├── docs/
│   └── ARCHITECTURE.md
├── .github/workflows/ci.yml           # Backend tests, Native AOT publish check, Frontend tests & build
├── docker-compose.yml                 # PostgreSQL 17 + Backend AOT + Frontend Nginx
├── .env.example
└── README.md
```

## 2. Database Schema (PostgreSQL)

Core tables managed via embedded SQL migrations (`001_initial_schema.sql`):

- **Identity, Auth & RBAC**:
  - `users` (`id`, `entra_oid`, `email`, `display_name`, `created_at`, `last_login_at`)
  - `user_sessions` (`id`, `user_id`, `token_hash`, `roles_json`, `team_ids_json`, `entra_groups_json`, `expires_at`, `created_at`)
  - `saml_settings` (`id`, `entity_id`, `idp_entity_id`, `idp_sso_url`, `idp_slo_url`, `idp_signing_cert_pem`, `sp_signing_key_encrypted`, `sp_signing_cert_pem`, `group_claim_uri`, `graph_tenant_id`, `graph_client_id`, `graph_client_secret_encrypted`, `allow_idp_initiated`, `updated_at`)
  - `entra_group_role_mappings` (`id`, `entra_group_id`, `group_display_name`, `role`, `team_id`, `created_at`)
  - `teams` (`id`, `name`, `slug`, `description`, `entra_group_id`, `default_sla_critical_days`, `default_sla_high_days`, `default_sla_medium_days`, `default_sla_low_days`, `default_sla_kev_days`, `created_at`, `updated_at`)
- **Azure DevOps & Repository Inventory**:
  - `azure_devops_orgs` (`id`, `name`, `organization_url`, `auth_type`, `secret_encrypted`, `tenant_id`, `client_id`, `include_projects_filter`, `exclude_projects_filter`, `include_repos_filter`, `exclude_repos_filter`, `tag_filter`, `poll_interval_minutes`, `is_enabled`, `last_polled_at`, `last_error`, `created_at`)
  - `repositories` (`id`, `org_id`, `external_repo_id`, `project_name`, `name`, `default_branch`, `remote_url`, `tags_json`, `default_team_id`, `last_scanned_commit_sha`, `last_scanned_at`, `last_scan_status`, `is_enabled`, `created_at`)
- **Scanning & Normalised SBOM Storage**:
  - `scan_jobs` (`id`, `repository_id`, `trigger_type`, `triggered_by`, `status`, `commit_sha`, `attempt_count`, `max_attempts`, `started_at`, `completed_at`, `error_message`, `created_at`)
  - `scan_job_logs` (`id`, `scan_job_id`, `level`, `message`, `logged_at`)
  - `sbom_snapshots` (`id`, `repository_id`, `scan_job_id`, `commit_sha`, `branch`, `scanner_name`, `component_count`, `ecosystems_json`, `cyclonedx_json`, `spdx_json`, `created_at`)
  - `sbom_components` (`id`, `snapshot_id`, `purl`, `name`, `version`, `ecosystem`, `is_direct`, `license`, `manifest_path`, `sha256`)
  - `sbom_diffs` (`id`, `snapshot_id`, `previous_snapshot_id`, `change_type`, `purl`, `name`, `ecosystem`, `previous_version`, `new_version`)
- **Threat Intelligence & Vulnerability Findings**:
  - `threat_intel_feeds` (`id`, `provider_key`, `display_name`, `feed_type`, `endpoint_url`, `api_key_encrypted`, `sync_interval_minutes`, `is_enabled`, `last_synced_at`, `last_record_count`, `last_error`, `config_json`)
  - `threat_intel_entries` (`id`, `cve_id`, `source`, `title`, `description`, `severity`, `cvss_v3_score`, `cvss_v4_score`, `epss_score`, `epss_percentile`, `is_kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware_use`, `pwn_watch_active`, `pwn_watch_url`, `pwn_watch_summary`, `cve_now_trending`, `cve_now_url`, `affected_purls_json`, `fixed_versions_json`, `references_json`, `raw_json`, `updated_at`)
  - `vulnerability_findings` (`id`, `repository_id`, `snapshot_id`, `component_id`, `cve_id`, `advisory_id`, `package_purl`, `package_name`, `package_version`, `ecosystem`, `fixed_version`, `is_direct`, `severity`, `cvss_score`, `epss_score`, `epss_percentile`, `is_kev`, `kev_due_date`, `kev_ransomware_use`, `pwn_watch_active`, `cve_now_active`, `priority_score`, `status`, `assigned_team_id`, `assigned_user_id`, `sla_due_at`, `risk_acceptance_reason`, `risk_approved_by`, `risk_expires_at`, `first_seen_at`, `last_seen_at`, `updated_at`)
- **SBOM Report Assignments, Triage & Audit**:
  - `sbom_reports` (`id`, `title`, `repository_id`, `snapshot_id`, `assigned_team_id`, `assigned_owner_id`, `assigned_by`, `status`, `sla_due_at`, `notes`, `finding_filter_json`, `created_at`, `updated_at`)
  - `sbom_report_findings` (`report_id`, `finding_id`)
  - `finding_comments` (`id`, `finding_id`, `report_id`, `author_id`, `author_name`, `body`, `created_at`)
  - `audit_logs` (`id`, `actor_id`, `actor_email`, `action`, `entity_type`, `entity_id`, `details_json`, `created_at`)
- **Ticketing & Notifications**:
  - `ticketing_connectors` (`id`, `provider`, `name`, `base_url`, `auth_type`, `username`, `secret_encrypted`, `config_json`, `webhook_secret_encrypted`, `is_enabled`, `last_synced_at`, `created_at`)
  - `linked_tickets` (`id`, `connector_id`, `provider`, `external_id`, `external_key`, `external_url`, `external_status`, `finding_id`, `report_id`, `created_by`, `last_synced_at`, `created_at`)
  - `auto_ticket_rules` (`id`, `name`, `connector_id`, `trigger_on_kev`, `min_severity`, `trigger_on_pwn_watch`, `team_id`, `is_enabled`, `created_at`)
  - `notification_channels` (`id`, `channel_type`, `name`, `endpoint_or_host`, `secret_encrypted`, `config_json`, `notify_on_assignment`, `notify_on_kev`, `notify_on_sla_breach`, `is_enabled`, `created_at`)

## 3. AOT-Safe Dependency Choices

| Layer | Choice | Why it is Native AOT Safe |
|---|---|---|
| Runtime | `.NET 11` (`net11.0`, `<PublishAot>true</PublishAot>`) | Native AOT first-class target; zero JIT |
| Web Host | ASP.NET Core Minimal APIs + `WebApplication.CreateSlimBuilder` | Uses `EnableRequestDelegateGenerator` & `EnableConfigurationBindingGenerator` |
| Serialization | `System.Text.Json` + `[JsonSerializable]` `AppJsonSerializerContext` | 100% compile-time source generation, zero reflection |
| Database | `Npgsql` + typed `DbDataReader` mappers + embedded SQL migrations | Official AOT-ready driver; avoids EF Core/reflection ORMs completely |
| SAML 2.0 & XML DSIG | Pure managed `System.Xml` + Exclusive C14N + `RSA`/`ECDsa`/`X509Certificate2` | Zero IL2026/IL3050 warnings (avoids `SignedXml` trim warnings & reflection SAML libs) |
| Secret Encryption | Built-in `AesGcm` envelope encryption + pluggable `IKekProvider` | BCL crypto primitives, zero external dependencies |
| Subprocess Scanners | `System.Diagnostics.Process` wrapping `syft`, `trivy`, `osv-scanner` + native built-in fallback | Structured source-gen JSON parsing with timeouts & path-traversal sandboxing |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS v4, Lucide icons, shadcn/ui primitives | Fast static bundle served by Nginx |
