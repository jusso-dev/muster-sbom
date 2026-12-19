-- 001_initial_schema.sql
-- Continuous SBOM Generation, Vulnerability Scanning & Team Remediation Tracking

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- =============================================================================
-- 1. Teams, Users, Sessions & Entra ID SAML 2.0 Configuration
-- =============================================================================

CREATE TABLE IF NOT EXISTS teams (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    entra_group_id TEXT,
    default_sla_kev_days INT NOT NULL DEFAULT 7,
    default_sla_critical_days INT NOT NULL DEFAULT 14,
    default_sla_high_days INT NOT NULL DEFAULT 30,
    default_sla_medium_days INT NOT NULL DEFAULT 60,
    default_sla_low_days INT NOT NULL DEFAULT 90,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entra_oid TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (lower(email));

CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    team_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    entra_groups_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    saml_name_id TEXT,
    saml_session_index TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS saml_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    entity_id TEXT NOT NULL DEFAULT 'https://sbom-tracker.local/saml/metadata',
    acs_url TEXT NOT NULL DEFAULT 'https://sbom-tracker.local/api/auth/saml/acs',
    sls_url TEXT NOT NULL DEFAULT 'https://sbom-tracker.local/api/auth/saml/sls',
    idp_entity_id TEXT NOT NULL DEFAULT '',
    idp_sso_url TEXT NOT NULL DEFAULT '',
    idp_slo_url TEXT NOT NULL DEFAULT '',
    idp_signing_cert_pem TEXT NOT NULL DEFAULT '',
    sp_signing_key_encrypted TEXT NOT NULL DEFAULT '',
    sp_signing_cert_pem TEXT NOT NULL DEFAULT '',
    group_claim_uri TEXT NOT NULL DEFAULT 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
    graph_tenant_id TEXT NOT NULL DEFAULT '',
    graph_client_id TEXT NOT NULL DEFAULT '',
    graph_client_secret_encrypted TEXT NOT NULL DEFAULT '',
    allow_idp_initiated BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS saml_authn_requests (
    request_id TEXT PRIMARY KEY,
    relay_state TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS entra_group_role_mappings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entra_group_id TEXT NOT NULL,
    group_display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('SecurityAdmin', 'SecurityAnalyst', 'TeamLead', 'TeamMember', 'ReadOnly')),
    team_id UUID REFERENCES teams(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (entra_group_id, role, team_id)
);

CREATE INDEX IF NOT EXISTS idx_group_mappings_entra_group ON entra_group_role_mappings (entra_group_id);

-- =============================================================================
-- 2. Azure DevOps Organisations & Repositories
-- =============================================================================

CREATE TABLE IF NOT EXISTS azure_devops_orgs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    organization_url TEXT NOT NULL,
    auth_type TEXT NOT NULL CHECK (auth_type IN ('Pat', 'ServicePrincipal', 'WorkloadIdentity')),
    secret_encrypted TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL DEFAULT '',
    include_projects_filter TEXT NOT NULL DEFAULT '',
    exclude_projects_filter TEXT NOT NULL DEFAULT '',
    include_repos_filter TEXT NOT NULL DEFAULT '',
    exclude_repos_filter TEXT NOT NULL DEFAULT '',
    tag_filter TEXT NOT NULL DEFAULT '',
    poll_interval_minutes INT NOT NULL DEFAULT 60,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_polled_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS repositories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES azure_devops_orgs(id) ON DELETE CASCADE,
    external_repo_id TEXT NOT NULL,
    project_name TEXT NOT NULL,
    name TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    remote_url TEXT NOT NULL,
    tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_team_id UUID REFERENCES teams(id) ON DELETE SET NULL,
    last_scanned_commit_sha TEXT,
    last_scanned_at TIMESTAMPTZ,
    last_scan_status TEXT NOT NULL DEFAULT 'NeverScanned',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, external_repo_id)
);

CREATE INDEX IF NOT EXISTS idx_repositories_org ON repositories (org_id);
CREATE INDEX IF NOT EXISTS idx_repositories_team ON repositories (default_team_id);

-- =============================================================================
-- 3. Scan Jobs, SBOM Snapshots, Components & Diffs
-- =============================================================================

CREATE TABLE IF NOT EXISTS scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('Scheduled', 'Manual', 'ForceRescan', 'FeedReEval')),
    triggered_by TEXT NOT NULL DEFAULT 'system',
    status TEXT NOT NULL CHECK (status IN ('Queued', 'Running', 'Succeeded', 'Failed', 'Skipped', 'Cancelled')),
    commit_sha TEXT,
    attempt_count INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_repo_created ON scan_jobs (repository_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs (status);

CREATE TABLE IF NOT EXISTS scan_job_logs (
    id BIGSERIAL PRIMARY KEY,
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    level TEXT NOT NULL DEFAULT 'Info',
    message TEXT NOT NULL,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_job_logs_job ON scan_job_logs (scan_job_id, id);

CREATE TABLE IF NOT EXISTS sbom_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_job_id UUID REFERENCES scan_jobs(id) ON DELETE SET NULL,
    commit_sha TEXT NOT NULL,
    branch TEXT NOT NULL,
    scanner_name TEXT NOT NULL,
    component_count INT NOT NULL DEFAULT 0,
    ecosystems_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    cyclonedx_json TEXT NOT NULL,
    spdx_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sbom_snapshots_repo_created ON sbom_snapshots (repository_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sbom_components (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id UUID NOT NULL REFERENCES sbom_snapshots(id) ON DELETE CASCADE,
    purl TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    is_direct BOOLEAN NOT NULL DEFAULT FALSE,
    license TEXT NOT NULL DEFAULT '',
    manifest_path TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sbom_components_snapshot ON sbom_components (snapshot_id);
CREATE INDEX IF NOT EXISTS idx_sbom_components_purl ON sbom_components (purl);
CREATE INDEX IF NOT EXISTS idx_sbom_components_eco_name ON sbom_components (ecosystem, lower(name));

CREATE TABLE IF NOT EXISTS sbom_diffs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id UUID NOT NULL REFERENCES sbom_snapshots(id) ON DELETE CASCADE,
    previous_snapshot_id UUID REFERENCES sbom_snapshots(id) ON DELETE SET NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('Added', 'Removed', 'Upgraded', 'Downgraded')),
    purl TEXT NOT NULL,
    name TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    previous_version TEXT,
    new_version TEXT
);

CREATE INDEX IF NOT EXISTS idx_sbom_diffs_snapshot ON sbom_diffs (snapshot_id);

-- =============================================================================
-- 4. Threat Intelligence Feeds & Vulnerability Findings
-- =============================================================================

CREATE TABLE IF NOT EXISTS threat_intel_feeds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    feed_type TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    api_key_encrypted TEXT NOT NULL DEFAULT '',
    sync_interval_minutes INT NOT NULL DEFAULT 180,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_synced_at TIMESTAMPTZ,
    last_record_count INT NOT NULL DEFAULT 0,
    last_error TEXT,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_intel_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Medium',
    cvss_v3_score DOUBLE PRECISION,
    cvss_v4_score DOUBLE PRECISION,
    epss_score DOUBLE PRECISION,
    epss_percentile DOUBLE PRECISION,
    is_kev BOOLEAN NOT NULL DEFAULT FALSE,
    kev_date_added DATE,
    kev_due_date DATE,
    kev_ransomware_use BOOLEAN NOT NULL DEFAULT FALSE,
    pwn_watch_active BOOLEAN NOT NULL DEFAULT FALSE,
    pwn_watch_url TEXT,
    pwn_watch_summary TEXT,
    cve_now_trending BOOLEAN NOT NULL DEFAULT FALSE,
    cve_now_url TEXT,
    affected_purls_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    fixed_versions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    raw_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (cve_id, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_cve ON threat_intel_entries (cve_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_kev ON threat_intel_entries (is_kev) WHERE is_kev = TRUE;
CREATE INDEX IF NOT EXISTS idx_threat_intel_pwn ON threat_intel_entries (pwn_watch_active) WHERE pwn_watch_active = TRUE;

CREATE TABLE IF NOT EXISTS vulnerability_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    snapshot_id UUID NOT NULL REFERENCES sbom_snapshots(id) ON DELETE CASCADE,
    component_id UUID REFERENCES sbom_components(id) ON DELETE SET NULL,
    cve_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    package_purl TEXT NOT NULL,
    package_name TEXT NOT NULL,
    package_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    fixed_version TEXT NOT NULL DEFAULT '',
    is_direct BOOLEAN NOT NULL DEFAULT FALSE,
    severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
    cvss_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_percentile DOUBLE PRECISION NOT NULL DEFAULT 0,
    is_kev BOOLEAN NOT NULL DEFAULT FALSE,
    kev_date_added DATE,
    kev_due_date DATE,
    kev_ransomware_use BOOLEAN NOT NULL DEFAULT FALSE,
    pwn_watch_active BOOLEAN NOT NULL DEFAULT FALSE,
    pwn_watch_url TEXT,
    cve_now_active BOOLEAN NOT NULL DEFAULT FALSE,
    cve_now_url TEXT,
    priority_score INT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Assigned', 'InProgress', 'Mitigated', 'AcceptedRisk', 'FalsePositive', 'Resolved')),
    assigned_team_id UUID REFERENCES teams(id) ON DELETE SET NULL,
    assigned_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    sla_due_at TIMESTAMPTZ,
    risk_acceptance_reason TEXT,
    risk_approved_by TEXT,
    risk_expires_at TIMESTAMPTZ,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (repository_id, cve_id, package_purl)
);

CREATE INDEX IF NOT EXISTS idx_findings_repo ON vulnerability_findings (repository_id);
CREATE INDEX IF NOT EXISTS idx_findings_team ON vulnerability_findings (assigned_team_id);
CREATE INDEX IF NOT EXISTS idx_findings_priority ON vulnerability_findings (priority_score DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status ON vulnerability_findings (status);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON vulnerability_findings (cve_id);

-- =============================================================================
-- 5. SBOM Reports, Comments & Audit Trail
-- =============================================================================

CREATE TABLE IF NOT EXISTS sbom_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    snapshot_id UUID NOT NULL REFERENCES sbom_snapshots(id) ON DELETE CASCADE,
    assigned_team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    assigned_owner_id UUID REFERENCES users(id) ON DELETE SET NULL,
    assigned_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Assigned' CHECK (status IN ('New', 'Assigned', 'InProgress', 'Mitigated', 'AcceptedRisk', 'FalsePositive', 'Resolved')),
    sla_due_at TIMESTAMPTZ NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    finding_filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sbom_reports_team ON sbom_reports (assigned_team_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sbom_report_findings (
    report_id UUID NOT NULL REFERENCES sbom_reports(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
    PRIMARY KEY (report_id, finding_id)
);

CREATE TABLE IF NOT EXISTS finding_comments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id UUID REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
    report_id UUID REFERENCES sbom_reports(id) ON DELETE CASCADE,
    author_id UUID REFERENCES users(id) ON DELETE SET NULL,
    author_name TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (finding_id IS NOT NULL OR report_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_comments_finding ON finding_comments (finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_comments_report ON finding_comments (report_id, created_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_id UUID,
    actor_email TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs (entity_type, entity_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);

-- =============================================================================
-- 6. Ticketing Connectors, Linked Tickets, Auto-Ticket Rules & Notifications
-- =============================================================================

CREATE TABLE IF NOT EXISTS ticketing_connectors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL CHECK (provider IN ('ServiceNow', 'Jira')),
    name TEXT NOT NULL UNIQUE,
    base_url TEXT NOT NULL,
    auth_type TEXT NOT NULL DEFAULT 'Basic',
    username TEXT NOT NULL DEFAULT '',
    secret_encrypted TEXT NOT NULL DEFAULT '',
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    webhook_secret_encrypted TEXT NOT NULL DEFAULT '',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS linked_tickets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    connector_id UUID NOT NULL REFERENCES ticketing_connectors(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    external_id TEXT NOT NULL,
    external_key TEXT NOT NULL,
    external_url TEXT NOT NULL,
    external_status TEXT NOT NULL DEFAULT 'Open',
    finding_id UUID REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
    report_id UUID REFERENCES sbom_reports(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_linked_tickets_finding ON linked_tickets (finding_id);
CREATE INDEX IF NOT EXISTS idx_linked_tickets_report ON linked_tickets (report_id);
CREATE INDEX IF NOT EXISTS idx_linked_tickets_external ON linked_tickets (connector_id, external_id);

CREATE TABLE IF NOT EXISTS auto_ticket_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    connector_id UUID NOT NULL REFERENCES ticketing_connectors(id) ON DELETE CASCADE,
    trigger_on_kev BOOLEAN NOT NULL DEFAULT TRUE,
    trigger_on_pwn_watch BOOLEAN NOT NULL DEFAULT FALSE,
    min_severity TEXT NOT NULL DEFAULT 'Critical' CHECK (min_severity IN ('Critical', 'High', 'Medium', 'Low')),
    team_id UUID REFERENCES teams(id) ON DELETE SET NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_type TEXT NOT NULL CHECK (channel_type IN ('Webhook', 'Teams', 'Slack', 'Email')),
    name TEXT NOT NULL UNIQUE,
    endpoint_or_host TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL DEFAULT '',
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    notify_on_assignment BOOLEAN NOT NULL DEFAULT TRUE,
    notify_on_kev BOOLEAN NOT NULL DEFAULT TRUE,
    notify_on_sla_breach BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 7. Seed Default SAML Settings Row & Built-In Threat Intel Feed Definitions
-- =============================================================================

INSERT INTO saml_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

INSERT INTO threat_intel_feeds (provider_key, display_name, feed_type, endpoint_url, sync_interval_minutes, is_enabled)
VALUES
    ('osv', 'OSV / NVD / GHSA', 'Osv', 'https://api.osv.dev/v1/querybatch', 180, TRUE),
    ('cisa-kev', 'CISA Known Exploited Vulnerabilities (KEV)', 'CisaKev', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 120, TRUE),
    ('epss', 'FIRST EPSS (Exploit Prediction Scoring System)', 'Epss', 'https://api.first.org/data/v1/epss', 360, TRUE),
    ('pwn-watch', 'pwn.watch Active Exploitation Intelligence', 'PwnWatch', 'https://pwn.watch/feed.json', 60, TRUE),
    ('cve-now', 'cve.now Real-Time CVE Tracker', 'CveNow', 'https://cve.now/api/v1/cves', 60, TRUE)
ON CONFLICT (provider_key) DO NOTHING;
