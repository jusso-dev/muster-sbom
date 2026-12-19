-- 002_acs_templates_mttr_project_access.sql
-- Azure Communication Services Email, Custom Themed Templates, Escalation/Nagging,
-- MTTR Remediation Metrics, and Strict Project-Level Access Control.

-- =============================================================================
-- 1. MTTR Tracking on Findings
-- =============================================================================

ALTER TABLE vulnerability_findings
    ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;

UPDATE vulnerability_findings
SET resolved_at = updated_at
WHERE resolved_at IS NULL
  AND status IN ('Mitigated', 'Resolved');

CREATE INDEX IF NOT EXISTS idx_findings_resolved_at ON vulnerability_findings (resolved_at);

-- =============================================================================
-- 2. Project-Level Access Control (Users, Entra Groups & Teams -> Projects)
-- =============================================================================

CREATE TABLE IF NOT EXISTS project_access_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES azure_devops_orgs(id) ON DELETE CASCADE,
    project_name TEXT NOT NULL,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('User', 'EntraGroup', 'Team')),
    principal_id TEXT NOT NULL,
    principal_display_name TEXT NOT NULL DEFAULT '',
    access_level TEXT NOT NULL DEFAULT 'Contributor' CHECK (access_level IN ('Lead', 'Contributor', 'ReadOnly')),
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, project_name, principal_type, principal_id)
);

CREATE INDEX IF NOT EXISTS idx_project_grants_project ON project_access_grants (org_id, lower(project_name));
CREATE INDEX IF NOT EXISTS idx_project_grants_principal ON project_access_grants (principal_type, lower(principal_id));

-- =============================================================================
-- 3. Azure Communication Services (ACS) Email & Escalation/Nagging Config
-- =============================================================================

CREATE TABLE IF NOT EXISTS acs_email_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    endpoint_url TEXT NOT NULL DEFAULT '',
    access_key_encrypted TEXT NOT NULL DEFAULT '',
    sender_address TEXT NOT NULL DEFAULT '',
    sender_display_name TEXT NOT NULL DEFAULT 'Muster Security',
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    nag_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    nag_interval_hours INT NOT NULL DEFAULT 24,
    nag_overdue_only BOOLEAN NOT NULL DEFAULT FALSE,
    nag_kev_interval_hours INT NOT NULL DEFAULT 12,
    default_escalation_emails TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO acs_email_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- Optional team contact emails for targeted nagging / digests
ALTER TABLE teams
    ADD COLUMN IF NOT EXISTS notification_emails TEXT NOT NULL DEFAULT '';

-- =============================================================================
-- 4. Custom Themed Email Templates & Dispatch History
-- =============================================================================

CREATE TABLE IF NOT EXISTS email_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('ReportAssigned', 'SlaNag', 'KevAlert', 'WeeklyDigest', 'Custom')),
    subject_template TEXT NOT NULL,
    header_title TEXT NOT NULL DEFAULT 'Muster Security Notice',
    body_html_template TEXT NOT NULL,
    footer_text TEXT NOT NULL DEFAULT 'Sent by Muster — Continuous SBOM & Remediation Platform',
    primary_color TEXT NOT NULL DEFAULT '#4F46E5',
    accent_color TEXT NOT NULL DEFAULT '#06B6D4',
    background_color TEXT NOT NULL DEFAULT '#0F172A',
    logo_url TEXT NOT NULL DEFAULT '',
    tone TEXT NOT NULL DEFAULT 'Firm' CHECK (tone IN ('Friendly', 'Firm', 'Urgent', 'Executive')),
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_dispatch_logs (
    id BIGSERIAL PRIMARY KEY,
    template_slug TEXT NOT NULL,
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id TEXT NOT NULL DEFAULT '',
    recipients TEXT NOT NULL,
    subject TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'AzureCommunicationServices',
    external_message_id TEXT,
    status TEXT NOT NULL DEFAULT 'Sent',
    error_message TEXT,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_dispatch_entity ON email_dispatch_logs (entity_type, entity_id, sent_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_dispatch_sent ON email_dispatch_logs (sent_at DESC);

-- Seed 4 polished default themed email templates
INSERT INTO email_templates (slug, name, event_type, subject_template, header_title, body_html_template, footer_text, primary_color, accent_color, background_color, tone, is_default)
VALUES
(
    'sla-nag-reminder',
    'Outstanding Remediation Reminder',
    'SlaNag',
    '[Muster Reminder #{{nag_count}}] {{team_name}}: {{open_count}} open findings ({{overdue_count}} past SLA) in {{project_name}}',
    'Remediation SLA Reminder',
    '<p>Hi <strong>{{team_name}}</strong>,</p><p>Here is a remediation status update for <strong>{{project_name}} / {{repo_name}}</strong>. There are currently <strong>{{open_count}}</strong> open vulnerability findings (<strong>{{kev_count}} CISA KEV</strong>, <strong>{{overdue_count}} past SLA</strong>).</p><ul><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>Last Notification:</strong> {{last_notified}}</li><li><strong>Next SLA Due:</strong> {{sla_due}}</li><li><strong>Team MTTR:</strong> {{mttr_display}}</li></ul><p>Please review and update remediation progress in Muster:</p>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Open Remediation Inbox</a></p>',
    'Scheduled remediation reminder from Muster via Azure Communication Services.',
    '#DC2626', '#F97316', '#0F172A', 'Firm', TRUE
),
(
    'kev-urgent-alert',
    'Urgent CISA KEV Exploitation Alert',
    'KevAlert',
    '[URGENT KEV] Actively Exploited CVE detected in {{project_name}}/{{repo_name}}',
    'URGENT: Known Exploited Vulnerability',
    '<p><strong>Priority attention requested from {{team_name}}.</strong></p><p>Muster identified <strong>{{kev_count}} CISA KEV</strong> (Known Exploited Vulnerability) finding(s) in <strong>{{project_name}} / {{repo_name}}</strong>.</p><ul><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>SLA Due Date:</strong> {{sla_due}}</li><li><strong>Last Notification:</strong> {{last_notified}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Review KEV Findings</a></p>',
    'High-priority threat intelligence alert from Muster (CISA KEV / pwn.watch).',
    '#991B1B', '#EF4444', '#180A0A', 'Urgent', TRUE
),
(
    'report-assigned',
    'New SBOM Report Assigned',
    'ReportAssigned',
    '[Muster] SBOM Remediation Report Assigned to {{team_name}}: {{report_title}}',
    'New SBOM Report Assigned',
    '<p>Hi <strong>{{team_name}}</strong>,</p><p>An SBOM remediation report (<strong>{{report_title}}</strong>) for <strong>{{project_name}} / {{repo_name}}</strong> has been assigned to your team.</p><ul><li><strong>Open Findings:</strong> {{open_count}} ({{kev_count}} CISA KEV)</li><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>SLA Due:</strong> {{sla_due}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">View Assigned Report</a></p>',
    'Assigned via Muster SBOM & Remediation Tracker.',
    '#4F46E5', '#22D3EE', '#0F172A', 'Friendly', TRUE
),
(
    'weekly-team-digest',
    'Team Outstanding Remediation & MTTR Digest',
    'WeeklyDigest',
    '[Muster Digest] {{team_name}} — {{open_count}} outstanding findings | MTTR {{mttr_display}}',
    'Team Remediation & MTTR Scorecard',
    '<p>Hello <strong>{{team_name}}</strong>,</p><p>Here is your weekly supply-chain security summary across assigned projects:</p><ul><li><strong>Outstanding Findings:</strong> {{open_count}} ({{overdue_count}} past SLA, {{kev_count}} KEV)</li><li><strong>Oldest Finding (First Reported):</strong> {{first_reported}}</li><li><strong>Most Recent Scan (Last Reported):</strong> {{last_reported}}</li><li><strong>Team MTTR:</strong> {{mttr_display}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">View Team Dashboard</a></p>',
    'Scheduled scorecard from Muster.',
    '#0EA5E9', '#10B981', '#0B1120', 'Executive', TRUE
)
ON CONFLICT (slug) DO NOTHING;
