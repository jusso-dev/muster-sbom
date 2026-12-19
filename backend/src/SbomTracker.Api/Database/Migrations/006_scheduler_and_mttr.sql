-- Built-in, UI-configurable job scheduler + explicit MTTR timestamps (2026-12-19)

-- 1. Scheduled jobs: every recurring background task is a row an admin can edit in Settings → Schedules.
--    A lease (locked_by/locked_until) makes each run exclusive when several app instances share one database.
CREATE TABLE IF NOT EXISTS scheduled_jobs (
    key TEXT PRIMARY KEY,                       -- e.g. 'repo-poll', 'feed:cisa-kev', 'sla-check'
    display_name TEXT NOT NULL,
    job_type TEXT NOT NULL CHECK (job_type IN ('RepoPoll', 'FeedSync', 'TicketSync', 'SlaCheck', 'Nag', 'WeeklyDigest', 'SessionPurge')),
    target TEXT,                                -- feed provider_key for FeedSync
    cron_expression TEXT NOT NULL,              -- 5-field cron (minute hour day month weekday)
    time_zone TEXT NOT NULL DEFAULT 'UTC',      -- IANA time zone, e.g. Australia/Sydney
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    next_run_at TIMESTAMPTZ,
    last_run_at TIMESTAMPTZ,
    last_status TEXT,                           -- Succeeded | Failed | Skipped
    last_duration_ms INT,
    last_message TEXT,
    run_requested BOOLEAN NOT NULL DEFAULT FALSE, -- "Run now" from the UI
    locked_by TEXT,
    locked_until TIMESTAMPTZ,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS job_runs (
    id BIGSERIAL PRIMARY KEY,
    job_key TEXT NOT NULL REFERENCES scheduled_jobs(key) ON DELETE CASCADE,
    trigger TEXT NOT NULL,                      -- Schedule | Manual
    triggered_by TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'Running',     -- Running | Succeeded | Failed | Skipped
    message TEXT
);
CREATE INDEX IF NOT EXISTS ix_job_runs_job_started ON job_runs (job_key, started_at DESC);

INSERT INTO scheduled_jobs (key, display_name, job_type, target, cron_expression) VALUES
    ('repo-poll',      'Poll repositories (Azure DevOps and GitHub)', 'RepoPoll',     NULL, '*/15 * * * *'),
    ('ticket-sync',    'Sync ServiceNow / Jira ticket status',        'TicketSync',   NULL, '*/10 * * * *'),
    ('sla-check',      'SLA breaches and risk-acceptance expiry',     'SlaCheck',     NULL, '*/15 * * * *'),
    ('nag',            'Remediation reminder emails',                 'Nag',          NULL, '0 9 * * 1-5'),
    ('weekly-digest',  'Weekly team MTTR digest email',               'WeeklyDigest', NULL, '0 8 * * 1'),
    ('session-purge',  'Purge expired sessions',                      'SessionPurge', NULL, '0 * * * *')
ON CONFLICT (key) DO NOTHING;

-- One schedule per threat-intel feed, seeded from the old interval.
ALTER TABLE threat_intel_feeds ADD COLUMN IF NOT EXISTS cron_expression TEXT;
UPDATE threat_intel_feeds SET cron_expression = CASE
        WHEN sync_interval_minutes <= 60 THEN '0 * * * *'
        WHEN sync_interval_minutes <= 120 THEN '0 */2 * * *'
        WHEN sync_interval_minutes <= 180 THEN '0 */3 * * *'
        WHEN sync_interval_minutes <= 360 THEN '0 */6 * * *'
        ELSE '0 3 * * *' END
    WHERE cron_expression IS NULL;
INSERT INTO scheduled_jobs (key, display_name, job_type, target, cron_expression, is_enabled)
SELECT 'feed:' || provider_key, 'Fetch CVE data: ' || display_name, 'FeedSync', provider_key, cron_expression, is_enabled
FROM threat_intel_feeds
ON CONFLICT (key) DO NOTHING;

-- 2. MTTR timestamps.
--    disclosed_at:    when the vulnerability was published (advisory/NVD/OSV), if a feed knows it.
--    first_seen_at:   when a Muster scan first found it in this repository (already existed).
--    acknowledged_at: when a person first acted on it in Muster (assigned, triaged or set in progress).
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS disclosed_at TIMESTAMPTZ;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS acknowledged_by TEXT;
ALTER TABLE threat_intel_entries ADD COLUMN IF NOT EXISTS published_at TIMESTAMPTZ;

-- Global MTTR settings (which start clock to use).
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO app_settings (key, value) VALUES ('mttr.start', 'EarliestOfDisclosedOrFound')
ON CONFLICT (key) DO NOTHING;

-- Backfill: findings that a person already triaged count as acknowledged at their last triage audit event.
UPDATE vulnerability_findings f SET acknowledged_at = a.first_at, acknowledged_by = a.actor
FROM (
    SELECT entity_id, MIN(created_at) AS first_at, (ARRAY_AGG(actor_email ORDER BY created_at))[1] AS actor
    FROM audit_logs
    WHERE entity_type = 'Finding' AND action IN ('FindingTriaged', 'BulkTriaged')
    GROUP BY entity_id
) a
WHERE f.id::text = a.entity_id AND f.acknowledged_at IS NULL;
