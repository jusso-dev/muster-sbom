-- Enterprise controls (2026-12-20)
--   1. Tamper-evident audit log: every entry is SHA-256 chained to the previous one, rows can't be changed or deleted,
--      and signed checkpoints anchor the chain head (the signing key is wrapped by the app's KEK, not stored in clear).
--   2. SIEM destinations (Microsoft Sentinel, Splunk HEC, signed webhook) fed from the audit log with a per-destination cursor.
--   3. Session governance: idle timeout, concurrent-session cap, client IP / user agent, admin revocation.
--   4. Scoped API tokens for automation (hashed, expiring, never SecurityAdmin).
--   5. VEX statements (justification + impact statement) behind OpenVEX / CycloneDX VEX exports.

-- =============================================================================
-- 1. Hash-chained, append-only audit log
-- =============================================================================
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash TEXT;

-- Length-prefixed field encoding, so content can't be shifted between fields without changing the hash.
-- Mirrored exactly by SbomTracker.Api.Services.Audit.AuditChain (C#); a Postgres test checks they agree.
CREATE OR REPLACE FUNCTION muster_audit_field(v TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE AS
$$ SELECT octet_length(COALESCE(v, ''))::text || ':' || COALESCE(v, '') || ';' $$;

CREATE OR REPLACE FUNCTION muster_audit_hash(
    prev TEXT, entry_id BIGINT, created TIMESTAMPTZ, actor UUID, email TEXT,
    act TEXT, etype TEXT, eid TEXT, details TEXT) RETURNS TEXT LANGUAGE sql STABLE AS
$$
    SELECT encode(sha256(convert_to(
        muster_audit_field('muster-audit-v1') ||
        muster_audit_field(prev) ||
        muster_audit_field(entry_id::text) ||
        muster_audit_field(to_char(created AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
        muster_audit_field(COALESCE(actor::text, '')) ||
        muster_audit_field(email) ||
        muster_audit_field(act) ||
        muster_audit_field(etype) ||
        muster_audit_field(eid) ||
        muster_audit_field(details), 'UTF8')), 'hex')
$$;

-- Chain existing rows in id order (retroactively; the AuditChainSealed entry below records that this happened).
DO $$
DECLARE
    r RECORD;
    prev TEXT := repeat('0', 64);
BEGIN
    FOR r IN SELECT id, created_at, actor_id, actor_email, action, entity_type, entity_id, details_json
             FROM audit_logs ORDER BY id LOOP
        UPDATE audit_logs
        SET prev_hash = prev,
            entry_hash = muster_audit_hash(prev, r.id, r.created_at, r.actor_id, r.actor_email, r.action,
                                           r.entity_type, r.entity_id, r.details_json::text)
        WHERE id = r.id
        RETURNING entry_hash INTO prev;
    END LOOP;
END $$;

-- Every insert is serialised by a transaction-scoped advisory lock and gets a fresh id inside the lock, so ids follow
-- chain order even under concurrency. Values supplied for prev_hash / entry_hash are always overwritten.
CREATE OR REPLACE FUNCTION muster_audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    prev TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(7482910451924001);
    NEW.id := nextval(pg_get_serial_sequence('audit_logs', 'id'));
    NEW.created_at := COALESCE(NEW.created_at, NOW());
    NEW.details_json := COALESCE(NEW.details_json, '{}'::jsonb);
    SELECT entry_hash INTO prev FROM audit_logs ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := COALESCE(prev, repeat('0', 64));
    NEW.entry_hash := muster_audit_hash(NEW.prev_hash, NEW.id, NEW.created_at, NEW.actor_id, NEW.actor_email,
                                        NEW.action, NEW.entity_type, NEW.entity_id, NEW.details_json::text);
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION muster_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;

-- The trigger assigns ids itself (inside the lock), so the column default must not also consume a sequence value.
ALTER TABLE audit_logs ALTER COLUMN id DROP DEFAULT;

DROP TRIGGER IF EXISTS audit_logs_chain ON audit_logs;
CREATE TRIGGER audit_logs_chain BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION muster_audit_chain();
DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;
CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION muster_append_only();
DROP TRIGGER IF EXISTS audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs FOR EACH STATEMENT EXECUTE FUNCTION muster_append_only();

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id BIGSERIAL PRIMARY KEY,
    last_entry_id BIGINT NOT NULL,
    head_hash TEXT NOT NULL,
    entry_count BIGINT NOT NULL,
    key_id TEXT NOT NULL,
    signature TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_audit_checkpoints_entry ON audit_checkpoints (last_entry_id);
DROP TRIGGER IF EXISTS audit_checkpoints_append_only ON audit_checkpoints;
CREATE TRIGGER audit_checkpoints_append_only BEFORE UPDATE OR DELETE ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION muster_append_only();
DROP TRIGGER IF EXISTS audit_checkpoints_no_truncate ON audit_checkpoints;
CREATE TRIGGER audit_checkpoints_no_truncate BEFORE TRUNCATE ON audit_checkpoints FOR EACH STATEMENT EXECUTE FUNCTION muster_append_only();

INSERT INTO audit_logs (actor_email, action, entity_type, entity_id, details_json)
SELECT 'system:migration', 'AuditChainSealed', 'AuditLog', 'chain',
       jsonb_build_object('retroactivelyChainedEntries', COUNT(*), 'migration', '008')
FROM audit_logs;

-- =============================================================================
-- 2. SIEM destinations
-- =============================================================================
CREATE TABLE IF NOT EXISTS siem_destinations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('Sentinel', 'Splunk', 'Webhook')),
    endpoint_url TEXT NOT NULL,
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('ManagedIdentity', 'ClientSecret', 'HecToken', 'HmacSecret')),
    azure_cloud TEXT NOT NULL DEFAULT 'Public' CHECK (azure_cloud IN ('Public', 'USGovernment', 'China')),
    tenant_id TEXT,
    -- ClientSecret: app registration client ID. ManagedIdentity: optional user-assigned identity client ID.
    client_id TEXT,
    dcr_immutable_id TEXT,
    stream_name TEXT,
    splunk_index TEXT,
    splunk_source_type TEXT,
    secret_encrypted TEXT NOT NULL DEFAULT '',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    cursor_audit_id BIGINT NOT NULL DEFAULT 0,
    events_delivered BIGINT NOT NULL DEFAULT 0,
    last_delivery_at TIMESTAMPTZ,
    last_error TEXT,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 3. Session governance
-- =============================================================================
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS ip_address TEXT;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS auth_method TEXT;
CREATE INDEX IF NOT EXISTS ix_user_sessions_user ON user_sessions (user_id, created_at DESC);
INSERT INTO app_settings (key, value) VALUES ('session.idle_timeout_minutes', '60') ON CONFLICT (key) DO NOTHING;
INSERT INTO app_settings (key, value) VALUES ('session.max_concurrent', '0') ON CONFLICT (key) DO NOTHING;

-- =============================================================================
-- 4. API tokens
-- =============================================================================
CREATE TABLE IF NOT EXISTS api_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('ReadOnly', 'TeamMember', 'TeamLead', 'SecurityAnalyst')),
    team_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT
);

-- =============================================================================
-- 5. VEX statements
-- =============================================================================
CREATE TABLE IF NOT EXISTS finding_vex (
    finding_id UUID PRIMARY KEY REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
    justification TEXT CHECK (justification IS NULL OR justification IN (
        'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
        'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist')),
    impact_statement TEXT,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A VEX statement describes the finding as triaged at the time. When the status changes, it no longer applies.
CREATE OR REPLACE FUNCTION muster_clear_vex_on_status_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        DELETE FROM finding_vex WHERE finding_id = NEW.id;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS vulnerability_findings_clear_vex ON vulnerability_findings;
CREATE TRIGGER vulnerability_findings_clear_vex AFTER UPDATE OF status ON vulnerability_findings
    FOR EACH ROW EXECUTE FUNCTION muster_clear_vex_on_status_change();

-- =============================================================================
-- Scheduled jobs: checkpoint the audit chain hourly, forward to SIEMs every minute.
-- =============================================================================
ALTER TABLE scheduled_jobs DROP CONSTRAINT IF EXISTS scheduled_jobs_job_type_check;
ALTER TABLE scheduled_jobs ADD CONSTRAINT scheduled_jobs_job_type_check
    CHECK (job_type IN ('RepoPoll', 'FeedSync', 'TicketSync', 'SlaCheck', 'Nag', 'WeeklyDigest', 'SessionPurge',
                        'VerifyResolutions', 'AuditCheckpoint', 'SiemForward'));
INSERT INTO scheduled_jobs (key, display_name, job_type, target, cron_expression) VALUES
    ('audit-checkpoint', 'Sign an audit-chain checkpoint', 'AuditCheckpoint', NULL, '0 * * * *'),
    ('siem-forward', 'Forward audit and security events to SIEM destinations', 'SiemForward', NULL, '* * * * *')
ON CONFLICT (key) DO NOTHING;
