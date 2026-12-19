-- MTTR = mean time to REMEDIATE, ending only at a VERIFIED resolution (2026-12-19)
--
-- Lifecycle of a fix:
--   team marks Resolved/Mitigated  -> resolution_claimed_at/by set, verification_state = 'Pending'
--   proof:  a rescan no longer detects the vulnerable package (verification_method = 'Rescan'), or
--           an admin/analyst confirms in the UI                 (verification_method = 'AdminConfirmed')
--           -> verification_state = 'Verified', verified_at/by set  => counts towards MTTR (end = resolution_claimed_at)
--   still detected by the next scan, or rejected by an admin   -> 'Rejected', finding reopened, clock keeps running
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS resolution_claimed_at TIMESTAMPTZ;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS resolution_claimed_by TEXT;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS verification_state TEXT;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS verification_method TEXT;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS verified_by TEXT;
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS verification_note TEXT;
-- The repo commit last scanned when the fix was claimed. A rescan of the SAME commit can't disprove a fix that
-- hasn't been pushed yet, so it only rejects after the review window; a NEWER commit that still has it rejects at once.
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS resolution_claim_commit TEXT;
ALTER TABLE vulnerability_findings DROP CONSTRAINT IF EXISTS vulnerability_findings_verification_state_check;
ALTER TABLE vulnerability_findings ADD CONSTRAINT vulnerability_findings_verification_state_check
    CHECK (verification_state IS NULL OR verification_state IN ('Pending', 'Verified', 'Rejected'));
CREATE INDEX IF NOT EXISTS ix_findings_verification_pending ON vulnerability_findings (repository_id)
    WHERE verification_state = 'Pending';

-- Verification policy:
--   RescanOrAdmin (default): Resolved is proven by a clean rescan; Mitigated (and anything a scan can't prove) needs an admin.
--   RescanOnly:              only a clean rescan verifies; Mitigated still needs an admin.
--   AdminOnly:               an admin/analyst must confirm every resolution, rescan results are shown as evidence only.
INSERT INTO app_settings (key, value) VALUES ('mttr.verification', 'RescanOrAdmin') ON CONFLICT (key) DO NOTHING;
-- How long a Pending claim may wait for proof before it is surfaced as overdue for review (hours).
INSERT INTO app_settings (key, value) VALUES ('mttr.verification_sla_hours', '72') ON CONFLICT (key) DO NOTHING;

-- Existing data: a finding already Resolved/Mitigated before this release keeps its history as an UNVERIFIED claim,
-- so it does not inflate MTTR until a rescan or an admin verifies it.
UPDATE vulnerability_findings
SET resolution_claimed_at = COALESCE(resolved_at, updated_at),
    verification_state = 'Pending'
WHERE status IN ('Resolved', 'Mitigated') AND verification_state IS NULL;

-- Scheduled job that rescans repos which have claimed fixes waiting for proof.
ALTER TABLE scheduled_jobs DROP CONSTRAINT IF EXISTS scheduled_jobs_job_type_check;
ALTER TABLE scheduled_jobs ADD CONSTRAINT scheduled_jobs_job_type_check
    CHECK (job_type IN ('RepoPoll', 'FeedSync', 'TicketSync', 'SlaCheck', 'Nag', 'WeeklyDigest', 'SessionPurge', 'VerifyResolutions'));
INSERT INTO scheduled_jobs (key, display_name, job_type, target, cron_expression) VALUES
    ('verify-resolutions', 'Verify claimed fixes (rescan repos with pending resolutions)', 'VerifyResolutions', NULL, '*/30 * * * *')
ON CONFLICT (key) DO NOTHING;
