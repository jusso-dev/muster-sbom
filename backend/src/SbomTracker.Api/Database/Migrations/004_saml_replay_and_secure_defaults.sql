-- Security audit fixes (2026-12-19)

-- One-time use of SAML assertions: IDs are kept until the assertion would have expired anyway.
CREATE TABLE IF NOT EXISTS saml_consumed_assertions (
    assertion_id TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_saml_consumed_assertions_expires ON saml_consumed_assertions (expires_at);

-- IdP-initiated (unsolicited) SAML login is now opt-in. Existing deployments are switched off;
-- a SecurityAdmin can turn it back on in Settings if the Entra app relies on it.
ALTER TABLE saml_settings ALTER COLUMN allow_idp_initiated SET DEFAULT FALSE;
UPDATE saml_settings SET allow_idp_initiated = FALSE;

-- Inbound ticket webhooks now require a secret; connectors without one stop accepting webhooks
-- (polling sync continues to work).
