-- Diagnostic receipt only; never a credential issuance grant.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB authorization requires isolated database'; END IF; END $$;
CREATE TABLE IF NOT EXISTS wallet_provider.wp_lab_android_authorization_diagnostic (
    registration_run_id varchar(36) PRIMARY KEY REFERENCES wallet_provider.wp_lab_android_credential_binding(registration_run_id),
    evidence_sha256 varchar(64) NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    consumed_at timestamptz
);
