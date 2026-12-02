-- LAB only, never an institutional credential binding or emission permit.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB credential binding requires isolated database'; END IF; END $$;
CREATE TABLE IF NOT EXISTS wallet_provider.wp_lab_android_credential_binding (
  credential_thumbprint varchar(43) NOT NULL,
  installation_key_sha256 varchar(64) NOT NULL REFERENCES wallet_provider.wp_lab_android_accreditation(key_sha256),
  registration_run_id varchar(36) PRIMARY KEY,
  issuer_nonce_sha256 varchar(64) NOT NULL UNIQUE,
  proof_sha256 varchar(64) NOT NULL UNIQUE,
  evidence varchar(40) NOT NULL DEFAULT 'SYNTHETIC_LAB_BINDING_ONLY' CHECK (evidence='SYNTHETIC_LAB_BINDING_ONLY'),
  created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
