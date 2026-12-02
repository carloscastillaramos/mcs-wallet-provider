-- LAB only; does not change the institutional holder or installation tables.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB accreditation requires isolated database'; END IF; END $$;
CREATE TABLE IF NOT EXISTS wallet_provider.wp_lab_android_accreditation (
  key_sha256 varchar(64) PRIMARY KEY REFERENCES wallet_provider.wp_lab_android_registration(key_sha256),
  registration_run_id varchar(36) NOT NULL UNIQUE,
  synthetic_holder varchar(32) NOT NULL DEFAULT 'LAB-HOLDER-001' CHECK (synthetic_holder='LAB-HOLDER-001'),
  status varchar(40) NOT NULL DEFAULT 'LAB_SYNTHETIC_IDENTITY_BOUND' CHECK (status='LAB_SYNTHETIC_IDENTITY_BOUND'),
  evidence varchar(40) NOT NULL DEFAULT 'SYNTHETIC_LAB_IDENTITY_ONLY' CHECK (evidence='SYNTHETIC_LAB_IDENTITY_ONLY'),
  created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
