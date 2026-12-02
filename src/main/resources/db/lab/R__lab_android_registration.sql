-- Only loaded by the private lab JVM, never the institutional migration location.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB registration requires isolated database'; END IF; END $$;
CREATE TABLE IF NOT EXISTS wallet_provider.wp_lab_android_registration (
  key_sha256 varchar(64) PRIMARY KEY CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
  last_run_id varchar(36) NOT NULL UNIQUE,
  proof_count bigint NOT NULL CHECK (proof_count > 0),
  status varchar(32) NOT NULL DEFAULT 'LAB_REGISTERED_UNACCREDITED' CHECK (status='LAB_REGISTERED_UNACCREDITED'),
  evidence varchar(32) NOT NULL DEFAULT 'SYNTHETIC_LAB_ONLY' CHECK (evidence='SYNTHETIC_LAB_ONLY'),
  created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
