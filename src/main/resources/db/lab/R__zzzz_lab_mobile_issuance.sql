-- Explicitly isolated Android LAB issuance, independent of institutional bindings.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB only'; END IF; END $$;
CREATE TABLE IF NOT EXISTS wallet_provider.wp_lab_android_issuance (
 proof_sha256 varchar(64) PRIMARY KEY,
 registration_run_id varchar(36) NOT NULL,
 installation_key_sha256 varchar(64) NOT NULL REFERENCES wallet_provider.wp_lab_android_accreditation(key_sha256),
 credential_thumbprint varchar(43) NOT NULL,
 issuer_nonce_sha256 varchar(64) NOT NULL UNIQUE,
 evidence varchar(40) NOT NULL DEFAULT 'SYNTHETIC_LAB_BINDING_ONLY' CHECK(evidence='SYNTHETIC_LAB_BINDING_ONLY'),
 created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
 scope varchar(64) CHECK(scope IN ('mtc-lab-rc87-sdjwt-scope','mtc-lab-rc87-mdoc-scope')),
 evidence_sha256 varchar(64) UNIQUE,
 authorized_at timestamptz,
 consumed_at timestamptz,
 UNIQUE(registration_run_id,scope)
);
