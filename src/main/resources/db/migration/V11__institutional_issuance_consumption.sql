-- RC122: candidate Flyway V11. Do not apply the earlier RC121 draft; V11 supersedes it.
-- No raw DNI, nonce, number of licence or proof data. No cleanup until retention policy approved.
CREATE TABLE wallet_provider.wp_institutional_issuance_consumption (
    grant_id uuid PRIMARY KEY,
    binding_id uuid NOT NULL UNIQUE REFERENCES wallet_provider.wp_credential_key_binding(id) ON DELETE RESTRICT,
    installation_id varchar(36) NOT NULL REFERENCES wallet_provider.wp_installation(id) ON DELETE RESTRICT,
    issuer_nonce_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(issuer_nonce_sha256)=32),
    authorization_token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(authorization_token_sha256)=32),
    context_sha256 bytea NOT NULL CHECK (octet_length(context_sha256)=32),
    grant_expires_at timestamptz NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (grant_expires_at > consumed_at)
);
