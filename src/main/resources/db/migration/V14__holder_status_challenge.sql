-- Independent one-time read proof; never used for enrollment or issuance.
CREATE TABLE wallet_provider.wp_holder_status_challenge (
    id varchar(36) PRIMARY KEY,
    nonce varchar(43) NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX wp_holder_status_challenge_expires_idx ON wallet_provider.wp_holder_status_challenge(expires_at);
