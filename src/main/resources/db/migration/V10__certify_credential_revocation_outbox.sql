-- PostgreSQL / Flyway. No DNI, credentials, tokens or key material.
CREATE TABLE wallet_provider.wp_certify_revocation_outbox (
    installation_id varchar(36) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    available_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_id uuid,
    leased_until timestamptz,
    delivered_at timestamptz,
    CHECK ((lease_id IS NULL) = (leased_until IS NULL))
);
CREATE INDEX wp_certify_revocation_pending_idx
    ON wallet_provider.wp_certify_revocation_outbox(available_at,created_at) WHERE delivered_at IS NULL;
-- The outbox is retained even if an installation is subsequently deleted.
INSERT INTO wallet_provider.wp_certify_revocation_outbox(installation_id)
SELECT id FROM wallet_provider.wp_installation WHERE status='REVOKED' ON CONFLICT DO NOTHING;
