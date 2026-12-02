-- MTC verifier permit generation. Existing rows get unique values; no rewrite of business states.
CREATE SEQUENCE wallet_provider.wp_verifier_auth_generation_seq AS bigint NO CYCLE;

CREATE FUNCTION wallet_provider.wp_verifier_auth_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE field_name text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.auth_generation := nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass);
        RETURN NEW;
    END IF;
    -- An ordinary update cannot set or reset the generation directly.
    NEW.auth_generation := OLD.auth_generation;
    FOREACH field_name IN ARRAY TG_ARGV LOOP
        IF (to_jsonb(OLD) -> field_name) IS DISTINCT FROM (to_jsonb(NEW) -> field_name) THEN
            NEW.auth_generation := nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass);
            EXIT;
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;

ALTER TABLE wallet_provider.wp_installation ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_installation
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('id', 'status', 'public_key', 'key_id', 'platform', 'assurance', 'app_identifier');

ALTER TABLE wallet_provider.wp_installation_holder ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_installation_holder
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('installation_id', 'holder_id', 'identity_session_id', 'status', 'verified_at');

ALTER TABLE wallet_provider.wp_holder ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_holder
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('id', 'document_type', 'dni_hmac', 'issuer', 'subject');

ALTER TABLE wallet_provider.wp_identity_session ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_identity_session
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('id', 'installation_id', 'status', 'consumed_at', 'evidence_digest', 'requested_dni_hmac', 'purpose');

ALTER TABLE wallet_provider.wp_verifier_installation ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_verifier_installation
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('grant_id', 'installation_id', 'status', 'linked_at', 'revoked_at');

ALTER TABLE wallet_provider.wp_verifier_grant ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_verifier_grant
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('id', 'entity_id', 'holder_id', 'document_type', 'dni_hmac', 'profile', 'status', 'valid_from', 'valid_until');

ALTER TABLE wallet_provider.wp_entity ADD COLUMN auth_generation bigint NOT NULL DEFAULT nextval('wallet_provider.wp_verifier_auth_generation_seq'::regclass) CHECK (auth_generation > 0);
CREATE TRIGGER wp_verifier_auth_generation BEFORE INSERT OR UPDATE ON wallet_provider.wp_entity
FOR EACH ROW EXECUTE FUNCTION wallet_provider.wp_verifier_auth_generation('id', 'code', 'status');

