-- Existing challenges remain NULL and cannot be redeemed by the updated service.
-- Do not backfill: the generation observed at their issuance is unknowable.
ALTER TABLE wallet_provider.wp_verifier_challenge
    ADD COLUMN auth_epoch varchar(139),
    ADD CONSTRAINT wp_verifier_challenge_auth_epoch_format
        CHECK (auth_epoch IS NULL OR auth_epoch ~ '^[1-9][0-9]{0,18}(:[1-9][0-9]{0,18}){6}$');
