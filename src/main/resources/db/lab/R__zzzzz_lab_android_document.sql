-- RC100: synthetic document only. Existing rows remain unassigned until a fresh signed accreditation.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB document requires isolated database'; END IF; END $$;
ALTER TABLE wallet_provider.wp_lab_android_accreditation
    ADD COLUMN IF NOT EXISTS document_hmac bytea,
    ADD COLUMN IF NOT EXISTS document_cipher bytea,
    ADD COLUMN IF NOT EXISTS document_key_version smallint;
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='wp_lab_android_document_complete_ck' AND conrelid='wallet_provider.wp_lab_android_accreditation'::regclass) THEN
 ALTER TABLE wallet_provider.wp_lab_android_accreditation ADD CONSTRAINT wp_lab_android_document_complete_ck CHECK (
 (document_hmac IS NULL AND document_cipher IS NULL AND document_key_version IS NULL) OR
 (document_hmac IS NOT NULL AND octet_length(document_hmac)=32 AND document_cipher IS NOT NULL AND octet_length(document_cipher)=36 AND document_key_version IS NOT NULL AND document_key_version>0));
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS wp_lab_android_document_idx ON wallet_provider.wp_lab_android_accreditation(document_hmac);
