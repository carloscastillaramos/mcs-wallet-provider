-- RC108.4: LAB only, append-only issuance history, never reset consumed evidence.
DO $$ BEGIN
 IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN
   RAISE EXCEPTION 'LAB only';
 END IF;
END $$;
ALTER TABLE wallet_provider.wp_lab_android_issuance
 ADD COLUMN IF NOT EXISTS renewal_epoch varchar(36) NOT NULL DEFAULT 'initial';
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='wallet_provider.wp_lab_android_issuance'::regclass AND conname='wp_lab_issuance_epoch_scope_key') THEN
   ALTER TABLE wallet_provider.wp_lab_android_issuance ADD CONSTRAINT wp_lab_issuance_epoch_scope_key UNIQUE(registration_run_id,scope,renewal_epoch);
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='wallet_provider.wp_lab_android_issuance'::regclass AND conname='wp_lab_issuance_epoch_shape') THEN
   ALTER TABLE wallet_provider.wp_lab_android_issuance ADD CONSTRAINT wp_lab_issuance_epoch_shape CHECK(renewal_epoch='initial' OR renewal_epoch ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$');
 END IF;
 ALTER TABLE wallet_provider.wp_lab_android_issuance DROP CONSTRAINT IF EXISTS wp_lab_android_issuance_registration_run_id_scope_key;
END $$;
