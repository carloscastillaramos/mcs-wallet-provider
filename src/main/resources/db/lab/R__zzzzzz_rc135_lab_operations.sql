-- LAB only: preserve all history; permit the three exact synthetic operation scopes.
DO $$ BEGIN
 IF current_database()<>'mtclab_provider_db' OR current_user<>'mtclab_provider' OR NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='wallet_provider' AND pg_get_userbyid(nspowner)=current_user) THEN RAISE EXCEPTION 'RC135 LAB only'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='wallet_provider.wp_lab_android_issuance'::regclass AND conname='wp_lab_android_issuance_scope_check' AND contype='c') THEN RAISE EXCEPTION 'RC135 expected scope constraint missing'; END IF;
END $$;
ALTER TABLE wallet_provider.wp_lab_android_issuance DROP CONSTRAINT wp_lab_android_issuance_scope_check;
ALTER TABLE wallet_provider.wp_lab_android_issuance ADD CONSTRAINT wp_lab_android_issuance_scope_check CHECK(scope IN ('mtc-lab-rc87-sdjwt-scope','mtc-lab-rc87-mdoc-scope','mtc-lab-rc135-a-scope','mtc-lab-rc135-b-scope','mtc-lab-rc135-e-scope'));
