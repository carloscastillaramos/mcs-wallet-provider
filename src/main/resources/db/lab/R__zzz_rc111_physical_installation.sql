-- RC111: only disposable LAB registration may be linked to the real revocation authority.
DO $$ BEGIN IF current_database() <> 'mtclab_provider_db' OR current_user <> 'mtclab_provider' THEN RAISE EXCEPTION 'LAB installation link requires isolated database'; END IF; END $$;
ALTER TABLE wallet_provider.wp_lab_android_registration ADD COLUMN IF NOT EXISTS portal_installation_id varchar(36) UNIQUE REFERENCES wallet_provider.wp_installation(id) ON DELETE RESTRICT CHECK (portal_installation_id=last_run_id);
