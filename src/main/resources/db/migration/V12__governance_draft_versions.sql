-- RC138: administrative drafts only. Never publishes Certify/Verify configuration.
ALTER TABLE wallet_provider.wp_mtc_operator_role DROP CONSTRAINT wp_mtc_operator_role_role_check;
ALTER TABLE wallet_provider.wp_mtc_operator_role ADD CONSTRAINT wp_mtc_operator_role_role_check
 CHECK (role IN ('SUPER_ADMIN','MESA_PARTES_REGISTRADOR','MESA_PARTES_APROBADOR','GOVERNANCE_ADMIN'));
ALTER TABLE wallet_provider.wp_mtc_operator DROP CONSTRAINT wp_mtc_operator_role_check;
ALTER TABLE wallet_provider.wp_mtc_operator ADD CONSTRAINT wp_mtc_operator_role_check
 CHECK (role IN ('SUPER_ADMIN','MESA_DE_PARTES','GOVERNANCE_ADMIN'));
CREATE TABLE wallet_provider.wp_governance_draft_version (
 issuer varchar(255) NOT NULL,
 profile_id varchar(80) NOT NULL CHECK (profile_id IN ('MTCDrivingLicenseACredential_SD_JWT','MTCDrivingLicenseBCredential_SD_JWT','MTCDrivingLicenseECredential_SD_JWT','MTC_MDL_AB','MTC_SPECIAL_AUTH_MDOC')),
 version bigint NOT NULL CHECK (version > 0),
 rules jsonb NOT NULL CHECK (jsonb_typeof(rules) = 'object' AND octet_length(rules::text) <= 16000),
 reason varchar(300) NOT NULL CHECK (length(btrim(reason)) BETWEEN 10 AND 300),
 created_by uuid NOT NULL REFERENCES wallet_provider.wp_mtc_operator(id) ON DELETE RESTRICT,
 created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (issuer,profile_id,version)
);
-- Existing rows/roles untouched; no operator is automatically granted the new role.
