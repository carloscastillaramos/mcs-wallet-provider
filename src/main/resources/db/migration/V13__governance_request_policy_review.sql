-- Administrative proposals only; no runtime activation.
CREATE TABLE wallet_provider.wp_governance_request_policy (
 id uuid PRIMARY KEY,
 issuer varchar(255) NOT NULL,
 entity_id uuid NOT NULL REFERENCES wallet_provider.wp_entity(id) ON DELETE RESTRICT,
 variant varchar(16) NOT NULL CHECK (variant IN ('SD_A','SD_B','SD_E','MDL_A','MDL_B','MDOC_E')),
 purpose varchar(40) NOT NULL CHECK (purpose IN ('CONTROL_VIAL','TRAMITE_ADMINISTRATIVO')),
 profile_id varchar(80) NOT NULL,
 draft_version bigint NOT NULL CHECK (draft_version>0),
 fields jsonb NOT NULL CHECK (jsonb_typeof(fields)='object' AND octet_length(fields::text)<=8000),
 reason varchar(300) NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 10 AND 300),
 created_by uuid NOT NULL REFERENCES wallet_provider.wp_mtc_operator(id) ON DELETE RESTRICT,
 created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (issuer,profile_id,draft_version) REFERENCES wallet_provider.wp_governance_draft_version(issuer,profile_id,version) ON DELETE RESTRICT,
 CHECK ((variant='SD_A' AND profile_id='MTCDrivingLicenseACredential_SD_JWT') OR (variant='SD_B' AND profile_id='MTCDrivingLicenseBCredential_SD_JWT') OR (variant='SD_E' AND profile_id='MTCDrivingLicenseECredential_SD_JWT') OR (variant IN ('MDL_A','MDL_B') AND profile_id='MTC_MDL_AB') OR (variant='MDOC_E' AND profile_id='MTC_SPECIAL_AUTH_MDOC'))
);
CREATE INDEX wp_governance_request_policy_issuer_idx ON wallet_provider.wp_governance_request_policy(issuer,created_at DESC,id);
CREATE TABLE wallet_provider.wp_governance_policy_review (
 policy_id uuid PRIMARY KEY REFERENCES wallet_provider.wp_governance_request_policy(id) ON DELETE RESTRICT,
 decision varchar(32) NOT NULL CHECK (decision IN ('APPROVED_NOT_PUBLISHED','REJECTED')),
 reason varchar(300) NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 10 AND 300),
 decided_by uuid NOT NULL REFERENCES wallet_provider.wp_mtc_operator(id) ON DELETE RESTRICT,
 decided_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
