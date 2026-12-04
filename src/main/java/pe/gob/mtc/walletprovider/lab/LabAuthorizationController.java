package pe.gob.mtc.walletprovider.lab;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import pe.gob.mtc.walletprovider.security.AttestationSigner;
import static pe.gob.mtc.walletprovider.lab.LabAuthorizationContext.*;

/** Dedicated diagnostic only: never writes institutional bindings or grants issuance. */
@RestController
@Profile("mtc-lab-v076 & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="MTC_LAB_AUTHORIZATION_ENABLED",havingValue="true")
@RequestMapping("/api/v1/lab/android/registration/authorization")
public final class LabAuthorizationController {
    private final JdbcTemplate jdbc; private final AttestationSigner signer;
    private final Path permit; private final String gateway,m2m;
    private final boolean issuanceEnabled, renewalEnabled;
    public LabAuthorizationController(Environment env, JdbcTemplate jdbc, AttestationSigner signer){
        if(!Set.copyOf(Arrays.asList(env.getActiveProfiles())).equals(Set.of("local","mtc-lab-v076"))||!"true".equals(env.getProperty("MTC_LAB_LOCAL_ONLY"))||!"true".equals(env.getProperty("MTC_LAB_REGISTRATION_ENABLED"))||!"127.0.0.1".equals(env.getProperty("server.address"))||!"jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db".equals(env.getProperty("spring.datasource.url"))||!"mtclab_provider".equals(env.getProperty("spring.datasource.username"))||!ISS.equals(env.getProperty("ATTESTATION_ISSUER")))throw new IllegalStateException("LAB authorization isolation required");
        permit=permitPath(env.getRequiredProperty("MTC_LAB_AUTHORIZATION_PERMIT"));gateway=env.getRequiredProperty("MTC_LAB_AUTHORIZATION_GATEWAY_SECRET");m2m=env.getRequiredProperty("MTC_LAB_AUTHORIZATION_M2M_SECRET");
        if(!secret(gateway)||!secret(m2m)||gateway.equals(m2m))throw new IllegalStateException("Invalid LAB authorization secrets");this.jdbc=jdbc;this.signer=signer;issuanceEnabled="true".equals(env.getProperty("MTC_LAB_ISSUANCE_ENABLED"));
        renewalEnabled="true".equals(env.getProperty("MTC_LAB_RENEWAL_ENABLED"));
        if(renewalEnabled&&!issuanceEnabled)throw new IllegalStateException("LAB renewal requires scoped issuance");
    }
    private static final String ACTIVE="""
        FROM wallet_provider.wp_lab_android_credential_binding b
        JOIN wallet_provider.wp_lab_android_registration r ON r.key_sha256=b.installation_key_sha256 AND r.last_run_id=b.registration_run_id
        JOIN wallet_provider.wp_lab_android_accreditation a ON a.key_sha256=r.key_sha256 AND a.registration_run_id=r.last_run_id
        WHERE b.registration_run_id=? AND b.credential_thumbprint=? AND b.issuer_nonce_sha256=? AND b.proof_sha256=?
          AND b.evidence='SYNTHETIC_LAB_BINDING_ONLY' AND b.created_at > CURRENT_TIMESTAMP - interval '60 seconds'
          AND r.status='LAB_REGISTERED_UNACCREDITED' AND r.evidence='SYNTHETIC_LAB_ONLY'
          AND a.status='LAB_SYNTHETIC_IDENTITY_BOUND' AND a.evidence='SYNTHETIC_LAB_IDENTITY_ONLY' AND a.synthetic_holder='LAB-HOLDER-001'
        """+LabPhysicalInstallation.ACTIVE;
    @PostMapping("/evidence")
    public ResponseEntity<?> evidence(@RequestHeader(value="Authorization",required=false) String auth,@RequestBody Map<String,String> body){
        if(!bearer(auth,gateway)||!body.keySet().equals(Set.of("runId","credentialProof","issuerNonce")))return denied();
        String run=body.get("runId"),proof=body.get("credentialProof"),nonce=body.get("issuerNonce");
        if(!active(permit,run)||!compact(proof)||!nonce(nonce))return denied();
        String thumb;
        try{var jwt=SignedJWT.parse(proof);if(!(jwt.getHeader().getJWK() instanceof ECKey key)||key.isPrivate()||!nonce.equals(jwt.getJWTClaimsSet().getStringClaim("nonce")))return denied();thumb=key.computeThumbprint().toString();}catch(Exception e){return denied();}
        String ph=hash(proof),nh=hash(nonce);
        // Evidence may only represent the exact dual proof already verified by rc93.
        String evidence=signer.issue(run,AUD,PURPOSE,Map.of("credential_thumbprint",thumb,"issuer_nonce_sha256",nh,"proof_sha256",ph),30);
        int changed=jdbc.update("""
            INSERT INTO wallet_provider.wp_lab_android_authorization_diagnostic(registration_run_id,evidence_sha256)
            SELECT b.registration_run_id,? 
            """+ACTIVE+" ON CONFLICT DO NOTHING",hash(evidence),run,thumb,nh,ph);
        if(changed!=1||!active(permit,run))return denied();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("evidence",evidence));
    }
    @PostMapping("/confirm")
    public ResponseEntity<?> confirm(@RequestHeader(value="Authorization",required=false) String auth,@RequestBody Map<String,String> body){
        if(!bearer(auth,m2m)||!body.keySet().equals(Set.of("runId","credentialThumbprint","nonceHash","proofHash","evidence")))return denied();
        String run=body.get("runId"),thumb=body.get("credentialThumbprint"),nh=body.get("nonceHash"),ph=body.get("proofHash"),ev=body.get("evidence");
        if(!active(permit,run)||thumb==null||!thumb.matches("[A-Za-z0-9_-]{43}")||nh==null||!nh.matches("[a-f0-9]{64}")||ph==null||!ph.matches("[a-f0-9]{64}")||!compact(ev))return denied();
        int changed=jdbc.update("""
            UPDATE wallet_provider.wp_lab_android_authorization_diagnostic d SET consumed_at=CURRENT_TIMESTAMP
            WHERE d.registration_run_id=? AND d.evidence_sha256=? AND d.consumed_at IS NULL
              AND d.created_at > CURRENT_TIMESTAMP - interval '30 seconds'
              AND EXISTS(SELECT 1 
            """+ACTIVE+")",run,hash(ev),run,thumb,nh,ph);
        if(changed!=1||!active(permit,run))return denied();
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }
    private static final String ISSUE_ACTIVE=ACTIVE.replace("wp_lab_android_credential_binding","wp_lab_android_issuance");
    // A private, session-owned epoch and scope marker are required for a new
    // authorization. Neither the phone nor the HTTP body can choose an epoch.
    private String issuanceEpoch(String runId,String scope){
        Path epochFile=permit.resolveSibling("credential-renewal-epoch");
        if(!Files.exists(epochFile,LinkOption.NOFOLLOW_LINKS))return renewalEnabled||MtcRc135LabOperations.find(scope)!=null?null:"initial";
        if(!renewalEnabled||!issuanceScope(scope))return null;
        try{
            if(!Files.isRegularFile(epochFile,LinkOption.NOFOLLOW_LINKS)||Files.size(epochFile)!=36)return null;
            String epoch=Files.readString(epochFile);
            Path marker=permit.resolveSibling(scope.endsWith("sdjwt-scope")?"credential-renewal-sdjwt":"credential-renewal-mdoc");
            return run(epoch)&&active(epochFile,epoch)&&active(marker,runId)&&active(issuancePermit(permit),runId)&&(MtcRc135LabOperations.find(scope)==null?MtcRc135LabOperations.noCampaign(permit):MtcRc135LabOperations.active(permit,runId,scope))?epoch:null;
        }catch(Exception e){return null;}
    }
    @PostMapping("/issue-evidence")
    public ResponseEntity<?> issueEvidence(@RequestHeader(value="Authorization",required=false) String auth,@RequestBody Map<String,String> body){
        if(!issuanceEnabled||!bearer(auth,gateway)||!body.keySet().equals(Set.of("runId","credentialProof","issuerNonce","scope")))return denied();
        String run=body.get("runId"),proof=body.get("credentialProof"),nonce=body.get("issuerNonce"),scope=body.get("scope");
        if(!active(issuancePermit(permit),run)||!compact(proof)||!nonce(nonce)||!issuanceScope(scope))return denied();
        String epoch=issuanceEpoch(run,scope);if(epoch==null)return denied();
        try{
            var jwt=SignedJWT.parse(proof);
            if(!(jwt.getHeader().getJWK() instanceof ECKey key)||key.isPrivate()||!nonce.equals(jwt.getJWTClaimsSet().getStringClaim("nonce")))return denied();
            String thumb=key.computeThumbprint().toString(),ph=hash(proof),nh=hash(nonce);
            String evidence=signer.issue(run,ISSUE_AUD,ISSUE_PURPOSE,Map.of("credential_thumbprint",thumb,"issuer_nonce_sha256",nh,"proof_sha256",ph,"credential_scope",scope),30);
            int changed=jdbc.update("""
                UPDATE wallet_provider.wp_lab_android_issuance d SET scope=?, renewal_epoch=?, evidence_sha256=?, authorized_at=CURRENT_TIMESTAMP
                WHERE d.proof_sha256=? AND d.evidence_sha256 IS NULL AND d.consumed_at IS NULL AND EXISTS(SELECT 1
                """+ISSUE_ACTIVE+")",scope,epoch,hash(evidence),ph,run,thumb,nh,ph);
            if(changed!=1||!epoch.equals(issuanceEpoch(run,scope)))return denied();
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("evidence",evidence));
        }catch(Exception e){return denied();}
    }
    @PostMapping("/issue-confirm")
    public ResponseEntity<?> issueConfirm(@RequestHeader(value="Authorization",required=false) String auth,@RequestBody Map<String,String> body){
        if(!issuanceEnabled||!bearer(auth,m2m)||!body.keySet().equals(Set.of("runId","credentialThumbprint","nonceHash","proofHash","evidence","scope")))return denied();
        String run=body.get("runId"),thumb=body.get("credentialThumbprint"),nh=body.get("nonceHash"),ph=body.get("proofHash"),ev=body.get("evidence"),scope=body.get("scope");
        if(!active(issuancePermit(permit),run)||!issuanceScope(scope)||thumb==null||!thumb.matches("[A-Za-z0-9_-]{43}")||nh==null||!nh.matches("[a-f0-9]{64}")||ph==null||!ph.matches("[a-f0-9]{64}")||!compact(ev))return denied();
        String epoch=issuanceEpoch(run,scope);if(epoch==null)return denied();
        int changed=jdbc.update("""
            UPDATE wallet_provider.wp_lab_android_issuance d SET consumed_at=CURRENT_TIMESTAMP
            WHERE d.proof_sha256=? AND d.registration_run_id=? AND d.scope=? AND d.renewal_epoch=? AND d.evidence_sha256=? AND d.consumed_at IS NULL
              AND d.authorized_at > CURRENT_TIMESTAMP - interval '30 seconds' AND EXISTS(SELECT 1
            """+ISSUE_ACTIVE+")",ph,run,scope,epoch,hash(ev),run,thumb,nh,ph);
        if(changed!=1||!epoch.equals(issuanceEpoch(run,scope)))return denied();
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }
    private static ResponseEntity<?> denied(){return ResponseEntity.status(403).cacheControl(CacheControl.noStore()).build();}
}
