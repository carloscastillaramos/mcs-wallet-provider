package pe.gob.mtc.walletprovider.lab;

import java.time.Clock;
import java.util.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import pe.gob.mtc.walletprovider.identity.HolderIdentityCrypto;

@RestController
@Profile("mtc-lab-v076 & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="MTC_LAB_REGISTRATION_ENABLED",havingValue="true")
@RequestMapping("/api/v1/lab/android/registration")
public final class LabEnrollmentController {
    private final LabEnrollmentStore store=new LabEnrollmentStore(Clock.systemUTC());
    private final LabEnrollmentStore accreditation=new LabEnrollmentStore(Clock.systemUTC(),"mtc-lab-accredit:v1:");
    private final LabEnrollmentStore access=new LabEnrollmentStore(Clock.systemUTC(),"mtc-lab-access:v1:");
    private final LabCredentialBinding binding=new LabCredentialBinding(Clock.systemUTC());
    static final String SYNTHETIC_DNI = "00000001";
    private final JdbcTemplate jdbc;
    private final HolderIdentityCrypto crypto;
    private final java.nio.file.Path issuancePermit;
    public LabEnrollmentController(Environment env,JdbcTemplate jdbc,HolderIdentityCrypto crypto){
        if(!new HashSet<>(Arrays.asList(env.getActiveProfiles())).equals(Set.of("local","mtc-lab-v076")) ||
            !"true".equals(env.getProperty("MTC_LAB_LOCAL_ONLY")) ||
            !"127.0.0.1".equals(env.getProperty("server.address")) ||
            !"jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db".equals(env.getProperty("spring.datasource.url")) ||
            !"mtclab_provider".equals(env.getProperty("spring.datasource.username")))throw new IllegalStateException("Lab registration isolation required");
        this.jdbc=jdbc; this.crypto=Objects.requireNonNull(crypto);
        issuancePermit="true".equals(env.getProperty("MTC_LAB_ISSUANCE_ENABLED"))
            ? LabAuthorizationContext.issuancePermit(LabAuthorizationContext.permitPath(env.getRequiredProperty("MTC_LAB_AUTHORIZATION_PERMIT"))) : null;
    }
    @PostMapping("/challenge")
    public ResponseEntity<?> challenge(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","purpose")) || !"LAB_REGISTRATION".equals(body.get("purpose")) || !LabEnrollmentStore.validId(body.get("runId")))return denied(400);
        try{return ResponseEntity.ok(store.challenge(body.get("runId")));}
        catch(IllegalStateException e){return ResponseEntity.status(429).body(Map.of("status","LIMITED"));}
    }
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","challengeId","publicKeySpki","proofSignature","evidence")) || body.values().stream().anyMatch(Objects::isNull) ||
            !"SYNTHETIC_LAB_ONLY".equals(body.get("evidence")) || !LabEnrollmentStore.validId(body.get("runId")) || !LabEnrollmentStore.validId(body.get("challengeId")))return denied(400);
        String fingerprint=store.verify(body.get("challengeId"),body.get("runId"),body.get("publicKeySpki"),body.get("proofSignature"));
        if(fingerprint==null)return denied(403);
        if(LabPhysicalInstallation.armed(issuancePermit,body.get("runId"))) {
            if(!LabPhysicalInstallation.register(jdbc,body.get("runId"),fingerprint,body.get("publicKeySpki")))return denied(403);
            return ResponseEntity.ok(Map.of("status","LAB_REGISTERED_UNACCREDITED","evidence","SYNTHETIC_LAB_ONLY"));
        }
        // Ordinary LAB: never move a key linked to the real revocation authority.
        int changed=jdbc.update("""
            INSERT INTO wallet_provider.wp_lab_android_registration(key_sha256,last_run_id,proof_count)
            VALUES (?,?,1)
            ON CONFLICT(key_sha256) DO UPDATE SET last_run_id=EXCLUDED.last_run_id,
                proof_count=wp_lab_android_registration.proof_count+1,updated_at=CURRENT_TIMESTAMP
            WHERE wp_lab_android_registration.portal_installation_id IS NULL
            """,fingerprint,body.get("runId"));
        if(changed!=1)return denied(403);
        return ResponseEntity.ok(Map.of("status","LAB_REGISTERED_UNACCREDITED","evidence","SYNTHETIC_LAB_ONLY"));
    }
    @PostMapping("/accreditation/challenge")
    public ResponseEntity<?> accreditationChallenge(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","purpose")) || !"LAB_ACCREDITATION".equals(body.get("purpose")) || !LabEnrollmentStore.validId(body.get("runId")))return denied(400);
        try{return ResponseEntity.ok(accreditation.challenge(body.get("runId")));}
        catch(IllegalStateException e){return ResponseEntity.status(429).body(Map.of("status","LIMITED"));}
    }
    @PostMapping("/accreditation/confirm")
    public ResponseEntity<?> accredit(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","challengeId","publicKeySpki","proofSignature","evidence")) || body.values().stream().anyMatch(Objects::isNull) ||
            !"SYNTHETIC_LAB_IDENTITY_ONLY".equals(body.get("evidence")) || !LabEnrollmentStore.validId(body.get("runId")) || !LabEnrollmentStore.validId(body.get("challengeId")))return denied(400);
        String fingerprint=accreditation.verify(body.get("challengeId"),body.get("runId"),body.get("publicKeySpki"),body.get("proofSignature"));
        if(fingerprint==null)return denied(403);
        // Only the key registered in this exact run may acquire this fictitious binding.
        int changed=jdbc.update("""
            INSERT INTO wallet_provider.wp_lab_android_accreditation(key_sha256,registration_run_id,document_hmac,document_cipher,document_key_version)
            SELECT r.key_sha256,r.last_run_id,?,?,? FROM wallet_provider.wp_lab_android_registration r
            WHERE r.key_sha256=? AND r.last_run_id=? AND r.status='LAB_REGISTERED_UNACCREDITED' AND r.evidence='SYNTHETIC_LAB_ONLY'
            """+LabPhysicalInstallation.ACTIVE+"""
            ON CONFLICT(key_sha256) DO UPDATE SET registration_run_id=EXCLUDED.registration_run_id,
                document_hmac=EXCLUDED.document_hmac,document_cipher=EXCLUDED.document_cipher,
                document_key_version=EXCLUDED.document_key_version,updated_at=CURRENT_TIMESTAMP
            """,crypto.indexDni(SYNTHETIC_DNI),crypto.encryptDni(SYNTHETIC_DNI),crypto.keyVersion(),fingerprint,body.get("runId"));
        if(changed!=1)return denied(403);
        return ResponseEntity.ok(Map.of("status","LAB_SYNTHETIC_IDENTITY_BOUND","evidence","SYNTHETIC_LAB_IDENTITY_ONLY"));
    }
    @PostMapping("/access/challenge")
    public ResponseEntity<?> accessChallenge(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","purpose")) || !"LAB_ACCESS".equals(body.get("purpose")) || !LabEnrollmentStore.validId(body.get("runId")))return denied(400);
        try{return ResponseEntity.ok(access.challenge(body.get("runId")));}
        catch(IllegalStateException e){return ResponseEntity.status(429).body(Map.of("status","LIMITED"));}
    }
    @PostMapping("/access/confirm")
    public ResponseEntity<?> confirmAccess(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","challengeId","publicKeySpki","proofSignature","evidence")) || body.values().stream().anyMatch(Objects::isNull) ||
            !"SYNTHETIC_LAB_ACCESS_ONLY".equals(body.get("evidence")) || !LabEnrollmentStore.validId(body.get("runId")) || !LabEnrollmentStore.validId(body.get("challengeId")))return denied(400);
        String fingerprint=access.verify(body.get("challengeId"),body.get("runId"),body.get("publicKeySpki"),body.get("proofSignature"));
        if(fingerprint==null)return denied(403);
        Integer count=jdbc.queryForObject("""
            SELECT count(*) FROM wallet_provider.wp_lab_android_accreditation a
            JOIN wallet_provider.wp_lab_android_registration r ON r.key_sha256=a.key_sha256 AND r.last_run_id=a.registration_run_id
            WHERE r.key_sha256=? AND r.last_run_id=? AND r.status='LAB_REGISTERED_UNACCREDITED' AND r.evidence='SYNTHETIC_LAB_ONLY'
            AND a.status='LAB_SYNTHETIC_IDENTITY_BOUND' AND a.evidence='SYNTHETIC_LAB_IDENTITY_ONLY' AND a.synthetic_holder='LAB-HOLDER-001'
            """+LabPhysicalInstallation.ACTIVE,Integer.class,fingerprint,body.get("runId"));
        if(!Integer.valueOf(1).equals(count))return denied(403);
        return ResponseEntity.ok(Map.of("status","LAB_UI_ACCESS_CONFIRMED","evidence","SYNTHETIC_LAB_ACCESS_ONLY"));
    }
    @PostMapping("/binding/challenge")
    public ResponseEntity<?> bindingChallenge(@RequestBody Map<String,String> body){
        if(!body.keySet().equals(Set.of("runId","issuerNonce")) || !LabEnrollmentStore.validId(body.get("runId")) || !LabCredentialBinding.validNonce(body.get("issuerNonce")))return denied(400);
        try{return ResponseEntity.ok(binding.challenge(body.get("runId"),body.get("issuerNonce")));}
        catch(IllegalStateException e){return ResponseEntity.status(429).body(Map.of("status","LIMITED"));}
    }
    @PostMapping("/binding/confirm")
    public ResponseEntity<?> bindingConfirm(@RequestBody Map<String,String> body){
        var result=binding.verify(body);
        if(result==null)return denied(403);
        boolean issuing=issuancePermit!=null && LabAuthorizationContext.active(issuancePermit,body.get("runId"));
        int changed=jdbc.update("""
            INSERT INTO wallet_provider."""+(issuing?"wp_lab_android_issuance":"wp_lab_android_credential_binding")+"""
            
              (credential_thumbprint,installation_key_sha256,registration_run_id,issuer_nonce_sha256,proof_sha256)
            SELECT ?,r.key_sha256,r.last_run_id,?,? FROM wallet_provider.wp_lab_android_registration r
            JOIN wallet_provider.wp_lab_android_accreditation a ON a.key_sha256=r.key_sha256 AND a.registration_run_id=r.last_run_id
            WHERE r.key_sha256=? AND r.last_run_id=? AND r.status='LAB_REGISTERED_UNACCREDITED' AND r.evidence='SYNTHETIC_LAB_ONLY'
              AND a.status='LAB_SYNTHETIC_IDENTITY_BOUND' AND a.evidence='SYNTHETIC_LAB_IDENTITY_ONLY' AND a.synthetic_holder='LAB-HOLDER-001'
            """+LabPhysicalInstallation.ACTIVE+"""
            ON CONFLICT DO NOTHING
            """,result.thumbprint(),result.nonceHash(),result.proofHash(),result.installationHash(),body.get("runId"));
        if(changed!=1)return denied(403);
        return ResponseEntity.ok(Map.of("status","LAB_CREDENTIAL_KEY_BOUND","evidence","SYNTHETIC_LAB_BINDING_ONLY"));
    }
    private static ResponseEntity<?> denied(int code){return ResponseEntity.status(code).body(Map.of("status","DENIED"));}
}
