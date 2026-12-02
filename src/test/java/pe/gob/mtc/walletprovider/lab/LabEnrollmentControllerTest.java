package pe.gob.mtc.walletprovider.lab;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import java.util.*;
import pe.gob.mtc.walletprovider.identity.HolderIdentityCrypto;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LabEnrollmentControllerTest {
    static HolderIdentityCrypto crypto(){byte[] a=new byte[32],b=new byte[32];Arrays.fill(b,(byte)1);return new HolderIdentityCrypto(Base64.getEncoder().encodeToString(a),Base64.getEncoder().encodeToString(b),1);}
    private MockEnvironment local(){
        MockEnvironment e=new MockEnvironment();e.setActiveProfiles("local","mtc-lab-v076");
        e.setProperty("MTC_LAB_LOCAL_ONLY","true");e.setProperty("server.address","127.0.0.1");
        e.setProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db");e.setProperty("spring.datasource.username","mtclab_provider");return e;
    }
    @Test void excludedInInstitutionalProfilesAndWithoutFlag(){
        for(String p:List.of("dev","qa","prod","production","local,mtc-lab-v076,prod","local,mtc-lab-v076,qa","local,mtc-lab-v076,dev")){
            new ApplicationContextRunner().withUserConfiguration(LabEnrollmentController.class)
                .withPropertyValues("spring.profiles.active="+p,"MTC_LAB_REGISTRATION_ENABLED=true")
                .run(ctx->{assertNull(ctx.getStartupFailure());assertTrue(ctx.getBeansOfType(LabEnrollmentController.class).isEmpty());});
        }
        new ApplicationContextRunner().withUserConfiguration(LabEnrollmentController.class)
            .withPropertyValues("spring.profiles.active=local,mtc-lab-v076")
            .run(ctx->{assertNull(ctx.getStartupFailure());assertTrue(ctx.getBeansOfType(LabEnrollmentController.class).isEmpty());});
    }
    @Test void requiresExactLocalDatabaseAndProfiles(){
        MockEnvironment e=local();JdbcTemplate jdbc=mock(JdbcTemplate.class);
        assertDoesNotThrow(()->new LabEnrollmentController(e,jdbc,crypto()));
        e.setProperty("spring.datasource.url","jdbc:postgresql://remote:5432/db");assertThrows(IllegalStateException.class,()->new LabEnrollmentController(e,jdbc,crypto()));
        e.setProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db");e.setActiveProfiles("local","mtc-lab-v076","custom");assertThrows(IllegalStateException.class,()->new LabEnrollmentController(e,jdbc,crypto()));
    }
    @Test void noPersistenceForUnprovedOrInstitutionalEvidence(){
        JdbcTemplate jdbc=mock(JdbcTemplate.class);var c=new LabEnrollmentController(local(),jdbc,crypto());
        String run=UUID.randomUUID().toString();var response=c.challenge(Map.of("purpose","LAB_REGISTRATION","runId",run));
        assertEquals(200,response.getStatusCode().value());var challenge=(LabEnrollmentStore.Challenge)response.getBody();assertNotNull(challenge);
        Map<String,String> body=new HashMap<>(Map.of("runId",run,"challengeId",challenge.challengeId(),"publicKeySpki","AAAA","proofSignature","AAAA","evidence","PLAY_INTEGRITY"));
        assertEquals(400,c.register(body).getStatusCode().value());body.put("evidence","SYNTHETIC_LAB_ONLY");
        assertEquals(403,c.register(body).getStatusCode().value());verifyNoInteractions(jdbc);
    }
    private Map<String,String> identityProof(LabEnrollmentController c,String run,KeyPair key,String domain)throws Exception{
        var response=c.accreditationChallenge(Map.of("purpose","LAB_ACCREDITATION","runId",run));
        assertEquals(200,response.getStatusCode().value());var challenge=(LabEnrollmentStore.Challenge)response.getBody();assertNotNull(challenge);
        var signer=Signature.getInstance("SHA256withECDSA");signer.initSign(key.getPrivate());
        signer.update((domain+challenge.challengeId()+":"+challenge.nonce()+":"+run).getBytes(StandardCharsets.UTF_8));
        return new HashMap<>(Map.of("runId",run,"challengeId",challenge.challengeId(),"publicKeySpki",Base64.getEncoder().encodeToString(key.getPublic().getEncoded()),"proofSignature",Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()),"evidence","SYNTHETIC_LAB_IDENTITY_ONLY"));
    }
    @Test void syntheticBindingRequiresMatchingRegisteredKeyAndRun()throws Exception{
        JdbcTemplate jdbc=mock(JdbcTemplate.class);var c=new LabEnrollmentController(local(),jdbc,crypto());
        var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));var key=generator.generateKeyPair();
        String run=UUID.randomUUID().toString();String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getPublic().getEncoded()));
        assertEquals(403,c.accredit(identityProof(c,run,key,"mtc-lab-register:v1:")).getStatusCode().value());verifyNoInteractions(jdbc);
        var invalid=identityProof(c,run,key,"mtc-lab-accredit:v1:");invalid.put("evidence","ID_PERU");assertEquals(400,c.accredit(invalid).getStatusCode().value());verifyNoInteractions(jdbc);
        when(jdbc.update(contains("WHERE r.key_sha256=? AND r.last_run_id=?"),any(byte[].class),any(byte[].class),eq(1),eq(fp),eq(run))).thenReturn(0,1);
        var unregistered=identityProof(c,run,key,"mtc-lab-accredit:v1:");assertEquals(403,c.accredit(unregistered).getStatusCode().value());
        var valid=identityProof(c,run,key,"mtc-lab-accredit:v1:");var accepted=c.accredit(valid);assertEquals(200,accepted.getStatusCode().value());
        assertEquals(Map.of("status","LAB_SYNTHETIC_IDENTITY_BOUND","evidence","SYNTHETIC_LAB_IDENTITY_ONLY"),accepted.getBody());
        assertEquals(403,c.accredit(valid).getStatusCode().value());verify(jdbc,times(2)).update(contains("WHERE r.key_sha256=? AND r.last_run_id=?"),any(byte[].class),any(byte[].class),eq(1),eq(fp),eq(run));
    }
    private Map<String,String> accessProof(LabEnrollmentController c,String run,KeyPair key,String domain)throws Exception {
        var response=c.accessChallenge(Map.of("purpose","LAB_ACCESS","runId",run));
        assertEquals(200,response.getStatusCode().value());
        var challenge=(LabEnrollmentStore.Challenge)response.getBody();assertNotNull(challenge);
        var signer=Signature.getInstance("SHA256withECDSA");signer.initSign(key.getPrivate());
        signer.update((domain+challenge.challengeId()+":"+challenge.nonce()+":"+run).getBytes(StandardCharsets.UTF_8));
        return new HashMap<>(Map.of("runId",run,"challengeId",challenge.challengeId(),"publicKeySpki",Base64.getEncoder().encodeToString(key.getPublic().getEncoded()),"proofSignature",Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()),"evidence","SYNTHETIC_LAB_ACCESS_ONLY"));
    }
    @Test void accessRequiresSeparateProofAndExistingBinding()throws Exception {
        JdbcTemplate jdbc=mock(JdbcTemplate.class);var c=new LabEnrollmentController(local(),jdbc,crypto());
        var generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));var key=generator.generateKeyPair();
        String run=UUID.randomUUID().toString();String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getPublic().getEncoded()));
        assertEquals(403,c.confirmAccess(accessProof(c,run,key,"mtc-lab-accredit:v1:")).getStatusCode().value());verifyNoInteractions(jdbc);
        when(jdbc.queryForObject(contains("WHERE r.key_sha256=? AND r.last_run_id=?"),eq(Integer.class),eq(fp),eq(run))).thenReturn(0,1,0);
        assertEquals(403,c.confirmAccess(accessProof(c,run,key,"mtc-lab-access:v1:")).getStatusCode().value());
        var proof=accessProof(c,run,key,"mtc-lab-access:v1:");var accepted=c.confirmAccess(proof);
        assertEquals(200,accepted.getStatusCode().value());assertEquals(Map.of("status","LAB_UI_ACCESS_CONFIRMED","evidence","SYNTHETIC_LAB_ACCESS_ONLY"),accepted.getBody());
        assertEquals(403,c.confirmAccess(proof).getStatusCode().value());
        assertEquals(403,c.confirmAccess(accessProof(c,run,key,"mtc-lab-access:v1:")).getStatusCode().value());
        verify(jdbc,times(3)).queryForObject(contains("WHERE r.key_sha256=? AND r.last_run_id=?"),eq(Integer.class),eq(fp),eq(run));verifyNoMoreInteractions(jdbc);
    }
}
