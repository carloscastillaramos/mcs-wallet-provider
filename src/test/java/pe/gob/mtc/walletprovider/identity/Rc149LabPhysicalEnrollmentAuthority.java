package pe.gob.mtc.walletprovider.identity;

import java.security.*;
import java.time.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import pe.gob.mtc.walletprovider.domain.*;
import pe.gob.mtc.walletprovider.security.ProofVerifier;

/** Not an institutional enrolment service. Only a disposable, isolated test assembly can construct it.
 * The real physical key is proven before registration; no pre-seeded installation, no fake Play verdict. */
final class Rc149LabPhysicalEnrollmentAuthority {
    record ChallengeReply(String runId,String challengeId,String nonce,long expiresAt){}
    record Completion(String runId,String challengeId,String keyId,String publicKeyPem,String proofSignature,List<String> keyAttestationChain){}
    record EnrollmentReply(String runId,String installationId,String keyId,String status,String assurance,String evidence){}
    private final Rc149LabPhysicalKeyPolicy policy;private final String run;private final InstallationRepository installations;
    private final AuditRepository audit;private final JdbcTemplate jdbc;private final TransactionTemplate tx;private final ProofVerifier proof;private final Clock clock;
    private ChallengeReply pending;private boolean issued,consumed;
    private static void require(boolean ok){if(!ok)throw new SecurityException("RC149_LAB_PHYSICAL_ENROLLMENT_DENIED");}
    static boolean uuid(String s){return s!=null&&s.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")&&!s.equals("00000000-0000-0000-0000-000000000000");}
    Rc149LabPhysicalEnrollmentAuthority(String run,Rc149LabPhysicalKeyPolicy policy,InstallationRepository installations,AuditRepository audit,JdbcTemplate jdbc,PlatformTransactionManager manager,ProofVerifier proof,Clock clock){
        require(uuid(run));this.run=run;this.policy=Objects.requireNonNull(policy);this.installations=Objects.requireNonNull(installations);this.audit=Objects.requireNonNull(audit);this.jdbc=Objects.requireNonNull(jdbc);this.tx=new TransactionTemplate(manager);this.proof=Objects.requireNonNull(proof);this.clock=Objects.requireNonNull(clock);isolated();
    }
    private void isolated(){
        require("rc149physical".equals(jdbc.queryForObject("SELECT current_database()",String.class))&&"rc149physical".equals(jdbc.queryForObject("SELECT current_user",String.class))&&Boolean.TRUE.equals(jdbc.queryForObject("SELECT inet_server_addr() = inet '127.0.0.1'",Boolean.class)));
    }
    synchronized ChallengeReply challenge(String requestedRun){
        require(run.equals(requestedRun)&&!issued&&!consumed);isolated();
        require(Long.valueOf(0).equals(jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_installation",Long.class)));
        byte[] b=new byte[32];new SecureRandom().nextBytes(b);pending=new ChallengeReply(run,UUID.randomUUID().toString(),Base64.getUrlEncoder().withoutPadding().encodeToString(b),clock.instant().plusSeconds(120).getEpochSecond());issued=true;return pending;
    }
    static String message(String run,String challenge,String nonce,String keyId){return "mtc-rc149-physical-enrollment:v1:"+run+":"+challenge+":"+nonce+":"+keyId;}
    synchronized EnrollmentReply complete(Completion request)throws Exception{
        require(request!=null&&run.equals(request.runId())&&pending!=null&&!consumed&&pending.challengeId().equals(request.challengeId())&&clock.instant().getEpochSecond()<pending.expiresAt());
        // An attempted completion is terminal, even on a bad signature or database error. No auto retry.
        ChallengeReply c=pending;consumed=true;pending=null;
        require(uuid(request.keyId())&&request.publicKeyPem()!=null&&request.publicKeyPem().length()<=2048&&request.proofSignature()!=null&&request.proofSignature().matches("[A-Za-z0-9_-]{1,256}"));
        PublicKey key=proof.decodePem(request.publicKeyPem());String assurance=policy.verify(request.keyAttestationChain(),c.nonce(),key);
        proof.verify(key,message(run,c.challengeId(),c.nonce(),request.keyId()),request.proofSignature());
        return Objects.requireNonNull(tx.execute(status->{
            isolated();jdbc.execute("LOCK TABLE wallet_provider.wp_installation IN SHARE ROW EXCLUSIVE MODE");
            require(Long.valueOf(0).equals(jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_installation",Long.class))&&!installations.existsByPlatformAndKeyId("ANDROID",request.keyId()));
            String id=UUID.randomUUID().toString();installations.save(new Installation(id,"ANDROID",request.keyId(),proof.pem(key),assurance,Rc149LabPhysicalKeyPolicy.APP,0));
            audit.save(new Audit(id,"RC149_LAB_PHYSICAL_ENROLLMENT","ACCEPTED",run));
            return new EnrollmentReply(run,id,request.keyId(),"ACTIVE",assurance,"LAB_HARDWARE_ONLY_NO_PLAY_INTEGRITY");
        }));
    }
}
