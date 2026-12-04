package pe.gob.mtc.walletprovider.identity;

import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.HashSet;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import pe.gob.mtc.walletprovider.domain.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import pe.gob.mtc.walletprovider.security.ProofVerifier;

/** Read-only authority: never signs an attestation, access token or enrollment. */
@Service
@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(name="WALLET_HOLDER_STATUS_ENABLED",havingValue="true")
public class HolderStatusProofService {
    private final JdbcTemplate jdbc;
    private final InstallationRepository installations;
    private final ProofVerifier proof;
    private final HolderInstallationBindingVerifier binding;
    private final HolderIdentityStatusService identity;
    private final SecureRandom random = new SecureRandom();
    public HolderStatusProofService(JdbcTemplate jdbc, InstallationRepository installations,
            ProofVerifier proof, HolderInstallationBindingVerifier binding, HolderIdentityStatusService identity) {
        this.jdbc=jdbc; this.installations=installations; this.proof=proof;
        this.binding=binding; this.identity=identity;
    }
    public record ChallengeResponse(String challengeId,String nonce,OffsetDateTime expiresAt) { }
    public record Item(String format,String reference) { }
    public record Proven(String installationId,String thumbprint) { }
    @Transactional
    public ChallengeResponse challenge() {
        byte[] bytes=new byte[32];random.nextBytes(bytes);
        String id=UUID.randomUUID().toString(), nonce=Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var expires=OffsetDateTime.now(ZoneOffset.UTC).plusSeconds(30);
        jdbc.update("INSERT INTO wallet_provider.wp_holder_status_challenge(id,nonce,expires_at) VALUES (?,?,?)",id,nonce,expires);
        return new ChallengeResponse(id,nonce,expires);
    }
    static boolean uuid(String s){return s!=null&&s.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");}
    static String canonical(List<Item> items) {
        if(items==null||items.size()>32||new HashSet<>(items).size()!=items.size())throw new IllegalArgumentException("Invalid status items");
        var b=new StringBuilder();
        for(var x:items){
            if(x==null||!("vc+sd-jwt".equals(x.format())||"mso_mdoc".equals(x.format()))||x.reference()==null||!x.reference().matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid status item");
            if(!b.isEmpty())b.append(','); b.append(x.format()).append(':').append(x.reference());
        }
        return b.toString();
    }
    static String message(String challenge,String nonce,String installation,List<Item> items){
        return "mtc-holder-status:v1:"+challenge+":"+nonce+":"+installation+":"+canonical(items);
    }
    @Transactional(rollbackFor=Exception.class)
    public Proven prove(String installationId,String challengeId,String signature,List<Item> items) throws Exception {
        if(!uuid(installationId)||!uuid(challengeId)||signature==null||!signature.matches("[A-Za-z0-9_-]{1,160}"))throw new SecurityException("Status proof denied");
        canonical(items);
        var rows=jdbc.query("SELECT nonce FROM wallet_provider.wp_holder_status_challenge WHERE id=? AND consumed_at IS NULL AND expires_at>CURRENT_TIMESTAMP FOR UPDATE",(rs,n)->rs.getString(1),challengeId);
        if(rows.size()!=1)throw new SecurityException("Status proof denied");
        String nonce=rows.getFirst();
        var i=installations.findById(installationId).orElseThrow(()->new SecurityException("Status proof denied"));
        if(!"ANDROID".equals(i.platform)||"pe.gob.mtc.bdigital.lab.revocation".equals(i.appIdentifier))throw new SecurityException("Status proof denied");
        proof.verify(proof.decodePem(i.publicKey),message(challengeId,nonce,i.id,items),signature);
        if(jdbc.update("UPDATE wallet_provider.wp_holder_status_challenge SET consumed_at=CURRENT_TIMESTAMP WHERE id=? AND consumed_at IS NULL AND expires_at>clock_timestamp()",challengeId)!=1)throw new SecurityException("Status proof denied");
        return new Proven(i.id,binding.thumbprintFromStoredPem(i.publicKey));
    }
    @Scheduled(fixedDelayString="${CHALLENGE_CLEANUP_INTERVAL_MS:3600000}")
    public void cleanup(){
        for(int n=0;n<50;n++){
            int removed=jdbc.update("DELETE FROM wallet_provider.wp_holder_status_challenge WHERE id IN (SELECT id FROM wallet_provider.wp_holder_status_challenge WHERE expires_at<CURRENT_TIMESTAMP - INTERVAL '1 day' ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED)");
            if(removed<1000)break;
        }
    }
    public HolderIdentityStatusService.Status status(Proven proven){
        return identity.get(proven.installationId(),proven.thumbprint());
    }
}
