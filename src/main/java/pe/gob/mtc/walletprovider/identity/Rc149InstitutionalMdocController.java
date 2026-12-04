package pe.gob.mtc.walletprovider.identity;
import java.time.Instant;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
@RestController
@org.springframework.context.annotation.Conditional(pe.gob.mtc.walletprovider.deployment.MtcInstitutionalReleaseCondition.class)
@ConditionalOnProperty(name="MTC_RC149_MDOC_AUTHORIZATION_ENABLED",havingValue="true")
@RequestMapping("/api/v1/internal/identity/certify")
public class Rc149InstitutionalMdocController {
    private final JdbcTemplate jdbc;private final InstitutionalIssuanceConsumption consumption;private final String appId,specialType;
    public Rc149InstitutionalMdocController(JdbcTemplate jdbc,HolderIdentityCrypto crypto,
        @Value("${MTC_RC121_INSTITUTIONAL_APP_ID:}") String appId,
        @Value("${WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED:false}") boolean lifecycle,
        @Value("${MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED:false}") boolean institutional,
        @Value("${MTC_RC149_SPECIAL_DOCTYPE:}") String specialType){
        if(!lifecycle||!institutional)throw new IllegalStateException("RC149 institutional lifecycle required");
        this.jdbc=jdbc;this.appId=appId;this.specialType=specialType;this.consumption=new InstitutionalIssuanceConsumption(jdbc,crypto,appId);
    }
    public record Request(Rc149MdocGrant.Grant grant,String contextDigest){@Override public String toString(){return "MdocRequest[redacted]";}}
    @Transactional
    @PostMapping("/consume-institutional-mdoc")
    public ResponseEntity<Void> consume(@RequestBody Request request){
        try{
            var g=request.grant();g.requireValid(specialType,Instant.now());
            if(request.contextDigest()==null||!request.contextDigest().matches("[0-9a-f]{64}")||!MessageDigest.isEqual(g.contextDigest().getBytes(StandardCharsets.US_ASCII),request.contextDigest().getBytes(StandardCharsets.US_ASCII)))throw new SecurityException();
            var keys=jdbc.queryForList("SELECT public_key FROM wallet_provider.wp_installation WHERE id=? AND status='ACTIVE' AND app_identifier=? FOR UPDATE",String.class,g.installationId(),appId);
            if(keys.size()!=1||!g.installationThumbprint().equals(thumb(keys.getFirst())))throw new SecurityException();
            String installation=consumption.consume(g.credentialKeyThumbprint(),g.issuerNonce(),g.dni(),g.grantId(),g.contextDigest(),g.expiresAt(),g.installationId(),g.tokenSha256());
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).header("X-MTC-Issuance-Installation",installation).build();
        }catch(Exception ex){throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Institutional issuance denied");}
    }
    private static String thumb(String pem)throws Exception{
        if(pem==null||pem.length()>8192||!pem.startsWith("-----BEGIN PUBLIC KEY-----")||!pem.strip().endsWith("-----END PUBLIC KEY-----"))throw new SecurityException();
        byte[] der=Base64.getDecoder().decode(pem.replace("-----BEGIN PUBLIC KEY-----","").replace("-----END PUBLIC KEY-----","").replaceAll("\\s",""));
        return CredentialKeyBindingRegistry.publicKeyThumbprint(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der)));
    }
}
