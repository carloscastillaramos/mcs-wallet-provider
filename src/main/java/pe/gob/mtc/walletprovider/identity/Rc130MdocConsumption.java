package pe.gob.mtc.walletprovider.identity;

import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.spec.X509EncodedKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/** Dormant synthetic adapter. V11 is shared with SD-JWT; no new table or live route. */
public final class Rc130MdocConsumption {
    private final JdbcTemplate jdbc;private final TransactionTemplate tx;private final InstitutionalIssuanceConsumption consumption;
    public static final String APP="pe.example.rc130.fixture";
    public Rc130MdocConsumption(JdbcTemplate jdbc,HolderIdentityCrypto crypto,TransactionTemplate tx){
        this.jdbc=jdbc;this.tx=tx;this.consumption=new InstitutionalIssuanceConsumption(jdbc,crypto,APP);
    }
    public record Request(String operationId,String configurationId,String scope,String docType,String licenseNumber,String dni,
        String expectedInstallationId,String installationThumbprint,String credentialKeyThumbprint,String issuerNonce,UUID grantId,String contextDigest,Instant expiresAt,String tokenSha256){
        @Override public String toString(){return "Rc130Request[redacted]";}
    }
    public String consume(Request r){
        if(r==null||!"00000000".equals(r.dni())||r.operationId()==null||r.expectedInstallationId()==null||!r.expectedInstallationId().matches("[0-9a-f-]{36}")||r.installationThumbprint()==null||!r.installationThumbprint().matches("[A-Za-z0-9_-]{43}"))throw denied();
        String suffix=switch(r.operationId()){case "MTC_MDL_A"->"A";case "MTC_MDL_B"->"B";case "MTC_SPECIAL_MDOC_E"->"E";default->throw denied();};
        boolean special="E".equals(suffix);
        if(!(special?"MTC_SPECIAL_AUTH_MDOC":"MTC_MDL_AB").equals(r.configurationId())||!(special?"mtc_driving_license_e_vc_mdoc":"mtc_driving_license_ab_vc_mdoc").equals(r.scope())||!(special?"org.mtc.lab.rc128.special":"org.iso.18013.5.1.mDL").equals(r.docType())||!("LAB-RC128-"+suffix).equals(r.licenseNumber()))throw denied();
        // Independently recompute the length-prefixed RC129 digest, not trust a caller-supplied digest.
        try{var md=MessageDigest.getInstance("SHA-256");for(String v:List.of("MTC-RC129-MDOC-GRANT",r.grantId().toString(),r.dni(),r.licenseNumber(),r.operationId(),r.configurationId(),"mso_mdoc",r.scope(),r.docType(),r.expectedInstallationId(),r.installationThumbprint(),r.credentialKeyThumbprint(),r.issuerNonce(),r.tokenSha256(),r.expiresAt().toString())){
            byte[] b=v.getBytes(StandardCharsets.UTF_8);md.update(java.nio.ByteBuffer.allocate(4).putInt(b.length).array());md.update(b);}
            if(!HexFormat.of().formatHex(md.digest()).equals(r.contextDigest()))throw denied();
        }catch(Exception e){throw denied();}
        // Lock installation generation before checking the stored key; V11 acquires remaining locks in same transaction.
        return tx.execute(status->{
            var rows=jdbc.queryForList("SELECT public_key FROM wallet_provider.wp_installation WHERE id=? AND status='ACTIVE' AND app_identifier=? FOR UPDATE",String.class,r.expectedInstallationId(),APP);
            if(rows.size()!=1||!thumb(rows.getFirst()).equals(r.installationThumbprint()))throw denied();
            return consumption.consume(r.credentialKeyThumbprint(),r.issuerNonce(),r.dni(),r.grantId(),r.contextDigest(),r.expiresAt(),r.expectedInstallationId(),r.tokenSha256());
        });
    }
    private static String thumb(String pem){
        try{if(pem==null||pem.length()>8192||!pem.startsWith("-----BEGIN PUBLIC KEY-----")||!pem.strip().endsWith("-----END PUBLIC KEY-----"))throw denied();
            byte[] der=Base64.getDecoder().decode(pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s", ""));
            return CredentialKeyBindingRegistry.publicKeyThumbprint(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der)));
        }catch(Exception e){throw denied();}
    }
    private static SecurityException denied(){return new SecurityException("RC130_MDOC_CONSUMPTION_DENIED");}
}
