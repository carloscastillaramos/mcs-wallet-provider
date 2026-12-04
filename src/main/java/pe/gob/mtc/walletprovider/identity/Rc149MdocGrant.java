package pe.gob.mtc.walletprovider.identity;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
public final class Rc149MdocGrant {
    private Rc149MdocGrant(){}
    public record Grant(UUID grantId,String dni,String licenseNumber,String operationId,String configurationId,String scope,String docType,
        String installationId,String installationThumbprint,String credentialKeyThumbprint,String issuerNonce,String tokenSha256,Instant expiresAt){
        public void requireValid(String approvedSpecialType,Instant now){
            if(now==null||grantId==null||grantId.version()!=4||grantId.variant()!=2||!match(dni,"[0-9]{8}")||!text(licenseNumber,128)||
                !match(installationId,"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")||
                !match(installationThumbprint,"[A-Za-z0-9_-]{43}")||!match(credentialKeyThumbprint,"[A-Za-z0-9_-]{43}")||
                !text(issuerNonce,1024)||!match(tokenSha256,"[0-9a-f]{64}")||expiresAt==null||!expiresAt.isAfter(now)||expiresAt.isAfter(now.plusSeconds(120)))throw denied();
            if(operationId==null)throw denied();
            boolean special=switch(operationId){case "MTC_MDL_A","MTC_MDL_B"->false;case "MTC_SPECIAL_MDOC_E"->true;default->throw denied();};
            if(!(special?"MTC_SPECIAL_AUTH_MDOC":"MTC_MDL_AB").equals(configurationId)||!(special?"mtc_driving_license_e_vc_mdoc":"mtc_driving_license_ab_vc_mdoc").equals(scope))throw denied();
            if(special){if(!specialType(approvedSpecialType)||!approvedSpecialType.equals(docType))throw denied();}
            else if(!"org.iso.18013.5.1.mDL".equals(docType))throw denied();
        }
        public String contextDigest(){
            try{var md=MessageDigest.getInstance("SHA-256");for(String v:List.of("MTC-RC149-INSTITUTIONAL-MDOC-GRANT",grantId.toString(),dni,licenseNumber,operationId,configurationId,"mso_mdoc",scope,docType,installationId,installationThumbprint,credentialKeyThumbprint,issuerNonce,tokenSha256,expiresAt.toString())){
                byte[] b=v.getBytes(StandardCharsets.UTF_8);md.update(ByteBuffer.allocate(4).putInt(b.length).array());md.update(b);
            }return HexFormat.of().formatHex(md.digest());}catch(Exception e){throw denied();}
        }
        @Override public String toString(){return "InstitutionalMdocGrant[redacted]";}
    }
    private static boolean match(String s,String r){return s!=null&&s.matches(r);}
    private static boolean text(String s,int max){return s!=null&&!s.isBlank()&&s.length()<=max&&s.equals(s.strip())&&s.codePoints().noneMatch(Character::isISOControl);}
    private static boolean specialType(String s){return text(s,200)&&s.matches("[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)+")&&!"org.iso.18013.5.1.mDL".equals(s)&&Arrays.stream(s.toLowerCase(Locale.ROOT).split("[._-]")).noneMatch(Set.of("lab","test","synthetic","fixture","dummy","example","placeholder")::contains);}
    private static SecurityException denied(){return new SecurityException("RC149_MDOC_GRANT_DENIED");}
}
