package pe.gob.mtc.walletprovider.lab;

import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;

/** RC111 disposable LAB only. The verified Android registration key is the binding.
 * No holder session, institutional attestation or synthetic device key is fabricated.
 */
final class LabPhysicalInstallation {
    static final String APP = "pe.gob.mtc.bdigital.lab.revocation";
    static final String ARM = "rc111-disposable-run";
    static final String ACTIVE = """
        AND (r.portal_installation_id IS NULL OR EXISTS (
          SELECT 1 FROM wallet_provider.wp_installation i
          WHERE i.id=r.portal_installation_id AND i.id=r.last_run_id
            AND i.key_id=r.key_sha256 AND i.app_identifier='pe.gob.mtc.bdigital.lab.revocation'
            AND i.assurance='LAB_FIXTURE' AND i.platform='ANDROID' AND i.status='ACTIVE'))
        """;
    static boolean armed(Path issuancePermit,String run) {
        return issuancePermit!=null && LabAuthorizationContext.active(issuancePermit.resolveSibling(ARM),run);
    }
    static boolean register(JdbcTemplate jdbc,String run,String fingerprint,String spki) {
        // Only the already verified registration proof reaches this method.
        String pem;
        try {
            if(!LabAuthorizationContext.run(run) || fingerprint==null || !fingerprint.matches("[a-f0-9]{64}"))return false;
            byte[] canonical=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(spki))).getEncoded();
            if(!fingerprint.equals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical))))return false;
            pem="-----BEGIN PUBLIC KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{10}).encodeToString(canonical)+"\n-----END PUBLIC KEY-----\n";
        } catch(GeneralSecurityException|IllegalArgumentException|NullPointerException e){return false;}
        Integer existing=jdbc.queryForObject("""
            SELECT count(*) FROM wallet_provider.wp_lab_android_registration r
            JOIN wallet_provider.wp_installation i ON i.id=r.portal_installation_id
            WHERE r.key_sha256=? AND r.last_run_id=? AND i.key_id=r.key_sha256
              AND i.app_identifier=? AND i.assurance='LAB_FIXTURE' AND i.platform='ANDROID'
              AND i.status='ACTIVE' AND r.evidence='SYNTHETIC_LAB_ONLY'
            """,Integer.class,fingerprint,run,APP);
        if(Integer.valueOf(1).equals(existing))return true;
        // One SQL statement: either both rows persist or neither does. A collision
        // with an existing run/key is denied, never reassigned or reactivated.
        int changed=jdbc.update("""
            WITH installed AS (
              INSERT INTO wallet_provider.wp_installation(id,platform,key_id,public_key,status,assurance,app_identifier,created_at,updated_at)
              SELECT ?,'ANDROID',?,?,'ACTIVE','LAB_FIXTURE',?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP
              WHERE NOT EXISTS(SELECT 1 FROM wallet_provider.wp_lab_android_registration WHERE key_sha256=? OR last_run_id=?)
                AND NOT EXISTS(SELECT 1 FROM wallet_provider.wp_installation WHERE id=? OR (platform='ANDROID' AND key_id=?))
              RETURNING id)
            INSERT INTO wallet_provider.wp_lab_android_registration(key_sha256,last_run_id,proof_count,portal_installation_id)
            SELECT ?,id,1,id FROM installed
            """,run,fingerprint,pem,APP,fingerprint,run,run,fingerprint,fingerprint);
        return changed==1;
    }
    private LabPhysicalInstallation(){}
}
