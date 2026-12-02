package pe.gob.mtc.walletprovider.lab;

import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.CacheControl;
import pe.gob.mtc.walletprovider.identity.HolderIdentityCrypto;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import pe.gob.mtc.walletprovider.institutional.MtcDeviceInventory;
import pe.gob.mtc.walletprovider.institutional.MtcOperatorAccess;

/** Distinct LAB read model. A synthetic run is not an institutional installation UUID. */
@RestController
@RequestMapping("/api/v1/mtc/portal/installations/lab")
@Profile("mtc-lab-v076 & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name={"MTC_LAB_REGISTRATION_ENABLED","wallet-provider.portal.enabled"},havingValue="true")
public class LabDeviceInventory {
    private final JdbcTemplate jdbc;
    private final MtcOperatorAccess access;
    private final HolderIdentityCrypto crypto;
    public LabDeviceInventory(JdbcTemplate jdbc,MtcOperatorAccess access,HolderIdentityCrypto crypto){this.jdbc=jdbc;this.access=access;this.crypto=crypto;}
    @GetMapping
    @Transactional(readOnly=true)
    public MtcDeviceInventory.Page list(@RequestParam(defaultValue="") String q,@RequestParam(defaultValue="0") int page,
                                       JwtAuthenticationToken token) {
        access.require(token);
        var f=MtcDeviceInventory.filter(q,page);
        requireLabDatabase();
        return find(f,null);
    }
    @PostMapping("/search-document")
    @Transactional(readOnly=true)
    public ResponseEntity<MtcDeviceInventory.Page> searchDocument(@RequestBody MtcDeviceInventory.DocumentQuery request,JwtAuthenticationToken token){
        access.requireSuperAdmin(token);
        byte[] index=MtcDeviceInventory.documentIndex(request,crypto);
        requireLabDatabase();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(find(MtcDeviceInventory.filter("",request.page()),index));
    }
    private MtcDeviceInventory.Page find(MtcDeviceInventory.Filter f,byte[] documentIndex){
        return MtcDeviceInventory.page(jdbc.query("""
            SELECT r.last_run_id,r.status,r.created_at,r.updated_at,a.document_cipher,a.document_key_version,
                   CASE WHEN a.registration_run_id=r.last_run_id AND a.status='LAB_SYNTHETIC_IDENTITY_BOUND'
                        THEN 'SYNTHETIC_BOUND' ELSE 'NOT_ACCREDITED' END accreditation,
                   (SELECT count(*) FROM wallet_provider.wp_lab_android_issuance x
                     WHERE x.installation_key_sha256=r.key_sha256 AND x.registration_run_id=r.last_run_id
                       AND x.consumed_at IS NOT NULL) consumed
            FROM wallet_provider.wp_lab_android_registration r
            LEFT JOIN wallet_provider.wp_lab_android_accreditation a ON a.key_sha256=r.key_sha256
            WHERE (?::bytea IS NULL OR a.document_hmac=?) AND (?='' OR r.last_run_id=?) AND r.evidence='SYNTHETIC_LAB_ONLY'
            ORDER BY r.updated_at DESC,r.last_run_id LIMIT 51 OFFSET ?
            """,(rs,n)->new MtcDeviceInventory.Device(rs.getString("last_run_id"),"ANDROID_LAB","ANDROID",
                "pe.gob.mtc.bdigital.lab","LAB_REGISTERED","SYNTHETIC_LAB_ONLY",rs.getString("accreditation"),crypto.maskedDni(rs.getBytes("document_cipher"),rs.getInt("document_key_version")),0,
                rs.getLong("consumed"),rs.getObject("created_at",OffsetDateTime.class),rs.getObject("updated_at",OffsetDateTime.class)),
            documentIndex,documentIndex,f.q(),f.q(),f.offset()));
    }
    private void requireLabDatabase() {
        if(!Boolean.TRUE.equals(jdbc.queryForObject("SELECT current_database()='mtclab_provider_db' AND current_user='mtclab_provider'",Boolean.class)))
            throw MtcOperatorAccess.forbidden();
    }
    public record IssuanceEvent(String runId,String format,OffsetDateTime createdAt,
                                OffsetDateTime authorizedAt,OffsetDateTime consumedAt) {}
    public record History(List<IssuanceEvent> items,boolean hasMore) {}

    /** Returns only issuance events belonging to the key registered in this exact current run.
     * Never returns key hashes, proofs, nonces, tokens, or credential material. */
    @GetMapping("/history")
    @Transactional(readOnly=true)
    public History history(@RequestParam String runId, JwtAuthenticationToken token) {
        access.require(token);
        if(runId==null || !runId.matches("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"INVALID_LAB_RUN");
        requireLabDatabase();
        var rows=jdbc.query("""
            SELECT x.registration_run_id,x.scope,x.created_at,x.authorized_at,x.consumed_at
              FROM wallet_provider.wp_lab_android_registration r
              JOIN wallet_provider.wp_lab_android_issuance x ON x.installation_key_sha256=r.key_sha256
             WHERE r.last_run_id=? AND r.evidence='SYNTHETIC_LAB_ONLY'
               AND x.scope IN ('mtc-lab-rc87-sdjwt-scope','mtc-lab-rc87-mdoc-scope')
             ORDER BY x.created_at DESC,x.registration_run_id,x.scope LIMIT 101
            """,(rs,n)->new IssuanceEvent(rs.getString("registration_run_id"),
                "mtc-lab-rc87-sdjwt-scope".equals(rs.getString("scope"))?"SD-JWT":"mDOC",
                rs.getObject("created_at",OffsetDateTime.class),rs.getObject("authorized_at",OffsetDateTime.class),
                rs.getObject("consumed_at",OffsetDateTime.class)),runId);
        return new History(List.copyOf(rows.subList(0,Math.min(rows.size(),100))),rows.size()>100);
    }
}
