package pe.gob.mtc.walletprovider.institutional;

import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import pe.gob.mtc.walletprovider.identity.HolderIdentityCrypto;
import org.springframework.http.ResponseEntity;
import org.springframework.http.CacheControl;

/** Read-only MTC inventory. Returns only masked DNI; never projects full DNI, keys, holder IDs or token material. */
@RestController
@RequestMapping("/api/v1/mtc/portal/installations")
@ConditionalOnProperty(prefix="wallet-provider.portal",name="enabled",havingValue="true")
public class MtcDeviceInventory {
    private final MtcOperatorAccess access;
    private final JdbcTemplate jdbc;
    private final HolderIdentityCrypto crypto;
    public MtcDeviceInventory(MtcOperatorAccess access, JdbcTemplate jdbc,HolderIdentityCrypto crypto) {this.access=access;this.jdbc=jdbc;this.crypto=crypto;}

    public record Device(String id,String kind,String platform,String application,String status,
                         String assurance,String accreditation,String maskedDocument,long activeVerifierLinks,
                         Long consumedLabAuthorizations,OffsetDateTime createdAt,OffsetDateTime updatedAt) {}
    public record Page(List<Device> items,boolean hasMore) {}
    public record Filter(String q,int page,int offset) {}
    public record DocumentQuery(String dni,int page) {
        @Override public String toString(){return "DocumentQuery[REDACTED]";}
    }
    public static byte[] documentIndex(DocumentQuery request,HolderIdentityCrypto crypto){
        if(request==null || request.dni()==null || !request.dni().matches("[0-9]{8}"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"INVALID_DOCUMENT_FILTER");
        filter("",request.page());
        return crypto.indexDni(request.dni());
    }

    public static Filter filter(String q,int page) {
        q=q==null?"":q.trim();
        if(page<0 || page>200 || !q.matches("[A-Za-z0-9_.-]{0,64}"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"INVALID_INVENTORY_FILTER");
        return new Filter(q,page,page*50);
    }
    public static Page page(List<Device> rows) {
        return new Page(List.copyOf(rows.subList(0,Math.min(rows.size(),50))),rows.size()>50);
    }
    @GetMapping
    @Transactional(readOnly=true)
    public Page list(@RequestParam(defaultValue="") String q,@RequestParam(defaultValue="0") int page,
                     JwtAuthenticationToken token) {
        access.require(token);
        return find(filter(q,page),null);
    }
    @PostMapping("/search-document")
    @Transactional(readOnly=true)
    public ResponseEntity<Page> searchDocument(@RequestBody DocumentQuery request,JwtAuthenticationToken token){
        access.requireSuperAdmin(token);
        byte[] index=documentIndex(request,crypto);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(find(filter("",request.page()),index));
    }
    private Page find(Filter f,byte[] documentIndex){
        return page(jdbc.query("""
            SELECT i.id, i.platform, i.app_identifier, i.status, i.assurance, i.created_at, i.updated_at,
                   holder.dni_cipher, holder.key_version,
                   CASE WHEN h.status='ACTIVE' AND s.status='COMPLETED' AND i.status='ACTIVE' THEN 'ACTIVE'
                        WHEN h.installation_id IS NOT NULL THEN 'BLOCKED' ELSE 'NOT_ACCREDITED' END accreditation,
                   (SELECT count(*) FROM wallet_provider.wp_verifier_installation vi
                    JOIN wallet_provider.wp_verifier_grant g ON g.id=vi.grant_id
                    JOIN wallet_provider.wp_entity e ON e.id=g.entity_id
                    WHERE vi.installation_id=i.id AND vi.status='ACTIVE' AND g.status='ACTIVE'
                      AND e.status='ACTIVE' AND g.holder_id=h.holder_id AND h.status='ACTIVE'
                      AND s.status='COMPLETED' AND i.status='ACTIVE' AND g.valid_from<=CURRENT_TIMESTAMP
                      AND (g.valid_until IS NULL OR g.valid_until>CURRENT_TIMESTAMP)) active_links
            FROM wallet_provider.wp_installation i
            LEFT JOIN wallet_provider.wp_installation_holder h ON h.installation_id=i.id
            LEFT JOIN wallet_provider.wp_holder holder ON holder.id=h.holder_id AND holder.document_type='DNI'
            LEFT JOIN wallet_provider.wp_identity_session s ON s.id=h.identity_session_id AND s.installation_id=i.id
            WHERE (?::bytea IS NULL OR (holder.dni_hmac=? AND i.assurance<>'LAB_FIXTURE' AND i.app_identifier NOT LIKE 'mtc.lab.%'))
              AND (?='' OR i.id=? OR i.app_identifier=? OR EXISTS (
                SELECT 1 FROM wallet_provider.wp_verifier_installation vi
                JOIN wallet_provider.wp_verifier_grant g ON g.id=vi.grant_id
                WHERE vi.installation_id=i.id AND g.institutional_code=?))
            ORDER BY i.updated_at DESC,i.id LIMIT 51 OFFSET ?
            """,(rs,n)->new Device(rs.getString("id"),
                ("LAB_FIXTURE".equals(rs.getString("assurance")) || rs.getString("app_identifier").startsWith("mtc.lab."))?"LAB_FIXTURE":"INSTITUTIONAL",
                rs.getString("platform"),rs.getString("app_identifier"),rs.getString("status"),rs.getString("assurance"),
                rs.getString("accreditation"),
                ("LAB_FIXTURE".equals(rs.getString("assurance")) || rs.getString("app_identifier").startsWith("mtc.lab."))?null:crypto.maskedDni(rs.getBytes("dni_cipher"),rs.getInt("key_version")),
                rs.getLong("active_links"),null,
                rs.getObject("created_at",OffsetDateTime.class),rs.getObject("updated_at",OffsetDateTime.class)),
            documentIndex,documentIndex,f.q(),f.q(),f.q(),f.q(),f.offset()));
    }
}
