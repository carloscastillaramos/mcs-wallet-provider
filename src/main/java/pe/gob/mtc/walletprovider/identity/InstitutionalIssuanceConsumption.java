package pe.gob.mtc.walletprovider.identity;

import org.springframework.jdbc.core.JdbcTemplate;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

/** RC118/121 backend contract. RC121 endpoint executes the atomic SQL statement in a managed transaction.
 * Certify is responsible for checking the grant signature, selected profile and proof first.
 * Provider never accepts a mobile installation ID and compares the accredited DNI HMAC.
 */
public class InstitutionalIssuanceConsumption {
    private final JdbcTemplate jdbc;
    private final HolderIdentityCrypto crypto;
    private final String institutionalAppIdentifier;
    public InstitutionalIssuanceConsumption(JdbcTemplate jdbc, HolderIdentityCrypto crypto, String institutionalAppIdentifier) {
        this.jdbc=Objects.requireNonNull(jdbc); this.crypto=Objects.requireNonNull(crypto);
        if(institutionalAppIdentifier==null || institutionalAppIdentifier.isBlank()
                || !institutionalAppIdentifier.equals(institutionalAppIdentifier.strip())
                || institutionalAppIdentifier.toLowerCase(java.util.Locale.ROOT).contains("lab")) throw denied();
        this.institutionalAppIdentifier=institutionalAppIdentifier;
    }
    public String consume(String thumbprint, String nonce, String dni, UUID grantId, String contextDigest, Instant expiresAt,String expectedInstallation,String tokenSha256) {
        Instant now=Instant.now();
        if (thumbprint==null || !thumbprint.matches("[A-Za-z0-9_-]{43}") || nonce==null || nonce.isBlank() || nonce.length()>1024
                || grantId==null || grantId.version()!=4 || grantId.variant()!=2 || contextDigest==null || !contextDigest.matches("[0-9a-f]{64}")
                || expectedInstallation==null||!expectedInstallation.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                ||tokenSha256==null||!tokenSha256.matches("[0-9a-f]{64}")
                || expiresAt==null || !expiresAt.isAfter(now) || expiresAt.isAfter(now.plusSeconds(300))) throw denied();
        try { HolderIdentityCrypto.validateDni(dni); } catch(IllegalArgumentException e){ throw denied(); }
        byte[] nonceHash;
        try { nonceHash=MessageDigest.getInstance("SHA-256").digest(nonce.getBytes(StandardCharsets.UTF_8)); }
        catch(Exception e){throw denied();}
        // Locks on enrollment/holder/binding and installation; conflict on grant OR binding denies replay.
        var result=jdbc.queryForList("""
            WITH eligible AS (
                SELECT b.id AS binding_id, i.id AS installation_id, b.issuer_nonce_sha256
                FROM wallet_provider.wp_credential_key_binding b
                JOIN wallet_provider.wp_installation i ON i.id=b.installation_id AND i.status='ACTIVE'
                JOIN wallet_provider.wp_installation_holder ih ON ih.installation_id=i.id AND ih.status='ACTIVE'
                JOIN wallet_provider.wp_holder h ON h.id=ih.holder_id AND h.document_type='DNI'
                JOIN wallet_provider.wp_identity_session s ON s.id=ih.identity_session_id AND s.installation_id=i.id
                    AND s.status='COMPLETED' AND s.purpose='HOLDER_ENROLLMENT'
                    AND s.consumed_at IS NOT NULL AND s.evidence_digest IS NOT NULL
                WHERE i.platform='ANDROID' AND i.assurance IN ('ANDROID_TEE','ANDROID_STRONGBOX') AND i.id=? AND b.credential_key_thumbprint=? AND b.issuer_nonce_sha256=?
                    AND b.expires_at>CURRENT_TIMESTAMP AND h.dni_hmac=? AND h.key_version=?
                    AND (s.requested_dni_hmac IS NULL OR s.requested_dni_hmac=h.dni_hmac)
                    AND i.app_identifier=?
                    AND CAST(? AS timestamptz)>CURRENT_TIMESTAMP
                FOR UPDATE OF i, ih, h, s, b
            )
            INSERT INTO wallet_provider.wp_institutional_issuance_consumption
                (grant_id, binding_id, installation_id, issuer_nonce_sha256, context_sha256, grant_expires_at, authorization_token_sha256)
            SELECT ?, binding_id, installation_id, issuer_nonce_sha256, ?, CAST(? AS timestamptz), ? FROM eligible
            ON CONFLICT DO NOTHING RETURNING installation_id
            """, String.class,expectedInstallation,thumbprint,nonceHash,crypto.indexDni(dni),crypto.keyVersion(),institutionalAppIdentifier,
            java.time.OffsetDateTime.ofInstant(expiresAt,java.time.ZoneOffset.UTC),grantId,HexFormat.of().parseHex(contextDigest),
            java.time.OffsetDateTime.ofInstant(expiresAt,java.time.ZoneOffset.UTC),HexFormat.of().parseHex(tokenSha256));
        if(result.size()!=1 || result.getFirst()==null || !result.getFirst().matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))throw denied();
        return result.getFirst();
    }
    private static SecurityException denied(){return new SecurityException("Institutional issuance denied");}
}
