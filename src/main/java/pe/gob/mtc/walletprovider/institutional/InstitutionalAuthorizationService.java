package pe.gob.mtc.walletprovider.institutional;

import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Consulta interna de autorización institucional (no controlador HTTP).
 * PRECONDICION: el servicio que invoque este método YA debe haber autenticado
 * al solicitante, validado posesión de la clave enrolada y ligado la solicitud
 * a installationId. Un ID o un entityCode enviados por el móvil no son prueba.
 *
 * Rechazo implícito para vínculos no creados, vencidos, revocados o sin identidad.
 * No crea vínculos ni realiza acreditación biométrica; esas operaciones son fases
 * posteriores y deben ser transaccionales con evidencia MiMoto/RENIEC confiable.
 */
@Service
public class InstitutionalAuthorizationService {
    private static final String AUTHORIZATION_ROWS = """
              FROM wallet_provider.wp_installation i
              JOIN wallet_provider.wp_installation_holder ih
                ON ih.installation_id = i.id
              JOIN wallet_provider.wp_holder h
                ON h.id = ih.holder_id
              JOIN wallet_provider.wp_identity_session ids
                ON ids.id = ih.identity_session_id
               AND ids.installation_id = i.id
              JOIN wallet_provider.wp_verifier_installation vi
                ON vi.installation_id = i.id
              JOIN wallet_provider.wp_verifier_grant g
                ON g.id = vi.grant_id
               AND g.holder_id = h.id
               AND g.document_type = h.document_type
               AND g.dni_hmac = h.dni_hmac
              JOIN wallet_provider.wp_entity e
                ON e.id = g.entity_id
             WHERE i.id = ?
               AND i.status = 'ACTIVE'
               AND ih.status = 'ACTIVE'
               AND ids.status = 'COMPLETED' AND ids.consumed_at IS NOT NULL
               AND e.status = 'ACTIVE'
               AND g.profile = 'VERIFICADOR' AND g.status = 'ACTIVE'
               AND g.valid_from <= CURRENT_TIMESTAMP
               AND (g.valid_until IS NULL OR g.valid_until > CURRENT_TIMESTAMP)
               AND vi.status = 'ACTIVE'
        """;
    private static final String SQL = "SELECT EXISTS (SELECT 1 " + AUTHORIZATION_ROWS + " AND e.code = ?)";
    private static final String EPOCH_SQL = """
        SELECT concat_ws(':', i.auth_generation, ih.auth_generation, h.auth_generation,
            ids.auth_generation, vi.auth_generation, g.auth_generation, e.auth_generation)
        """ + AUTHORIZATION_ROWS + " AND e.code = ?";

    private final JdbcTemplate jdbc;

    public InstitutionalAuthorizationService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(readOnly = true)
    public Decision checkVerifiedInstallation(String installationId, String entityCode) {
        if (installationId == null || installationId.isBlank() ||
            entityCode == null || entityCode.isBlank()) {
            return Decision.DENY;
        }
        try {
            Boolean allowed = jdbc.queryForObject(SQL, Boolean.class, installationId, entityCode);
            return Boolean.TRUE.equals(allowed) ? Decision.ALLOW : Decision.DENY;
        } catch (DataAccessException ex) {
            // No cache positiva ni fallback a ALLOW. El consumidor debe tratar
            // indisponibilidad de Provider como rechazo de operación.
            throw new IllegalStateException("Institutional authorization unavailable", ex);
        }
    }

    /** Same eligibility predicate and generation vector in one PostgreSQL statement/snapshot. */
    @Transactional(readOnly = true)
    public String checkVerifiedInstallationEpoch(String installationId, String entityCode) {
        if (installationId == null || installationId.isBlank() || entityCode == null || entityCode.isBlank()) return null;
        try {
            var rows = jdbc.query(EPOCH_SQL, (rs, n) -> rs.getString(1), installationId, entityCode);
            if (rows.size() != 1) return null;
            String epoch = rows.getFirst();
            return epoch != null && epoch.matches("[1-9][0-9]{0,18}(:[1-9][0-9]{0,18}){6}") ? epoch : null;
        } catch (DataAccessException ex) {
            throw new IllegalStateException("Institutional authorization unavailable", ex);
        }
    }

    /** Same authorization predicate; never enumerate the global entity directory. */
    @Transactional(readOnly = true)
    public java.util.List<String> authorizedEntityCodes(String installationId) {
        if (installationId == null || installationId.isBlank()) return java.util.List.of();
        try {
            var rows = jdbc.query("SELECT DISTINCT e.code " + AUTHORIZATION_ROWS +
                " ORDER BY e.code LIMIT 65", (rs, n) -> rs.getString(1), installationId);
            if (rows.size() > 64 || rows.stream().anyMatch(code -> code == null ||
                !code.matches("[A-Za-z0-9_-]{2,32}")))
                throw new IllegalStateException("Institutional authorization unavailable");
            return java.util.List.copyOf(rows);
        } catch (DataAccessException ex) {
            throw new IllegalStateException("Institutional authorization unavailable", ex);
        }
    }

    public enum Decision { ALLOW, DENY }
}
