package pe.gob.mtc.walletprovider.sync;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import java.util.List;
import java.util.UUID;

@Repository
public class CertifyRevocationOutbox {
    private final JdbcTemplate jdbc;
    public CertifyRevocationOutbox(JdbcTemplate jdbc){this.jdbc=jdbc;}
    public record Work(String installationId, UUID lease, int attempts) {}
    // One atomic statement, short lease; no transaction or row lock across HTTP.
    public List<Work> claim(){
        UUID lease=UUID.randomUUID();
        return jdbc.query("""
            WITH chosen AS (SELECT installation_id FROM wallet_provider.wp_certify_revocation_outbox
              WHERE delivered_at IS NULL AND available_at<=CURRENT_TIMESTAMP
                AND (leased_until IS NULL OR leased_until<=CURRENT_TIMESTAMP)
              ORDER BY created_at,installation_id LIMIT 1 FOR UPDATE SKIP LOCKED)
            UPDATE wallet_provider.wp_certify_revocation_outbox o
              SET lease_id=?,leased_until=CURRENT_TIMESTAMP+INTERVAL '60 seconds',attempts=LEAST(attempts,2147483646)+1
              FROM chosen WHERE o.installation_id=chosen.installation_id
              RETURNING o.installation_id,o.lease_id,o.attempts
            """,(rs,i)->new Work(rs.getString(1),rs.getObject(2,UUID.class),rs.getInt(3)),lease);
    }
    public void complete(Work w){
        jdbc.update("UPDATE wallet_provider.wp_certify_revocation_outbox SET delivered_at=CURRENT_TIMESTAMP,lease_id=NULL,leased_until=NULL WHERE installation_id=? AND lease_id=? AND delivered_at IS NULL",w.installationId(),w.lease());
    }
    public void retry(Work w){
        long delay=Math.min(900,5L << Math.min(8,w.attempts()));
        jdbc.update("UPDATE wallet_provider.wp_certify_revocation_outbox SET available_at=CURRENT_TIMESTAMP+?*INTERVAL '1 second',lease_id=NULL,leased_until=NULL WHERE installation_id=? AND lease_id=? AND delivered_at IS NULL",delay,w.installationId(),w.lease());
    }
}
