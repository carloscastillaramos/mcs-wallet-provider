package pe.gob.mtc.walletprovider.sync;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import java.util.Map;

@Component
@ConditionalOnProperty(name="WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED",havingValue="true")
public class CertifyRevocationWorker {
    private static final org.slf4j.Logger LOG=org.slf4j.LoggerFactory.getLogger(CertifyRevocationWorker.class);
    private final CertifyRevocationOutbox outbox;
    private final CertifyStatusTransport transport;
    public CertifyRevocationWorker(CertifyRevocationOutbox outbox,
       @Value("${WALLET_CERTIFY_REVOCATION_TOKEN_URL:}") String token,
       @Value("${WALLET_CERTIFY_REVOCATION_URL:}") String endpoint,
       @Value("${WALLET_CERTIFY_REVOCATION_CLIENT_ID:}") String client,
       @Value("${WALLET_CERTIFY_REVOCATION_CLIENT_SECRET:}") String secret){
        this.outbox=outbox;this.transport=new CertifyStatusTransport(token,endpoint,client,secret);
    }
    @Scheduled(fixedDelayString="${WALLET_CERTIFY_REVOCATION_INTERVAL_MS:5000}")
    public void deliver(){
        for(var work:outbox.claim()){
            if(transport.invoke(Map.of("installationId",work.installationId()),null)) outbox.complete(work);
            else {outbox.retry(work);LOG.warn("CERTIFY_REVOCATION_RETRY attempt={}",work.attempts());}
        }
    }
}
