package pe.gob.mtc.walletprovider.identity;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import java.time.Instant;
import java.util.UUID;

/** Only the existing allowlisted Certify Cognito M2M principal can call this route. */
@RestController
@org.springframework.context.annotation.Conditional(pe.gob.mtc.walletprovider.deployment.MtcInstitutionalReleaseCondition.class)
@ConditionalOnProperty(name="MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED",havingValue="true")
@RequestMapping("/api/v1/internal/identity/certify")
public class Rc121InstitutionalIssuanceController {
    private final InstitutionalIssuanceConsumption consumption;
    public Rc121InstitutionalIssuanceController(JdbcTemplate jdbc,HolderIdentityCrypto crypto,
            @Value("${MTC_RC121_INSTITUTIONAL_APP_ID:}") String appId,
            @Value("${WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED:false}") boolean lifecycle){
        if(!lifecycle)throw new IllegalStateException("RC121 requires credential lifecycle");
        consumption=new InstitutionalIssuanceConsumption(jdbc,crypto,appId);
    }
    public record Request(@NotBlank @Pattern(regexp="[A-Za-z0-9_-]{43}") String credentialKeyThumbprint,
            @NotBlank @Size(max=1024) String issuerNonce,@NotBlank @Pattern(regexp="[0-9]{8}") String dni,
            @NotNull UUID grantId,@NotBlank @Pattern(regexp="[0-9a-f]{64}") String contextDigest,@NotNull Instant expiresAt,
            @NotBlank @Pattern(regexp="[0-9a-f-]{36}") String expectedInstallationId,
            @NotBlank @Pattern(regexp="[0-9a-f]{64}") String tokenSha256){
        @Override public String toString(){return "Request[redacted]";}
    }
    @Transactional
    @PostMapping("/consume-institutional-sdjwt")
    public ResponseEntity<Void> consume(@Valid @RequestBody Request r){
        try{
            String installation=consumption.consume(r.credentialKeyThumbprint(),r.issuerNonce(),r.dni(),r.grantId(),r.contextDigest(),r.expiresAt(),r.expectedInstallationId(),r.tokenSha256());
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).header("X-MTC-Issuance-Installation",installation).build();
        }catch(RuntimeException ex){throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Institutional issuance denied");}
    }
}
