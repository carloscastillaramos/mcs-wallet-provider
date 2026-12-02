package pe.gob.mtc.walletprovider.institutional;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import pe.gob.mtc.walletprovider.config.ProviderProperties;
import pe.gob.mtc.walletprovider.security.AttestationSigner;
import java.time.Instant;
import java.util.*;

/** Recheck only: no new grant, no credential data, no permit consumption. */
@RestController
@RequestMapping("/api/v1/internal/verifier")
@ConditionalOnProperty(name="mtc.verifier.recheck.enabled", havingValue="true")
public class MtcVerifierRecheckController {
    private final InstitutionalAuthorizationService authorizations;
    private final AttestationSigner signer;
    private final String issuer;
    public MtcVerifierRecheckController(InstitutionalAuthorizationService authorizations, AttestationSigner signer, ProviderProperties props) {
        this.authorizations=authorizations; this.signer=signer; this.issuer=signer.verifierPermitIssuer();
    }
    public record RecheckRequest(String permit, String operationHash) {}
    @PostMapping("/recheck")
    public ResponseEntity<Map<String,String>> recheck(@RequestBody RecheckRequest req) {
        String subject, entity, epoch; Instant exp;
        try {
            if(req==null || req.permit()==null || req.permit().length()>8192 || req.operationHash()==null || !req.operationHash().matches("[a-f0-9]{64}")) throw denied();
            var jwt=SignedJWT.parse(req.permit());
            var keys=JWKSet.parse(signer.jwks()).getKeys();
            if(keys.size()!=1) throw denied();
            var key=keys.getFirst();
            if(!Objects.equals(key.getKeyID(),jwt.getHeader().getKeyID())) throw denied();
            boolean valid=key instanceof RSAKey rsa && JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm()) && jwt.verify(new RSASSAVerifier(rsa.toRSAPublicKey()))
                || key instanceof ECKey ec && JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm()) && jwt.verify(new ECDSAVerifier(ec.toECPublicKey()));
            if(!valid) throw denied();
            var c=jwt.getJWTClaimsSet(); var now=Instant.now();
            var iat=c.getIssueTime().toInstant(); exp=c.getExpirationTime().toInstant();
            subject=c.getSubject(); entity=c.getStringClaim("entity"); epoch=c.getStringClaim("auth_epoch");
            if(epoch==null || !epoch.matches("[1-9][0-9]{0,18}(:[1-9][0-9]{0,18}){6}")) throw denied();
            if(!issuer.equals(c.getIssuer()) || !List.of("mtc-inji-verify").equals(c.getAudience()) || !"MTC_VERIFIER_PERMIT".equals(c.getStringClaim("purpose"))
                || !req.operationHash().equals(c.getStringClaim("op_hash")) || !UUID.fromString(subject).toString().equals(subject)
                || !UUID.fromString(c.getJWTID()).toString().equals(c.getJWTID()) || entity==null || !entity.matches("[A-Za-z0-9_-]{2,32}")
                || iat.isAfter(now) || c.getNotBeforeTime().toInstant().isAfter(now) || !exp.isAfter(now) || !exp.isAfter(iat) || exp.isAfter(iat.plusSeconds(30))) throw denied();
        } catch(Exception ex) { throw denied(); }
        if(!epoch.equals(authorizations.checkVerifiedInstallationEpoch(subject,entity)) || !exp.isAfter(Instant.now())) throw denied();
        return ResponseEntity.ok().header("Cache-Control","no-store").body(Map.of("decision","ALLOW"));
    }
    private static ResponseStatusException denied() { return new ResponseStatusException(HttpStatus.FORBIDDEN,"Verifier authorization denied"); }
}
