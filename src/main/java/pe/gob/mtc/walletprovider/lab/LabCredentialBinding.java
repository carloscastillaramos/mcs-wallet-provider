package pe.gob.mtc.walletprovider.lab;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

/** Diagnostic association only. Neither hardware attestation nor authorization. */
final class LabCredentialBinding {
    record Result(String installationHash,String thumbprint,String nonceHash,String proofHash) {}
    private record Context(String run,String issuerNonce,Instant expiry) {}
    private final Clock clock;
    private final LabEnrollmentStore store;
    private final Map<String,Context> contexts=new HashMap<>();
    LabCredentialBinding(Clock clock){this.clock=clock;this.store=new LabEnrollmentStore(clock,"mtc-lab-bind:v1:");}
    static boolean validNonce(String n){return n!=null && n.matches("[A-Za-z0-9._~-]{8,512}");}
    synchronized LabEnrollmentStore.Challenge challenge(String run,String nonce){
        if(!LabEnrollmentStore.validId(run)||!validNonce(nonce))throw new IllegalArgumentException();
        contexts.values().removeIf(c->!c.expiry().isAfter(clock.instant()));
        var challenge=store.challenge(run);
        Instant expiry=clock.instant().plusSeconds(60);
        contexts.put(challenge.challengeId(),new Context(run,nonce,expiry));
        return new LabEnrollmentStore.Challenge(challenge.challengeId(),challenge.nonce(),expiry);
    }
    private static byte[] digest(String s)throws Exception{return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII));}
    synchronized Result verify(Map<String,String> body){
        if(body==null||!body.keySet().equals(Set.of("runId","challengeId","publicKeySpki","proofSignature","credentialProof"))||body.values().stream().anyMatch(Objects::isNull))return null;
        String id=body.get("challengeId"),run=body.get("runId"),proof=body.get("credentialProof");
        if(!LabEnrollmentStore.validId(id)||!LabEnrollmentStore.validId(run)||proof.length()>16384||!proof.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"))return null;
        Context context=contexts.remove(id);
        if(context==null||!context.run().equals(run)||!context.expiry().isAfter(clock.instant()))return null;
        try{
            byte[] hash=digest(proof);
            String installation=store.verify(id,run,body.get("publicKeySpki"),body.get("proofSignature"),":"+Base64.getUrlEncoder().withoutPadding().encodeToString(hash));
            if(installation==null)return null;
            var jwt=SignedJWT.parse(proof);var header=jwt.getHeader();var claims=jwt.getJWTClaimsSet();
            if(!JWSAlgorithm.ES256.equals(header.getAlgorithm())||header.getType()==null||!"openid4vci-proof+jwt".equals(header.getType().toString())||
                !header.toJSONObject().keySet().equals(Set.of("alg","typ","jwk"))||!(header.getJWK() instanceof ECKey ec)||ec.isPrivate()||!Curve.P_256.equals(ec.getCurve())||!jwt.verify(new ECDSAVerifier(ec.toECPublicKey())))return null;
            Instant now=clock.instant();
            if(!claims.getClaims().keySet().equals(Set.of("iss","aud","nonce","iat","exp"))||!"mtc-lab-catalog-disabled".equals(claims.getIssuer())||!List.of("https://localhost:18443/disabled/catalog").equals(claims.getAudience())||!context.issuerNonce().equals(claims.getStringClaim("nonce"))||claims.getIssueTime()==null||claims.getExpirationTime()==null)return null;
            Instant issued=claims.getIssueTime().toInstant(),expires=claims.getExpirationTime().toInstant();
            if(issued.isBefore(now.minusSeconds(120))||issued.isAfter(now.plusSeconds(30))||!expires.isAfter(now)||expires.isAfter(issued.plusSeconds(18000)))return null;
            // RFC 7638, computed from the verified public key, never caller-supplied.
            return new Result(installation,ec.computeThumbprint().toString(),HexFormat.of().formatHex(digest(context.issuerNonce())),HexFormat.of().formatHex(hash));
        }catch(Exception e){return null;}
    }
}
