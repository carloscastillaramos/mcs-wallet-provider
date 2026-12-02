package pe.gob.mtc.walletprovider.lab;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LabCredentialBindingTest {
    private static final String NONCE="rc93Nonce01234567890";
    private static final Instant NOW=Instant.parse("2026-11-28T12:00:00Z");
    private static final String RUN=UUID.randomUUID().toString();
    private static final String AUD="https://localhost:18443/disabled/catalog";
    private KeyPair key()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    private ECKey jwk(KeyPair key){return new ECKey.Builder(Curve.P_256,(ECPublicKey)key.getPublic()).build();}
    private String jwt(KeyPair key,String nonce,Instant now)throws Exception{
        var h=new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("openid4vci-proof+jwt")).jwk(jwk(key)).build();
        var claims=new JWTClaimsSet.Builder().issuer("mtc-lab-catalog-disabled").audience(AUD).claim("nonce",nonce).issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(90))).build();
        var jwt=new SignedJWT(h,claims);jwt.sign(new ECDSASigner((ECPrivateKey)key.getPrivate()));return jwt.serialize();
    }
    private Map<String,String> body(LabEnrollmentStore.Challenge c,KeyPair installation,String proof,String run)throws Exception{
        String hash=Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(proof.getBytes(StandardCharsets.US_ASCII)));
        var sign=Signature.getInstance("SHA256withECDSA");sign.initSign(installation.getPrivate());sign.update(("mtc-lab-bind:v1:"+c.challengeId()+":"+c.nonce()+":"+run+":"+hash).getBytes(StandardCharsets.UTF_8));
        return new HashMap<>(Map.of("runId",run,"challengeId",c.challengeId(),"credentialProof",proof,"publicKeySpki",Base64.getEncoder().encodeToString(installation.getPublic().getEncoded()),"proofSignature",Base64.getUrlEncoder().withoutPadding().encodeToString(sign.sign())));
    }
    @Test void bothSignaturesAndThumbprintAndReplay()throws Exception{
        var binding=new LabCredentialBinding(Clock.fixed(NOW,ZoneOffset.UTC));var installation=key();var credential=key();var c=binding.challenge(RUN,NONCE);
        var body=body(c,installation,jwt(credential,NONCE,NOW),RUN);var result=binding.verify(body);assertNotNull(result);
        assertEquals(jwk(credential).computeThumbprint().toString(),result.thumbprint());
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(installation.getPublic().getEncoded())),result.installationHash());
        assertNull(binding.verify(body));
    }
    @Test void substitutedProofOrInstallationRejected()throws Exception{
        var binding=new LabCredentialBinding(Clock.fixed(NOW,ZoneOffset.UTC));var installation=key();var credential=key();
        var body=body(binding.challenge(RUN,NONCE),installation,jwt(credential,NONCE,NOW),RUN);body.put("credentialProof",jwt(key(),NONCE,NOW));assertNull(binding.verify(body));
        body=body(binding.challenge(RUN,NONCE),installation,jwt(credential,NONCE,NOW),RUN);body.put("publicKeySpki",Base64.getEncoder().encodeToString(key().getPublic().getEncoded()));assertNull(binding.verify(body));
    }
    @Test void nonceAndCredentialSignatureRejectedEvenWithValidInstallationSignature()throws Exception{
        var binding=new LabCredentialBinding(Clock.fixed(NOW,ZoneOffset.UTC));var installation=key();var credential=key();
        assertNull(binding.verify(body(binding.challenge(RUN,NONCE),installation,jwt(credential,"differentNonce",NOW),RUN)));
        String valid=jwt(credential,NONCE,NOW);String[] p=valid.split("\\.");byte[] sig=Base64.getUrlDecoder().decode(p[2]);sig[0]^=1;String invalid=p[0]+"."+p[1]+"."+Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        assertNull(binding.verify(body(binding.challenge(RUN,NONCE),installation,invalid,RUN)));
    }
    @Test void runAndExpiryRejected()throws Exception{
        var clock=new Clock(){Instant now=NOW;public ZoneId getZone(){return ZoneOffset.UTC;}public Clock withZone(ZoneId z){return this;}public Instant instant(){return now;}};
        var binding=new LabCredentialBinding(clock);var installation=key();var credential=key();var c=binding.challenge(RUN,NONCE);
        assertNull(binding.verify(body(c,installation,jwt(credential,NONCE,NOW),UUID.randomUUID().toString())));
        c=binding.challenge(RUN,NONCE);clock.now=NOW.plusSeconds(61);assertNull(binding.verify(body(c,installation,jwt(credential,NONCE,clock.now),RUN)));
    }
    @Test void persistenceRequiresCurrentAccreditedInstallationAndOneRow()throws Exception{
        var env=new MockEnvironment();env.setActiveProfiles("local","mtc-lab-v076");env.setProperty("MTC_LAB_LOCAL_ONLY","true");env.setProperty("server.address","127.0.0.1");env.setProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db");env.setProperty("spring.datasource.username","mtclab_provider");
        JdbcTemplate jdbc=mock(JdbcTemplate.class);var controller=new LabEnrollmentController(env,jdbc,LabEnrollmentControllerTest.crypto());var installation=key();var credential=key();
        when(jdbc.update(contains("wp_lab_android_credential_binding"),anyString(),anyString(),anyString(),anyString(),eq(RUN))).thenReturn(0,1);
        for(int expected:new int[]{403,200}){
            var c=(LabEnrollmentStore.Challenge)controller.bindingChallenge(Map.of("runId",RUN,"issuerNonce",NONCE)).getBody();assertNotNull(c);
            var data=body(c,installation,jwt(credential,NONCE,Instant.now()),RUN);assertEquals(expected,controller.bindingConfirm(data).getStatusCode().value());assertEquals(403,controller.bindingConfirm(data).getStatusCode().value());
        }
        verify(jdbc,times(2)).update(contains("wp_lab_android_credential_binding"),anyString(),anyString(),anyString(),anyString(),eq(RUN));
    }
}
