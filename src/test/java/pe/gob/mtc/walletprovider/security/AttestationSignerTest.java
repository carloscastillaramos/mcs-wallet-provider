package pe.gob.mtc.walletprovider.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.web.server.ResponseStatusException;
import pe.gob.mtc.walletprovider.institutional.InstitutionalAuthorizationService;
import pe.gob.mtc.walletprovider.institutional.MtcVerifierRecheckController;
import static org.mockito.Mockito.*;
import pe.gob.mtc.walletprovider.config.ProviderProperties;
import java.nio.file.Path;
import java.nio.file.Files;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AttestationSignerTest {
    @TempDir Path temp;
    private static final String HOLDER="mtc-local-lab-v070", PERMIT="https://127.0.0.1:18081/mtc-lab-provider";
    private static MockEnvironment labEnv() {
        var env=new MockEnvironment().withProperty("MTC_LAB_VERIFIER_PERMIT_ISSUER",PERMIT)
            .withProperty("MTC_LAB_LOCAL_ONLY","true").withProperty("MTC_LAB_VERIFIER_M2M_ENABLED","true")
            .withProperty("MTC_VERIFIER_M2M_ENABLED","true").withProperty("server.address","127.0.0.1")
            .withProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db")
            .withProperty("spring.datasource.username","mtclab_provider");
        env.setActiveProfiles("local","mtc-lab-v076");return env;
    }
    @Test void rejectsIssuerOverrideOutsideExactLab() {
        assertEquals("https://institution.example",AttestationSigner.resolveVerifierPermitIssuer("https://institution.example",new MockEnvironment()));
        assertEquals(PERMIT,AttestationSigner.resolveVerifierPermitIssuer(HOLDER,labEnv()));
        assertThrows(IllegalStateException.class,()->AttestationSigner.resolveVerifierPermitIssuer("https://institution.example",labEnv()));
        var prod=labEnv();prod.setActiveProfiles("local","mtc-lab-v076","prod");
        assertThrows(IllegalStateException.class,()->AttestationSigner.resolveVerifierPermitIssuer(HOLDER,prod));
        for(var entry:Map.of("MTC_LAB_VERIFIER_PERMIT_ISSUER","http://127.0.0.1:18081/mtc-lab-provider", "MTC_LAB_LOCAL_ONLY","false", "MTC_LAB_VERIFIER_M2M_ENABLED","false", "MTC_VERIFIER_M2M_ENABLED","false", "server.address","0.0.0.0", "spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/other", "spring.datasource.username","other").entrySet()) {
            var env=labEnv().withProperty(entry.getKey(),entry.getValue());
            assertThrows(IllegalStateException.class,()->AttestationSigner.resolveVerifierPermitIssuer(HOLDER,env));
        }
    }
    @Test void emitsTypedWalletAndKeyAttestationsWithoutUniqueWalletSubject() throws Exception {
        KeyPairGenerator rsaGen=KeyPairGenerator.getInstance("RSA");rsaGen.initialize(2048);
        KeyPair signing=rsaGen.generateKeyPair();
        KeyPair root=rsaGen.generateKeyPair();
        Date now=new Date();
        X500Name dn=new X500Name("CN=Test Wallet Provider");
        X500Name rootDn=new X500Name("CN=Test-Only Root CA");
        var rootBuilder=new JcaX509v3CertificateBuilder(rootDn,BigInteger.valueOf(19),
            new Date(now.getTime()-60_000),new Date(now.getTime()+3600_000),rootDn,root.getPublic());
        X509Certificate rootCert=new JcaX509CertificateConverter().getCertificate(rootBuilder.build(
            new JcaContentSignerBuilder("SHA256withRSA").build(root.getPrivate())));
        var builder=new JcaX509v3CertificateBuilder(rootDn,BigInteger.valueOf(17),
            new Date(now.getTime()-60_000),new Date(now.getTime()+3600_000),dn,signing.getPublic());
        X509Certificate cert=new JcaX509CertificateConverter().getCertificate(builder.build(
            new JcaContentSignerBuilder("SHA256withRSA").build(root.getPrivate())));
        KeyStore ks=KeyStore.getInstance("PKCS12");ks.load(null,"temporary-test-pass".toCharArray());
        ks.setKeyEntry("provider-current",signing.getPrivate(),"temporary-test-pass".toCharArray(),new java.security.cert.Certificate[]{cert,rootCert});
        Path path=temp.resolve("test-only.p12");
        try(var out=Files.newOutputStream(path)){ks.store(out,"temporary-test-pass".toCharArray());}
        var settings=new ProviderProperties(new ProviderProperties.Signing(path.toString(),"temporary-test-pass","provider-current",
            "test-kid","https://provider.example.test","https://wallet.example.test"),null,null,null);
        AttestationSigner signer=new AttestationSigner(settings);
        KeyPairGenerator ecGen=KeyPairGenerator.getInstance("EC");ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair deviceKey=ecGen.generateKeyPair();
        SignedJWT wallet=SignedJWT.parse(signer.walletAttestation(deviceKey.getPublic(),300));
        SignedJWT key=SignedJWT.parse(signer.keyAttestation(deviceKey.getPublic(),300,"issuer-nonce"));
        assertEquals("oauth-client-attestation+jwt",wallet.getHeader().getType().getType());
        assertEquals("key-attestation+jwt",key.getHeader().getType().getType());
        assertEquals("https://wallet.example.test",wallet.getJWTClaimsSet().getSubject());
        assertNotNull(wallet.getJWTClaimsSet().getJSONObjectClaim("cnf"));
        assertEquals(1,key.getJWTClaimsSet().getListClaim("attested_keys").size());
        assertEquals("issuer-nonce",key.getJWTClaimsSet().getStringClaim("nonce"));
        assertEquals(1,key.getHeader().getX509CertChain().size(),"x5c must omit trust anchor");
        assertTrue(wallet.verify(new RSASSAVerifier((java.security.interfaces.RSAPublicKey)signing.getPublic())));
        assertTrue(key.verify(new RSASSAVerifier((java.security.interfaces.RSAPublicKey)signing.getPublic())));
        assertEquals(JWSAlgorithm.RS256,key.getHeader().getAlgorithm());
        // Same certificate and existing production issuer when the option is absent.
        assertEquals("https://provider.example.test",SignedJWT.parse(signer.issue("fixture","mtc-inji-verify","MTC_VERIFIER_PERMIT",Map.of(),30)).getJWTClaimsSet().getIssuer());
        var labSettings=new ProviderProperties(new ProviderProperties.Signing(path.toString(),"temporary-test-pass","provider-current","test-kid",HOLDER,"https://wallet.example.test"),null,null,null);
        var labSigner=new AttestationSigner(labSettings,labEnv());
        String subject=UUID.randomUUID().toString(), hash="a".repeat(64), epoch="1:1:1:1:1:1:1", entity="LAB39_TEST";
        var claims=Map.<String,Object>of("op_hash",hash,"entity",entity,"auth_epoch",epoch);
        String raw=labSigner.issue(subject,"mtc-inji-verify","MTC_VERIFIER_PERMIT",claims,30);
        var permit=SignedJWT.parse(raw);
        assertEquals(PERMIT,permit.getJWTClaimsSet().getIssuer());
        assertTrue(permit.verify(new RSASSAVerifier((java.security.interfaces.RSAPublicKey)signing.getPublic())));
        assertEquals(HOLDER,SignedJWT.parse(labSigner.walletAttestation(deviceKey.getPublic(),300)).getJWTClaimsSet().getIssuer());
        assertEquals(HOLDER,SignedJWT.parse(labSigner.keyAttestation(deviceKey.getPublic(),300,"issuer-nonce")).getJWTClaimsSet().getIssuer());
        assertEquals(HOLDER,SignedJWT.parse(labSigner.issue(subject,"urn:mtc:lab:rc96:certify-issuance","SYNTHETIC_LAB_ISSUANCE_ONLY",Map.of(),30)).getJWTClaimsSet().getIssuer());
        var auth=mock(InstitutionalAuthorizationService.class);
        when(auth.checkVerifiedInstallationEpoch(subject,entity)).thenReturn(epoch);
        var controller=new MtcVerifierRecheckController(auth,labSigner,labSettings);
        assertEquals("ALLOW",controller.recheck(new MtcVerifierRecheckController.RecheckRequest(raw,hash)).getBody().get("decision"));
        String wrongIssuer=new AttestationSigner(labSettings).issue(subject,"mtc-inji-verify","MTC_VERIFIER_PERMIT",claims,30);
        assertThrows(ResponseStatusException.class,()->controller.recheck(new MtcVerifierRecheckController.RecheckRequest(wrongIssuer,hash)));
        assertThrows(ResponseStatusException.class,()->controller.recheck(new MtcVerifierRecheckController.RecheckRequest(raw,"b".repeat(64))));
    }
}
