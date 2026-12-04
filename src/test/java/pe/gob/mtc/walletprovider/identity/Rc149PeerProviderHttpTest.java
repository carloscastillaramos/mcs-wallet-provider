package pe.gob.mtc.walletprovider.identity;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.*;
import pe.gob.mtc.walletprovider.config.SecurityConfig;
import java.nio.file.*;
import java.net.*;
import java.security.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import javax.net.ssl.*;
import pe.gob.mtc.walletprovider.service.EnrollmentService;
import pe.gob.mtc.walletprovider.sync.CertifyRevocationWorker;
import pe.gob.mtc.walletprovider.sync.CertifyRevocationOutbox;
import static org.junit.jupiter.api.Assertions.*;

/** Import the actual RC149 controller and security rules. JWT issuer/decoder and data are synthetic. */
class Rc149PeerProviderHttpTest {
    static final String ISSUER="https://rc149.invalid/fixture-issuer",CLIENT="rc149-certify",SCOPE="mtc-wallet-provider/wallet.issuance.certify",APP="pe.example.rc149.fixture";
    static RSAKey signing;static HolderIdentityCrypto crypto;
    static final String MIMOTO_CLIENT="rc149-mimoto", MIMOTO_SCOPE="mtc-wallet-provider/wallet.identity.mimoto";
    @Configuration(proxyBeanMethods=false)
    @Profile("rc149-disposable-test-only")
    @EnableAutoConfiguration(exclude={HibernateJpaAutoConfiguration.class,JpaRepositoriesAutoConfiguration.class})
    @Import({Rc149InstitutionalMdocController.class,SecurityConfig.class,Rc149DynamicAttestationFixture.class})
    static class FixtureConfig {
        @Bean JwtDecoder decoder()throws Exception{var d=NimbusJwtDecoder.withPublicKey(signing.toRSAPublicKey()).build();d.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));return d;}
        @Bean HolderIdentityCrypto holderIdentityCrypto(){return crypto;}
        // The status endpoint uses the real service. The unrelated verifier endpoints are not exercised.
        @Bean MimotoIdentityStatusM2mController mimotoStatus(HolderIdentityStatusService service){return new MimotoIdentityStatusM2mController(service);}
    }
    static String token(String client,String scope,String use)throws Exception{
        var j=new SignedJWT(new JWSHeader(JWSAlgorithm.RS256),new JWTClaimsSet.Builder().issuer(ISSUER).subject(client).claim("client_id",client).claim("scope",scope).claim("token_use",use).issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(900))).build());j.sign(new RSASSASigner(signing));return j.serialize();
    }
    static byte[] hash(String s)throws Exception{return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));}
    static void seed(JdbcTemplate j,Properties p)throws Exception{
        String install=p.getProperty("installation.id");UUID h=UUID.randomUUID(),s=UUID.randomUUID();byte[] dni=crypto.indexDni("00000000");
        var installation=Rc130MdocProviderHttpTest.load(p,"installation");String pem=Rc130MdocProviderHttpTest.pem(installation.getCertificate("installation").getPublicKey());
        j.update("INSERT INTO wallet_provider.wp_installation(id,platform,key_id,public_key,status,assurance,app_identifier,created_at,updated_at) VALUES(?,'ANDROID','rc149-fixture-key',?,'ACTIVE','ANDROID_TEE',?,now(),now())",install,pem,APP);
        j.update("INSERT INTO wallet_provider.wp_holder(id,document_type,dni_hmac,dni_cipher,key_version,issuer,subject) VALUES(?,'DNI',?,?,1,?,'fixture-only')",h,dni,crypto.encryptDni("00000000"),ISSUER);
        j.update("INSERT INTO wallet_provider.wp_identity_session(id,installation_id,nonce_hash,purpose,status,expires_at,consumed_at,evidence_digest,requested_dni_hmac) VALUES(?,?,?,'HOLDER_ENROLLMENT','COMPLETED',now()+interval '30 minutes',now(),?,?)",s,install,hash("rc149-enrollment"),hash("rc149-synthetic-evidence"),dni);
        j.update("INSERT INTO wallet_provider.wp_installation_holder(installation_id,holder_id,identity_session_id,verified_at,status) VALUES(?,?,?,now(),'ACTIVE')",install,h,s);
        assertEquals(0,j.queryForObject("SELECT count(*) FROM wallet_provider.wp_credential_key_binding",Integer.class));
    }
    static void deliverRevocation(org.springframework.context.ApplicationContext ctx,JdbcTemplate jdbc,Properties p,Path dir)throws Exception{
        String id=p.getProperty("installation.id");var request=new Properties();try(var in=Files.newInputStream(dir.resolve("revocation-request"))){request.load(in);}
        assertTrue(request.getProperty("token").matches("https://rc149\\.invalid:[0-9]+/revocation-token"));
        assertTrue(request.getProperty("endpoint").matches("https://rc149\\.invalid:[0-9]+/v1/certify/mtc/internal/credential-status/revoke-installation"));
        assertEquals("ACTIVE",jdbc.queryForObject("SELECT status FROM wallet_provider.wp_installation_holder WHERE installation_id=?",String.class,id));
        assertEquals(0,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_certify_revocation_outbox",Integer.class));
        var service=ctx.getBean(EnrollmentService.class);assertTrue(org.springframework.aop.support.AopUtils.isAopProxy(service));
        service.revoke(id,"RC149 synthetic test only");service.revoke(id,"RC149 synthetic idempotence test");
        assertEquals("REVOKED",jdbc.queryForObject("SELECT status FROM wallet_provider.wp_installation WHERE id=?",String.class,id));
        assertEquals("BLOCKED",jdbc.queryForObject("SELECT status FROM wallet_provider.wp_installation_holder WHERE installation_id=?",String.class,id));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_certify_revocation_outbox WHERE installation_id=? AND delivered_at IS NULL AND attempts=0",Integer.class,id));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_audit WHERE action='REVOKE' AND result='ACCEPTED'",Integer.class));
        var trust=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(Path.of(p.getProperty("trust")))){trust.load(in,p.getProperty("password").toCharArray());}
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);var tls=SSLContext.getInstance("TLS");tls.init(null,tm.getTrustManagers(),null);var previous=SSLContext.getDefault();SSLContext.setDefault(tls);
        try{
            var worker=new CertifyRevocationWorker(new CertifyRevocationOutbox(jdbc),request.getProperty("token"),request.getProperty("endpoint"),"rc149-device","rc149-revocation-fixture-only");
            worker.deliver();assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_certify_revocation_outbox WHERE installation_id=? AND delivered_at IS NULL AND attempts=1 AND lease_id IS NULL AND leased_until IS NULL AND available_at>CURRENT_TIMESTAMP",Integer.class,id));
            // A delivery before the persisted backoff must do nothing.
            worker.deliver();assertEquals(1,jdbc.queryForObject("SELECT attempts FROM wallet_provider.wp_certify_revocation_outbox WHERE installation_id=?",Integer.class,id));
            Files.createFile(dir.resolve("revocation-retry"));long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(25);
            while(!Files.isRegularFile(dir.resolve("revocation-retry-authorized"))&&System.nanoTime()<deadline)Thread.sleep(50);
            assertTrue(Files.isRegularFile(dir.resolve("revocation-retry-authorized")));
            // Only the disposable fixture advances the retry schedule; production logic is unchanged.
            assertEquals(1,jdbc.update("UPDATE wallet_provider.wp_certify_revocation_outbox SET available_at=CURRENT_TIMESTAMP WHERE installation_id=? AND delivered_at IS NULL AND attempts=1",id));
            worker.deliver();assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_certify_revocation_outbox WHERE installation_id=? AND delivered_at IS NOT NULL AND attempts=2 AND lease_id IS NULL AND leased_until IS NULL",Integer.class,id));
            worker.deliver();assertEquals(2,jdbc.queryForObject("SELECT attempts FROM wallet_provider.wp_certify_revocation_outbox WHERE installation_id=?",Integer.class,id));
            System.out.println("RC149_REVOCATION_OUTBOX_PASS REAL_ENROLLMENT_TX SINGLE_OUTBOX RETRY_BACKOFF DELIVERED NO_REDELIVERY");Files.createFile(dir.resolve("revocation-delivered"));
        }finally{SSLContext.setDefault(previous);}
    }
    @Test void actualControllerSecurityAndFlyway()throws Exception{
        var p=new Properties();try(var in=Files.newInputStream(Path.of(Objects.requireNonNull(System.getenv("RC149_PEER_FIXTURE"))))){p.load(in);}
        assertEquals("RC149_PEERS_DISPOSABLE_ONLY",p.getProperty("mode"));assertEquals("127.0.0.1",InetAddress.getByName("rc149.invalid").getHostAddress());
        assertTrue(p.getProperty("jdbc").matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/rc149release\\?connectTimeout=5&socketTimeout=20"));
        signing=new RSAKeyGenerator(2048).generate();byte[] h=new byte[32],e=new byte[32];var rnd=new SecureRandom();rnd.nextBytes(h);rnd.nextBytes(e);crypto=new HolderIdentityCrypto(Base64.getEncoder().encodeToString(h),Base64.getEncoder().encodeToString(e),1);
        try(var ctx=new SpringApplicationBuilder(FixtureConfig.class).run(
            "--spring.config.location=optional:file:"+p.getProperty("empty.config"),"--spring.profiles.active=rc149-disposable-test-only,mtc-rc121-qa","--spring.main.banner-mode=off",
            "--server.address=127.0.0.1","--server.port=0","--server.ssl.enabled=true","--server.ssl.key-store=file:"+p.getProperty("tls"),"--server.ssl.key-store-type=PKCS12","--server.ssl.key-store-password="+p.getProperty("password"),"--server.ssl.key-alias=rc149",
            "--spring.datasource.url="+p.getProperty("jdbc"),"--spring.datasource.username=rc149release","--spring.datasource.password="+p.getProperty("db.password"),"--spring.flyway.enabled=true","--spring.flyway.schemas=wallet_provider","--spring.flyway.default-schema=wallet_provider","--spring.flyway.create-schemas=true",
            "--MTC_RC149_MDOC_AUTHORIZATION_ENABLED=true","--MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED=true","--WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED=true","--MTC_RC121_INSTITUTIONAL_APP_ID="+APP,
            "--wallet.cognito.enabled=true","--wallet-provider.identity.enabled=true","--wallet-provider.identity.credential-binding.enabled=true","--WALLET_IDENTITY_KEY_ATTESTATION_REQUIRED=true","--wallet-provider.identity.certify-m2m.enabled=true","--wallet-provider.identity.certify-m2m.client-ids="+CLIENT,
            "--wallet-provider.identity.mimoto-m2m.enabled=true","--wallet-provider.identity.mimoto-m2m.client-ids="+MIMOTO_CLIENT)){
            var jdbc=ctx.getBean(JdbcTemplate.class);assertEquals(14,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.flyway_schema_history WHERE success AND version IS NOT NULL",Integer.class));seed(jdbc,p);
            assertNotNull(ctx.getBean(Rc149InstitutionalMdocController.class));
            assertNotNull(ctx.getBean(MimotoIdentityStatusM2mController.class));
            var installation=Rc130MdocProviderHttpTest.load(p,"installation");
            String walletAttestation=ctx.getBean(pe.gob.mtc.walletprovider.security.AttestationSigner.class)
                .walletAttestation(installation.getCertificate("installation").getPublicKey(),300);
            String origin="https://rc149.invalid:"+((ServletWebServerApplicationContext)ctx).getWebServer().getPort();
            var ready=Path.of(p.getProperty("ready"));var tmp=ready.resolveSibling("ready.tmp");Files.writeString(tmp,"provider="+origin+"\nbearer="+token(CLIENT,SCOPE,"access")+"\nwrong.client="+token("wrong-client",SCOPE,"access")+"\nwrong.scope="+token(CLIENT,"other/scope","access")+"\nwrong.use="+token(CLIENT,SCOPE,"id")+"\nwallet.attestation="+walletAttestation
                +"\nmimoto.bearer="+token(MIMOTO_CLIENT,MIMOTO_SCOPE,"access")
                +"\nmimoto.wrong.client="+token("wrong-mimoto",MIMOTO_SCOPE,"access")
                +"\nmimoto.wrong.scope="+token(MIMOTO_CLIENT,SCOPE,"access")
                +"\nmimoto.wrong.use="+token(MIMOTO_CLIENT,MIMOTO_SCOPE,"id")+"\n");Files.move(tmp,ready,StandardCopyOption.ATOMIC_MOVE);
            System.out.println("RC149_PEER_PROVIDER_HTTPS_FLYWAY_V14_READY");
            Instant deadline=Instant.now().plusSeconds(300);int transition=1;boolean delivered=false;
            // Local test-only rendezvous: fixed sequence, fixed seeded installation, no HTTP mutation endpoint.
            while(!Files.exists(Path.of(p.getProperty("done")))&&Instant.now().isBefore(deadline)){
                if(transition<=4 && Files.isRegularFile(ready.resolveSibling("mimoto-status-request-"+transition))){
                    String before=transition%2==1?"ACTIVE":"BLOCKED",after=transition%2==1?"BLOCKED":"ACTIVE";
                    assertEquals(1,jdbc.update("UPDATE wallet_provider.wp_installation_holder SET status=? WHERE installation_id=? AND status=?",after,p.getProperty("installation.id"),before));
                    Files.createFile(ready.resolveSibling("mimoto-status-ack-"+transition));transition++;
                }
                if(!delivered&&Files.isRegularFile(ready.resolveSibling("revocation-request"))){assertEquals(5,transition);deliverRevocation(ctx,jdbc,p,ready.getParent());delivered=true;}
                Thread.sleep(100);
            }
            assertTrue(Files.exists(Path.of(p.getProperty("done"))));assertEquals(5,transition);assertTrue(delivered);
            assertEquals("BLOCKED",jdbc.queryForObject("SELECT status FROM wallet_provider.wp_installation_holder WHERE installation_id=?",String.class,p.getProperty("installation.id")));
            System.out.println("RC149_MIMOTO_PROVIDER_STATUS_TRANSITIONS_PASS 4 TEST_ONLY_DB_TRANSITIONS");
            assertEquals(2,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            for(String col:List.of("authorization_token_sha256","context_sha256","issuer_nonce_sha256","binding_id"))assertEquals(2,jdbc.queryForObject("SELECT count(DISTINCT "+col+") FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            assertEquals(2,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_credential_key_binding",Integer.class));
            assertEquals(2,jdbc.queryForObject("SELECT count(DISTINCT credential_key_thumbprint) FROM wallet_provider.wp_credential_key_binding",Integer.class));
            assertEquals(2,jdbc.queryForObject("SELECT count(DISTINCT issuer_nonce_sha256) FROM wallet_provider.wp_credential_key_binding",Integer.class));
            assertEquals(7,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_challenge",Integer.class));
            assertEquals(2,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_audit WHERE action='CREDENTIAL_KEY_ATTESTATION' AND result='ISSUED'",Integer.class));
            System.out.println("RC149_DYNAMIC_BINDING_POSTGRES_PASS 2 BINDINGS 2 AUDITS 7 CHALLENGES NO_PRESEED");
            System.out.println("RC149_PEER_PROVIDER_REAL_CONSUMPTION_PASS 2 DISTINCT_CONSUMPTIONS");
        }
    }
}
