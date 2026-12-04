package pe.gob.mtc.walletprovider.identity;

import com.fasterxml.jackson.databind.ObjectMapper;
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
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import java.net.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Disposable Spring HTTP test context. This controller and security chain are not packaged in runtime. */
class Rc130MdocProviderHttpTest {
    static final String DNI="00000000", ISSUER="https://rc130.invalid/fixture-issuer", CLIENT="rc130-certify", SCOPE="mtc-wallet-provider/wallet.issuance.certify", PATH="/api/v1/internal/identity/certify/consume-institutional-mdoc-test";
    static RSAKey signing;static HolderIdentityCrypto crypto;
    @Configuration(proxyBeanMethods=false)
    @Profile("rc130-disposable-test-only")
    @EnableAutoConfiguration(exclude={HibernateJpaAutoConfiguration.class,JpaRepositoriesAutoConfiguration.class})
    @Import(FixtureController.class)
    static class FixtureConfig {
        @Bean JwtDecoder decoder()throws Exception{var d=NimbusJwtDecoder.withPublicKey(signing.toRSAPublicKey()).build();d.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));return d;}
        @Bean Rc130MdocConsumption adapter(JdbcTemplate jdbc,PlatformTransactionManager tx){return new Rc130MdocConsumption(jdbc,crypto,new TransactionTemplate(tx));}
        @Bean SecurityFilterChain security(HttpSecurity http)throws Exception{return http.csrf(c->c.disable()).sessionManagement(s->s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a->a.requestMatchers(HttpMethod.POST,PATH).access((auth,ctx)->{
                var principal=auth.get();boolean ok=principal instanceof JwtAuthenticationToken j&&j.isAuthenticated()&&CLIENT.equals(j.getToken().getClaimAsString("client_id"))&&"access".equals(j.getToken().getClaimAsString("token_use"))&&SCOPE.equals(j.getToken().getClaimAsString("scope"));return new AuthorizationDecision(ok);
            }).anyRequest().denyAll()).oauth2ResourceServer(o->o.jwt(j->{})).build();}
    }
    @RestController
    @Profile("rc130-disposable-test-only")
    static class FixtureController {
        private final Rc130MdocConsumption adapter;
        FixtureController(Rc130MdocConsumption adapter){this.adapter=adapter;}
        @PostMapping(PATH) ResponseEntity<Void> consume(@RequestBody Rc130MdocConsumption.Request r){try{return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).header("X-MTC-Issuance-Installation",adapter.consume(r)).build();}catch(RuntimeException e){throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Synthetic consumption denied");}}
    }
    static String token(String client,String scope,String use)throws Exception{
        var jwt=new SignedJWT(new JWSHeader(JWSAlgorithm.RS256),new JWTClaimsSet.Builder().issuer(ISSUER).subject(client).claim("client_id",client).claim("scope",scope).claim("token_use",use).issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(900))).build());jwt.sign(new RSASSASigner(signing));return jwt.serialize();
    }
    static byte[] hash(String s)throws Exception{return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));}
    static KeyStore load(Properties p,String name)throws Exception{var k=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(Path.of(p.getProperty(name)))){k.load(in,p.getProperty("password").toCharArray());}return k;}
    static String pem(PublicKey k){return "-----BEGIN PUBLIC KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{10}).encodeToString(k.getEncoded())+"\n-----END PUBLIC KEY-----";}
    static void seed(JdbcTemplate j,Properties p,String thumb,String publicKey)throws Exception{
        String install=p.getProperty("installation.id");UUID h=UUID.randomUUID(),s=UUID.randomUUID();byte[] dni=crypto.indexDni(DNI);
        j.update("INSERT INTO wallet_provider.wp_installation(id,platform,key_id,public_key,status,assurance,app_identifier,created_at,updated_at) VALUES(?,'ANDROID','rc130-fixture-key',?,'ACTIVE','ANDROID_TEE',?,now(),now())",install,publicKey,Rc130MdocConsumption.APP);
        j.update("INSERT INTO wallet_provider.wp_holder(id,document_type,dni_hmac,dni_cipher,key_version,issuer,subject) VALUES(?,'DNI',?,?,1,?,'fixture-only')",h,dni,crypto.encryptDni(DNI),ISSUER);
        j.update("INSERT INTO wallet_provider.wp_identity_session(id,installation_id,nonce_hash,purpose,status,expires_at,consumed_at,evidence_digest,requested_dni_hmac) VALUES(?,?,?,'HOLDER_ENROLLMENT','COMPLETED',now()+interval '30 minutes',now(),?,?)",s,install,hash("rc130-enrollment"),hash("rc130-synthetic-evidence"),dni);
        j.update("INSERT INTO wallet_provider.wp_installation_holder(installation_id,holder_id,identity_session_id,verified_at,status) VALUES(?,?,?,now(),'ACTIVE')",install,h,s);
        for(String n:List.of("A","B","E","replay","wrong","revoked"))j.update("INSERT INTO wallet_provider.wp_credential_key_binding(id,installation_id,credential_key_thumbprint,issuer_nonce_sha256,expires_at) VALUES(?,?,?,?,now()+interval '30 minutes')",UUID.randomUUID(),install,thumb,hash("rc130-nonce-"+n));
    }
    @Test void realProviderAndV11()throws Exception{
        String env=System.getenv("MTC_RC130_FIXTURE_FILE");assumeTrue(env!=null);Properties p=new Properties();try(var in=Files.newInputStream(Path.of(env))){p.load(in);}
        assertEquals("RC130_DISPOSABLE_TEST_ONLY",p.getProperty("mode"));assertEquals("127.0.0.1",InetAddress.getByName("rc130.invalid").getHostAddress());assertTrue(p.getProperty("jdbc").matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/rc130"));
        signing=new RSAKeyGenerator(2048).generate();var rnd=new SecureRandom();byte[] h=new byte[32],e=new byte[32];rnd.nextBytes(h);rnd.nextBytes(e);crypto=new HolderIdentityCrypto(Base64.getEncoder().encodeToString(h),Base64.getEncoder().encodeToString(e),1);
        var holder=load(p,"holder");String thumb=CredentialKeyBindingRegistry.publicKeyThumbprint(holder.getCertificate("holder").getPublicKey());var installation=load(p,"installation");
        try(var ctx=new SpringApplicationBuilder(FixtureConfig.class).run(
            "--spring.config.location=optional:file:"+p.getProperty("empty.config"),"--spring.profiles.active=rc130-disposable-test-only","--spring.main.banner-mode=off",
            "--server.address=127.0.0.1","--server.port=0","--server.ssl.enabled=true","--server.ssl.key-store=file:"+p.getProperty("tls"),"--server.ssl.key-store-type=PKCS12","--server.ssl.key-store-password="+p.getProperty("password"),"--server.ssl.key-alias=rc130",
            "--spring.datasource.url="+p.getProperty("jdbc"),"--spring.datasource.username=rc130","--spring.datasource.password="+p.getProperty("db.password"),"--spring.flyway.enabled=true","--spring.flyway.schemas=wallet_provider","--spring.flyway.default-schema=wallet_provider","--spring.flyway.create-schemas=true")){
            var jdbc=ctx.getBean(JdbcTemplate.class);assertEquals(11,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.flyway_schema_history WHERE success AND version IS NOT NULL",Integer.class));seed(jdbc,p,thumb,pem(installation.getCertificate("installation").getPublicKey()));
            String origin="https://rc130.invalid:"+((ServletWebServerApplicationContext)ctx).getWebServer().getPort();
            var ready=Path.of(p.getProperty("ready"));var tmp=ready.resolveSibling("ready.tmp");Files.writeString(tmp,"provider="+origin+"\nbearer="+token(CLIENT,SCOPE,"access")+"\nwrong.client="+token("wrong-client",SCOPE,"access")+"\nwrong.scope="+token(CLIENT,"other/scope","access")+"\nwrong.use="+token(CLIENT,SCOPE,"id")+"\n");Files.move(tmp,ready,StandardCopyOption.ATOMIC_MOVE);
            System.out.println("[RC130] PROVIDER_FIXTURE_HTTPS_FLYWAY_V11_READY");
            Instant deadline=Instant.now().plusSeconds(300);while(!Files.exists(Path.of(p.getProperty("done")))&&Instant.now().isBefore(deadline))Thread.sleep(200);assertTrue(Files.exists(Path.of(p.getProperty("done"))));
            assertEquals(3,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));assertEquals(3,jdbc.queryForObject("SELECT count(DISTINCT authorization_token_sha256) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));assertEquals(3,jdbc.queryForObject("SELECT count(DISTINCT context_sha256) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            jdbc.update("UPDATE wallet_provider.wp_installation SET status='REVOKED' WHERE id=?",p.getProperty("installation.id"));Files.createFile(Path.of(p.getProperty("revoked")));
            deadline=Instant.now().plusSeconds(30);while(!Files.exists(Path.of(p.getProperty("finished")))&&Instant.now().isBefore(deadline))Thread.sleep(100);assertTrue(Files.exists(Path.of(p.getProperty("finished"))));
            assertEquals(3,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));System.out.println("[RC130] PROVIDER_REAL_V11_PASS 3 DISTINCT_CONSUMPTIONS REVOKED_DENIED");
        }
    }
}
