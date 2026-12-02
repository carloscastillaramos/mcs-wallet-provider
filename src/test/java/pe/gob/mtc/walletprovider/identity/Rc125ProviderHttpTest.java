package pe.gob.mtc.walletprovider.identity;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import com.sun.net.httpserver.*;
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
import javax.net.ssl.*;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Test-only Spring web context: actual SecurityConfig, controller, transaction manager and Flyway.
 * Synthetic holder and local RSA JWT issuer; no real identity/attestation. Never a deployable app. */
class Rc125ProviderHttpTest {
    static final String INSTALL="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", DNI="00000000", APP="pe.example.rc125.fixture", ISSUER="https://rc125.invalid/fixture-issuer", CLIENT="rc125-certify", SCOPE="mtc-wallet-provider/wallet.issuance.certify";
    static RSAKey signing;
    static HolderIdentityCrypto crypto;
    static final ObjectMapper JSON=new ObjectMapper();
    @Configuration(proxyBeanMethods=false)
    @EnableAutoConfiguration(exclude={HibernateJpaAutoConfiguration.class, JpaRepositoriesAutoConfiguration.class})
    @Import({SecurityConfig.class,Rc121InstitutionalIssuanceController.class})
    static class FixtureConfig {
        @Bean HolderIdentityCrypto holderIdentityCrypto(){return crypto;}
        @Bean JwtDecoder decoder()throws Exception{
            var d=NimbusJwtDecoder.withPublicKey(signing.toRSAPublicKey()).build();
            d.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));return d;
        }
    }
    static String token(String client,String scope,String use)throws Exception{
        var jwt=new SignedJWT(new JWSHeader(JWSAlgorithm.RS256),new JWTClaimsSet.Builder().issuer(ISSUER).subject(client).claim("client_id",client).claim("scope",scope).claim("token_use",use).issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(900))).build());
        jwt.sign(new RSASSASigner(signing));return jwt.serialize();
    }
    static byte[] hash(String value)throws Exception{return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));}
    static KeyStore load(Properties p,String name)throws Exception{var k=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(Path.of(p.getProperty(name)))){k.load(in,p.getProperty("password").toCharArray());}return k;}
    static String nonce(String suffix){return "rc125-fixture-nonce-"+suffix;}
    static void seed(JdbcTemplate j,String thumb)throws Exception{
        UUID h=UUID.randomUUID(),s=UUID.randomUUID();byte[] dni=crypto.indexDni(DNI);
        j.update("INSERT INTO wallet_provider.wp_installation(id,platform,key_id,public_key,status,assurance,app_identifier,created_at,updated_at) VALUES(?,'ANDROID','rc125-fixture-key','fixture-only','ACTIVE','ANDROID_TEE',?,now(),now())",INSTALL,APP);
        j.update("INSERT INTO wallet_provider.wp_holder(id,document_type,dni_hmac,dni_cipher,key_version,issuer,subject) VALUES(?,'DNI',?,?,1,?,'fixture-only')",h,dni,crypto.encryptDni(DNI),ISSUER);
        j.update("INSERT INTO wallet_provider.wp_identity_session(id,installation_id,nonce_hash,purpose,status,expires_at,consumed_at,evidence_digest,requested_dni_hmac) VALUES(?,?,?,'HOLDER_ENROLLMENT','COMPLETED',now()+interval '30 minutes',now(),?,?)",s,INSTALL,hash("rc125-enrollment"),hash("rc125-synthetic-evidence"),dni);
        j.update("INSERT INTO wallet_provider.wp_installation_holder(installation_id,holder_id,identity_session_id,verified_at,status) VALUES(?,?,?,now(),'ACTIVE')",INSTALL,h,s);
        for(String n:List.of("A","B","E","different","revoked","negative")) j.update("INSERT INTO wallet_provider.wp_credential_key_binding(id,installation_id,credential_key_thumbprint,issuer_nonce_sha256,expires_at) VALUES(?,?,?,?,now()+interval '30 minutes')",UUID.randomUUID(),INSTALL,thumb,hash(nonce(n)));
    }
    static HttpResponse<String> post(HttpClient client,String origin,String bearer,String thumb,String nonce)throws Exception{
        var b=HttpRequest.newBuilder(URI.create(origin+"/api/v1/internal/identity/certify/consume-institutional-sdjwt")).timeout(Duration.ofSeconds(15)).header("Content-Type","application/json");
        if(bearer!=null)b.header("Authorization","Bearer "+bearer);
        var body=Map.of("credentialKeyThumbprint",thumb,"issuerNonce",nonce,"dni",DNI,"grantId",UUID.randomUUID().toString(),"contextDigest","d".repeat(64),"expiresAt",Instant.now().plusSeconds(60).toString(),"expectedInstallationId",INSTALL,"tokenSha256","f".repeat(64));
        return client.send(b.POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body))).build(),HttpResponse.BodyHandlers.ofString());
    }
    @Test void realProviderHttpAndDatabase()throws Exception{
        String env=System.getenv("MTC_RC125_FIXTURE_FILE");assumeTrue(env!=null);
        Properties p=new Properties();try(var in=Files.newInputStream(Path.of(env))){p.load(in);}assertEquals("RC125_DISPOSABLE_TEST_ONLY",p.getProperty("mode"));
        assertEquals("127.0.0.1",InetAddress.getByName("rc125.invalid").getHostAddress());
        assertTrue(p.getProperty("jdbc").matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/rc125"));
        assertEquals(p.getProperty("trust"),System.getProperty("javax.net.ssl.trustStore"));
        signing=new RSAKeyGenerator(2048).generate();var rnd=new SecureRandom();byte[] h=new byte[32],e=new byte[32];rnd.nextBytes(h);rnd.nextBytes(e);crypto=new HolderIdentityCrypto(Base64.getEncoder().encodeToString(h),Base64.getEncoder().encodeToString(e),1);
        var holder=load(p,"holder");String thumb=new ECKey.Builder(Curve.P_256,(ECPublicKey)holder.getCertificate("holder").getPublicKey()).build().computeThumbprint().toString();
        var store=load(p,"tls");var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(store,p.getProperty("password").toCharArray());var ssl=SSLContext.getInstance("TLS");ssl.init(km.getKeyManagers(),null,null);
        HttpsServer oauth=HttpsServer.create(new InetSocketAddress("127.0.0.1",0),0);oauth.setHttpsConfigurator(new HttpsConfigurator(ssl));
        String bearer=token(CLIENT,SCOPE,"access");String basic="Basic "+Base64.getEncoder().encodeToString((CLIENT+":"+p.getProperty("oauth.secret")).getBytes(StandardCharsets.UTF_8));
        oauth.createContext("/token",x->{try{String body=new String(x.getRequestBody().readNBytes(4096),StandardCharsets.UTF_8);boolean ok="POST".equals(x.getRequestMethod())&&basic.equals(x.getRequestHeaders().getFirst("Authorization"))&&body.equals("grant_type=client_credentials&scope="+URLEncoder.encode(SCOPE,StandardCharsets.UTF_8));byte[] out=JSON.writeValueAsBytes(ok?Map.of("access_token",bearer,"token_type","Bearer","scope",SCOPE):Map.of("error","denied"));x.getResponseHeaders().set("Content-Type","application/json");x.sendResponseHeaders(ok?200:401,out.length);try(var os=x.getResponseBody()){os.write(out);}}finally{x.close();}});oauth.start();
        try(var ctx=new SpringApplicationBuilder(FixtureConfig.class).run(
            "--spring.config.location=optional:file:"+p.getProperty("empty.config"),"--spring.profiles.active=mtc-rc121-qa","--spring.main.banner-mode=off",
            "--server.address=127.0.0.1","--server.port=0","--server.ssl.enabled=true","--server.ssl.key-store=file:"+p.getProperty("tls"),"--server.ssl.key-store-type=PKCS12","--server.ssl.key-store-password="+p.getProperty("password"),"--server.ssl.key-alias=rc125",
            "--spring.datasource.url="+p.getProperty("jdbc"),"--spring.datasource.username=rc125","--spring.datasource.password="+p.getProperty("db.password"),"--spring.flyway.enabled=true","--spring.flyway.schemas=wallet_provider","--spring.flyway.default-schema=wallet_provider","--spring.flyway.create-schemas=true",
            "--wallet.cognito.enabled=true","--wallet-provider.identity.enabled=true","--wallet-provider.identity.certify-m2m.enabled=true","--wallet-provider.identity.certify-m2m.client-ids="+CLIENT,"--wallet-provider.identity.credential-binding.enabled=true","--WALLET_IDENTITY_KEY_ATTESTATION_REQUIRED=true","--MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED=true","--MTC_RC121_INSTITUTIONAL_APP_ID="+APP,"--WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED=true")){
            var jdbc=ctx.getBean(JdbcTemplate.class);assertEquals(11,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.flyway_schema_history WHERE success AND version IS NOT NULL",Integer.class));seed(jdbc,thumb);
            String origin="https://rc125.invalid:"+((ServletWebServerApplicationContext)ctx).getWebServer().getPort();var http=HttpClient.newHttpClient();
            for(String bad:Arrays.asList(null,token("wrong-client",SCOPE,"access"),token(CLIENT,"other/wallet.issuance.certify","access"),token(CLIENT,SCOPE,"id"))){int code=post(http,origin,bad,thumb,nonce("negative")).statusCode();assertTrue(code==401||code==403,"Expected authentication/authorization denial");}
            assertEquals(0,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            var ready=Path.of(p.getProperty("ready"));var tmp=ready.resolveSibling("ready.tmp");Files.writeString(tmp,"provider="+origin+"\noauth=https://rc125.invalid:"+oauth.getAddress().getPort()+"/token\n");Files.move(tmp,ready,StandardCopyOption.ATOMIC_MOVE);
            System.out.println("[RC125] PROVIDER_HTTPS_FLYWAY_V11_READY 4 AUTH_DENIALS");
            Instant deadline=Instant.now().plusSeconds(240);while(!Files.exists(Path.of(p.getProperty("done")))&&Instant.now().isBefore(deadline))Thread.sleep(200);
            assertTrue(Files.exists(Path.of(p.getProperty("done"))),"Certify guard did not complete");
            assertEquals(3,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            assertEquals(3,jdbc.queryForObject("SELECT count(DISTINCT authorization_token_sha256) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            jdbc.update("UPDATE wallet_provider.wp_installation SET status='REVOKED' WHERE id=?",INSTALL);
            assertEquals(403,post(http,origin,bearer,thumb,nonce("revoked")).statusCode());
            assertEquals(3,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_institutional_issuance_consumption",Integer.class));
            System.out.println("[RC125] PROVIDER_REAL_HTTP_DB_PASS 3 CONSUMED 5 AUTH_OR_REVOKED_DENIALS");
        }finally{oauth.stop(0);}
    }
}
