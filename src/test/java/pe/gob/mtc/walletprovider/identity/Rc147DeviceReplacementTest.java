package pe.gob.mtc.walletprovider.identity;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.flywaydb.core.Flyway;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.*;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import pe.gob.mtc.walletprovider.config.ProviderProperties;
import pe.gob.mtc.walletprovider.domain.*;
import pe.gob.mtc.walletprovider.platform.*;
import pe.gob.mtc.walletprovider.security.*;
import pe.gob.mtc.walletprovider.service.EnrollmentService;
import pe.gob.mtc.walletprovider.sync.DiagnosticsOutbox;
import javax.sql.DataSource;
import java.nio.file.*;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

/** Dedicated disposable PostgreSQL/JPA transaction test. Synthetic trusted evidence only. */
@EnabledIfEnvironmentVariable(named="MTC_RC147_REPLACEMENT_FIXTURE", matches=".+")
class Rc147DeviceReplacementTest {
    static Properties p;
    static ConfigurableApplicationContext context;
    static JdbcTemplate jdbc;
    static IdentityAccreditationService accreditation;
    static HolderIdentityStatusService status;
    static HolderInstallationBindingVerifier binding;
    static HolderIdentityCrypto crypto;
    static volatile CyclicBarrier barrier;
    static final String S="wallet_provider.";
    static final String VALID="accepted-synthetic:";
    record Device(String id,String thumbprint) {}
    @Configuration(proxyBeanMethods=false)
    @ImportAutoConfiguration(HibernateJpaAutoConfiguration.class)
    @EnableTransactionManagement @EntityScan(basePackageClasses=Installation.class)
    @EnableJpaRepositories(basePackageClasses=InstallationRepository.class)
    @Import({ProofVerifier.class,HolderInstallationBindingVerifier.class,HolderIdentityStatusService.class,DiagnosticsOutbox.class})
    static class Fixture {
        @Bean DataSource dataSource(){return new DriverManagerDataSource(p.getProperty("jdbc"),"rc147",p.getProperty("db.password"));}
        @Bean JdbcTemplate jdbc(DataSource ds){return new JdbcTemplate(ds);}
        @Bean EnrollmentService enrollment(ChallengeRepository challenges,InstallationRepository installations,AuditRepository audit,
                ProofVerifier proof,DiagnosticsKeyRepository diagnosticsKeys,DiagnosticsOutbox diagnosticsOutbox,JdbcTemplate jdbc){
            return new EnrollmentService(challenges,installations,audit,mock(ProviderProperties.class),mock(AndroidIntegrityVerifier.class),
                mock(AndroidKeyAttestationVerifier.class),mock(IosAppAttestVerifier.class),proof,mock(AttestationSigner.class),
                diagnosticsKeys,diagnosticsOutbox,mock(HolderCredentialAttestationPolicy.class),mock(CredentialKeyBindingRegistry.class),jdbc);
        }
        @Bean HolderIdentityCrypto holderCrypto(){byte[] a=new byte[32],b=new byte[32];Arrays.fill(a,(byte)3);Arrays.fill(b,(byte)4);return new HolderIdentityCrypto(Base64.getEncoder().encodeToString(a),Base64.getEncoder().encodeToString(b),1);}
        @Bean TrustedReniecEvidenceVerifier verifier(){return (e,c)->{
            if(!e.startsWith(VALID))throw new SecurityException("Synthetic rejection");
            var waiting=barrier;
            if(waiting!=null)try{waiting.await(10,TimeUnit.SECONDS);}catch(Exception ex){throw new IllegalStateException("Test barrier failed",ex);}
            return new TrustedReniecEvidenceVerifier.VerifiedIdentity(e.substring(VALID.length()),"RENIEC_ID_PERU","synthetic",c.sessionId().toString(),c.sessionId(),c.installationId(),c.nonce(),Instant.now());
        };}
        @Bean IdentityAccreditationService accreditation(JdbcTemplate jdbc,HolderIdentityCrypto crypto,TrustedReniecEvidenceVerifier verifier,EnrollmentService enrollment){return new IdentityAccreditationService(jdbc,crypto,verifier,Clock.systemUTC(),enrollment);}
    }
    @BeforeAll static void start()throws Exception{
        p=new Properties();String file=System.getenv("MTC_RC147_REPLACEMENT_FIXTURE");assertNotNull(file,"use dedicated local harness");
        try(var in=Files.newInputStream(Path.of(file))){p.load(in);}
        assertEquals("RC147_REPLACEMENT_DISPOSABLE_ONLY",p.getProperty("mode"));assertTrue(p.getProperty("jdbc").matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/rc147"));
        var ds=new DriverManagerDataSource(p.getProperty("jdbc"),"rc147",p.getProperty("db.password"));
        Flyway.configure().dataSource(ds).schemas("wallet_provider").defaultSchema("wallet_provider").createSchemas(true).load().migrate();
        context=new SpringApplicationBuilder(Fixture.class).web(WebApplicationType.NONE).run(
            "--spring.config.location="+Path.of(p.getProperty("empty.config")).toUri(),
            "--spring.cloud.bootstrap.enabled=false","--spring.cloud.config.enabled=false",
            "--spring.jpa.hibernate.ddl-auto=none","--spring.jpa.properties.hibernate.default_schema=wallet_provider",
            "--spring.jpa.open-in-view=false","--spring.main.banner-mode=off");
        jdbc=context.getBean(JdbcTemplate.class);accreditation=context.getBean(IdentityAccreditationService.class);
        status=context.getBean(HolderIdentityStatusService.class);binding=context.getBean(HolderInstallationBindingVerifier.class);crypto=context.getBean(HolderIdentityCrypto.class);
        assertEquals(14,jdbc.queryForObject("SELECT count(*) FROM "+S+"flyway_schema_history WHERE success AND version IS NOT NULL",Integer.class));
    }
    @AfterAll static void stop(){if(context!=null)context.close();}
    static Device device()throws Exception{
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));String pem=new ProofVerifier().pem(g.generateKeyPair().getPublic());String id=UUID.randomUUID().toString();
        jdbc.update("INSERT INTO "+S+"wp_installation(id,platform,key_id,public_key,status,assurance,app_identifier,created_at,updated_at) VALUES(?,'ANDROID',?,?,'ACTIVE','ANDROID_TEE','pe.example.rc147.synthetic',now(),now())",id,id,pem);
        return new Device(id,binding.thumbprintFromStoredPem(pem));
    }
    static IdentityAccreditationService.Completed complete(Device d,IdentityAccreditationService.Started started,String dni){return accreditation.completeFromTrustedEvidence(started.sessionId(),started.nonce(),VALID+dni);}
    static IdentityAccreditationService.Completed enroll(Device d,String dni){return complete(d,accreditation.beginForProvenInstallation(d.id),dni);}
    static void state(Device d,HolderIdentityStatusService.State expected){assertEquals(expected,status.get(d.id,d.thumbprint).state());}
    static int count(String query,Object... args){return jdbc.queryForObject(query,Integer.class,args);}
    static int outbox(Device d){return count("SELECT count(*) FROM "+S+"wp_certify_revocation_outbox WHERE installation_id=?",d.id);}
    static int active(UUID holder){return count("SELECT count(*) FROM "+S+"wp_installation_holder h JOIN "+S+"wp_installation i ON i.id=h.installation_id WHERE h.holder_id=? AND h.status='ACTIVE' AND i.status='ACTIVE'",holder);}
    static void diagnostics(Device d){jdbc.update("INSERT INTO "+S+"wp_diagnostics_key(installation_id,key_id,public_key_spki_b64,status) VALUES(?,'synthetic-key','synthetic','ACTIVE')",d.id);}
    @Test void replacementRevokesOldAndAllDependentPermissionsNotOtherHolder()throws Exception{
        var old=device();var other=device();var next=device();var oldIdentity=enroll(old,"00000001");enroll(other,"00000002");diagnostics(old);
        var entity=UUID.randomUUID();var grant=UUID.randomUUID();
        jdbc.update("INSERT INTO "+S+"wp_entity(id,code,name,status) VALUES(?,?,'synthetic','ACTIVE')",entity,entity.toString().replace("-",""));
        jdbc.update("INSERT INTO "+S+"wp_verifier_grant(id,entity_id,document_type,dni_hmac,dni_cipher,key_version,holder_id,profile,status,valid_from) VALUES(?,?,'DNI',?,?,1,?,'VERIFICADOR','ACTIVE',now())",grant,entity,crypto.indexDni("00000001"),crypto.encryptDni("00000001"),oldIdentity.holderId());
        jdbc.update("INSERT INTO "+S+"wp_verifier_installation(grant_id,installation_id,status) VALUES(?,?,'ACTIVE')",grant,old.id);
        var session=accreditation.beginForProvenInstallation(next.id);state(old,HolderIdentityStatusService.State.ACCREDITED);assertEquals(0,outbox(old));
        var accepted=complete(next,session,"00000001");assertEquals(oldIdentity.holderId(),accepted.holderId());
        state(old,HolderIdentityStatusService.State.DEVICE_REVOKED);state(next,HolderIdentityStatusService.State.ACCREDITED);state(other,HolderIdentityStatusService.State.ACCREDITED);
        assertEquals(1,active(accepted.holderId()));assertEquals(1,outbox(old));assertEquals(0,outbox(next));assertEquals(0,outbox(other));
        assertEquals("BLOCKED",jdbc.queryForObject("SELECT status FROM "+S+"wp_installation_holder WHERE installation_id=?",String.class,old.id));
        assertEquals(1,count("SELECT count(*) FROM "+S+"wp_diagnostics_key WHERE installation_id=? AND status='REVOKED'",old.id));
        assertEquals(1,count("SELECT count(*) FROM "+S+"wp_diagnostics_outbox WHERE installation_id=? AND action='REVOKE'",old.id));
        assertEquals(1,count("SELECT count(*) FROM "+S+"wp_verifier_installation WHERE installation_id=? AND status='REVOKED'",old.id));
        assertEquals(0,count("SELECT count(*) FROM "+S+"wp_verifier_installation WHERE installation_id=?",next.id));
        assertEquals(1,count("SELECT count(*) FROM "+S+"wp_audit WHERE installation_id=? AND action='DEVICE_REPLACED' AND correlation_id=?",old.id,next.id));
        assertThrows(SecurityException.class,()->complete(next,session,"00000001"));assertEquals(1,outbox(old));
        System.out.println("RC147_REPLACEMENT_FULL_REVOCATION_AND_REPLAY_PASS");
    }
    @Test void rejectedEvidenceOrCancellationKeepsOldActive()throws Exception{
        var old=device();var next=device();var cancelled=device();enroll(old,"00000003");
        var attempt=accreditation.beginForProvenInstallation(next.id);
        assertThrows(SecurityException.class,()->accreditation.completeFromTrustedEvidence(attempt.sessionId(),attempt.nonce(),"denied-synthetic"));
        var cancel=accreditation.beginForProvenInstallation(cancelled.id);
        // The cancellation state is set here in the synthetic fixture; completion must reject it.
        jdbc.update("UPDATE "+S+"wp_identity_session SET status='CANCELLED' WHERE id=?",cancel.sessionId());
        assertThrows(SecurityException.class,()->complete(cancelled,cancel,"00000003"));
        state(old,HolderIdentityStatusService.State.ACCREDITED);state(next,HolderIdentityStatusService.State.IDENTITY_PENDING);assertEquals(0,outbox(old));
        System.out.println("RC147_REPLACEMENT_NEGATIVE_AND_CANCEL_PASS");
    }
    @Test void rollbackRestoresOldAndOutboxesIfNewLinkFails()throws Exception{
        var old=device();var next=device();var identity=enroll(old,"00000004");diagnostics(old);var pending=accreditation.beginForProvenInstallation(next.id);
        // Failure injected after invoking the real EnrollmentService.revoke, before new link insert.
        jdbc.execute("CREATE FUNCTION "+S+"rc147_fail_link() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.installation_id = '"+next.id+"' THEN RAISE EXCEPTION 'synthetic rollback'; END IF; RETURN NEW; END; $$");
        jdbc.execute("CREATE TRIGGER rc147_fail_link BEFORE INSERT ON "+S+"wp_installation_holder FOR EACH ROW EXECUTE FUNCTION "+S+"rc147_fail_link()");
        try{assertThrows(RuntimeException.class,()->complete(next,pending,"00000004"));}finally{jdbc.execute("DROP TRIGGER rc147_fail_link ON "+S+"wp_installation_holder");jdbc.execute("DROP FUNCTION "+S+"rc147_fail_link()");}
        state(old,HolderIdentityStatusService.State.ACCREDITED);state(next,HolderIdentityStatusService.State.IDENTITY_PENDING);assertEquals(1,active(identity.holderId()));assertEquals(0,outbox(old));
        assertEquals(0,count("SELECT count(*) FROM "+S+"wp_diagnostics_outbox WHERE installation_id=? AND action='REVOKE'",old.id));
        assertEquals(0,count("SELECT count(*) FROM "+S+"wp_audit WHERE installation_id=? AND action IN ('REVOKE','DEVICE_REPLACED')",old.id));
        complete(next,pending,"00000004");state(old,HolderIdentityStatusService.State.DEVICE_REVOKED);state(next,HolderIdentityStatusService.State.ACCREDITED);assertEquals(1,outbox(old));
        System.out.println("RC147_REPLACEMENT_ATOMIC_ROLLBACK_AND_RETRY_PASS");
    }
    @Test void concurrentSuccessfulEnrollmentsHaveOneWinner()throws Exception{
        var old=device();var a=device();var b=device();var identity=enroll(old,"00000005");var sa=accreditation.beginForProvenInstallation(a.id);var sb=accreditation.beginForProvenInstallation(b.id);
        barrier=new CyclicBarrier(2);var pool=Executors.newFixedThreadPool(2);
        try{var fa=pool.submit(()->complete(a,sa,"00000005"));var fb=pool.submit(()->complete(b,sb,"00000005"));assertEquals(identity.holderId(),fa.get(30,TimeUnit.SECONDS).holderId());assertEquals(identity.holderId(),fb.get(30,TimeUnit.SECONDS).holderId());}
        finally{barrier=null;pool.shutdownNow();assertTrue(pool.awaitTermination(10,TimeUnit.SECONDS));}
        state(old,HolderIdentityStatusService.State.DEVICE_REVOKED);assertEquals(1,active(identity.holderId()));assertEquals(1,outbox(old));assertEquals(1,outbox(a)+outbox(b));
        var aa=status.get(a.id,a.thumbprint).state();var bb=status.get(b.id,b.thumbprint).state();assertTrue((aa==HolderIdentityStatusService.State.ACCREDITED&&bb==HolderIdentityStatusService.State.DEVICE_REVOKED)||(bb==HolderIdentityStatusService.State.ACCREDITED&&aa==HolderIdentityStatusService.State.DEVICE_REVOKED));
        System.out.println("RC147_REPLACEMENT_CONCURRENT_SINGLE_ACTIVE_PASS");
    }
}
