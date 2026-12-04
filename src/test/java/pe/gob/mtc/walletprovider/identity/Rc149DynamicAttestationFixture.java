package pe.gob.mtc.walletprovider.identity;

import jakarta.persistence.EntityManagerFactory;
import javax.sql.DataSource;
import java.util.Map;
import java.nio.file.*;
import java.util.Properties;
import org.springframework.context.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.orm.jpa.*;
import org.springframework.orm.jpa.persistenceunit.PersistenceManagedTypes;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import pe.gob.mtc.walletprovider.api.*;
import pe.gob.mtc.walletprovider.config.ProviderProperties;
import pe.gob.mtc.walletprovider.domain.*;
import pe.gob.mtc.walletprovider.platform.*;
import pe.gob.mtc.walletprovider.security.*;
import pe.gob.mtc.walletprovider.service.*;
import pe.gob.mtc.walletprovider.sync.DiagnosticsOutbox;
import static org.mockito.Mockito.mock;

/** Only the disposable test context imports this configuration. Never a runtime profile. */
@Configuration(proxyBeanMethods=false)
@Profile("rc149-disposable-test-only")
@EnableTransactionManagement
@Import({ProviderController.class,ApiExceptionHandler.class,EnrollmentService.class})
class Rc149DynamicAttestationFixture {
    @Bean ProviderProperties providerProperties() throws Exception {
        var p=new Properties();try(var in=Files.newInputStream(Path.of(System.getenv("RC149_PEER_FIXTURE")))){p.load(in);}
        if(!"RC149_PEERS_DISPOSABLE_ONLY".equals(p.getProperty("mode")))throw new IllegalStateException("Test fixture only");
        return new ProviderProperties(new ProviderProperties.Signing(p.getProperty("attestation.signing"),p.getProperty("password"),"rc149-provider-attestation","rc149-provider-attestation","https://provider.invalid","test-only"),
                new ProviderProperties.Android(Rc149PeerProviderHttpTest.APP,"fixture-only","fixture-only",p.getProperty("hardware.root")),
                new ProviderProperties.Ios("fixture-only","fixture-only",false),new ProviderProperties.Policy(120,120,120));
    }
    @Bean @DependsOn("flywayInitializer") LocalContainerEntityManagerFactoryBean entityManagerFactory(DataSource ds){
        var emf=new LocalContainerEntityManagerFactoryBean();emf.setDataSource(ds);emf.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        emf.setManagedTypes(PersistenceManagedTypes.of(Challenge.class.getName(),Installation.class.getName(),Audit.class.getName()));
        emf.setPersistenceUnitName("rc149-provider-disposable-attestation");emf.setJpaPropertyMap(Map.of("hibernate.hbm2ddl.auto","none","hibernate.default_schema","wallet_provider","hibernate.show_sql","false"));return emf;
    }
    @Bean JpaTransactionManager transactionManager(EntityManagerFactory factory,DataSource ds){var tx=new JpaTransactionManager(factory);tx.setDataSource(ds);return tx;}
    private static JpaRepositoryFactory repositories(EntityManagerFactory factory){return new JpaRepositoryFactory(SharedEntityManagerCreator.createSharedEntityManager(factory));}
    @Bean ChallengeRepository challengeRepository(EntityManagerFactory factory){return repositories(factory).getRepository(ChallengeRepository.class);}
    @Bean InstallationRepository installationRepository(EntityManagerFactory factory){return repositories(factory).getRepository(InstallationRepository.class);}
    @Bean AuditRepository auditRepository(EntityManagerFactory factory){return repositories(factory).getRepository(AuditRepository.class);}
    @Bean ProofVerifier proofVerifier(){return new ProofVerifier();}
    @Bean AndroidKeyAttestationVerifier androidKeyAttestationVerifier(ProviderProperties props){return new AndroidKeyAttestationVerifier(props);}
    @Bean AttestationSigner attestationSigner(ProviderProperties props)throws Exception{return new AttestationSigner(props);}
    @Bean CredentialKeyBindingRegistry credentialKeyBindingRegistry(JdbcTemplate jdbc){return new CredentialKeyBindingRegistry(jdbc,true,true,true);}
    @Bean HolderInstallationBindingVerifier holderInstallationBindingVerifier(JdbcTemplate jdbc,ProofVerifier proof){return new HolderInstallationBindingVerifier(jdbc,proof);}
    @Bean HolderIdentityStatusService holderIdentityStatusService(JdbcTemplate jdbc,HolderInstallationBindingVerifier verifier){return new HolderIdentityStatusService(jdbc,verifier);}
    @Bean HolderCredentialAttestationPolicy holderCredentialAttestationPolicy(HolderIdentityStatusService service,ProofVerifier proof){return new HolderCredentialAttestationPolicy(service,proof,true,true);}
    // These unrelated capabilities must never be exercised by the two tested endpoints.
    @Bean AndroidIntegrityVerifier play(){return mock(AndroidIntegrityVerifier.class);}
    @Bean IosAppAttestVerifier apple(){return mock(IosAppAttestVerifier.class);}
    @Bean DiagnosticsKeyRepository diagnosticsKeys(){return mock(DiagnosticsKeyRepository.class);}
    @Bean DiagnosticsOutbox diagnosticsOutbox(){return mock(DiagnosticsOutbox.class);}
    @Bean DiagnosticsKeyBindingService diagnosticsKeyBindingService(){return mock(DiagnosticsKeyBindingService.class);}
}
