package pe.gob.mtc.walletprovider.identity;

import java.nio.file.Path;
import java.time.Clock;
import java.util.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.transaction.PlatformTransactionManager;
import pe.gob.mtc.walletprovider.domain.*;
import pe.gob.mtc.walletprovider.security.ProofVerifier;

/** Deliberately located under src/test. Never included in a deployable application JAR. */
@Configuration(proxyBeanMethods=false)
@Profile("rc149-physical-test-only & !local & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="RC149_PHYSICAL_ENROLLMENT_TEST_ONLY",havingValue="true")
@Import(Rc149LabPhysicalEnrollmentController.class)
class Rc149LabPhysicalEnrollmentConfig {
    @Bean Rc149LabPhysicalEnrollmentAuthority rc149PhysicalAuthority(Environment e,InstallationRepository installs,AuditRepository audit,JdbcTemplate jdbc,PlatformTransactionManager manager,ProofVerifier proof)throws Exception{
        if(!new HashSet<>(Arrays.asList(e.getActiveProfiles())).equals(Set.of("rc149-physical-test-only","mtc-rc121-qa"))||!"127.0.0.1".equals(e.getProperty("server.address"))||!"true".equals(e.getProperty("server.ssl.enabled"))||!"rc149physical".equals(e.getProperty("spring.datasource.username"))||!e.getRequiredProperty("spring.datasource.url").matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]{1,5}/rc149physical(?:\\?connectTimeout=5&socketTimeout=20)?")||!"I_APPROVE_DISPOSABLE_PHYSICAL_LAB_ONLY".equals(e.getProperty("RC149_PHYSICAL_ENROLLMENT_PERMIT")))throw new IllegalStateException("RC149 isolated physical test assembly required");
        var policy=new Rc149LabPhysicalKeyPolicy(Path.of(e.getRequiredProperty("RC149_PHYSICAL_ROOTS_PATH")),e.getRequiredProperty("RC149_PHYSICAL_ROOTS_SHA256"),Path.of(e.getRequiredProperty("RC149_PHYSICAL_STATUS_PATH")),e.getRequiredProperty("RC149_PHYSICAL_STATUS_SHA256"),e.getRequiredProperty("RC149_PHYSICAL_APK_SIGNER_SHA256"),Clock.systemUTC());
        return new Rc149LabPhysicalEnrollmentAuthority(e.getRequiredProperty("RC149_PHYSICAL_RUN"),policy,installs,audit,jdbc,manager,proof,Clock.systemUTC());
    }
    @Bean @Order(0) SecurityFilterChain rc149PhysicalOnly(HttpSecurity http,Rc149LabPhysicalEnrollmentAuthority authority)throws Exception{
        return http.securityMatcher("/api/v1/rc149-lab/physical-enrollment/**").csrf(c->c.disable()).sessionManagement(s->s.sessionCreationPolicy(SessionCreationPolicy.STATELESS)).authorizeHttpRequests(a->a.requestMatchers(HttpMethod.POST,"/api/v1/rc149-lab/physical-enrollment/challenge","/api/v1/rc149-lab/physical-enrollment/complete").permitAll().anyRequest().denyAll()).build();
    }
}
