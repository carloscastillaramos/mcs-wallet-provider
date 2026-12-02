package pe.gob.mtc.walletprovider.lab;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
@Configuration(proxyBeanMethods=false)
@Profile("mtc-lab-v076 & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="MTC_LAB_REGISTRATION_ENABLED",havingValue="true")
public class LabEnrollmentSecurity {
    @Bean @Order(2)
    SecurityFilterChain labEnrollmentChain(HttpSecurity http)throws Exception{
        return http.securityMatcher("/api/v1/lab/android/registration/**")
          .csrf(c->c.disable()).sessionManagement(s->s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
          .authorizeHttpRequests(a->a.requestMatchers(HttpMethod.POST,"/api/v1/lab/android/registration/challenge","/api/v1/lab/android/registration/register","/api/v1/lab/android/registration/accreditation/challenge","/api/v1/lab/android/registration/accreditation/confirm","/api/v1/lab/android/registration/access/challenge","/api/v1/lab/android/registration/access/confirm","/api/v1/lab/android/registration/binding/challenge","/api/v1/lab/android/registration/binding/confirm","/api/v1/lab/android/registration/authorization/evidence","/api/v1/lab/android/registration/authorization/confirm","/api/v1/lab/android/registration/authorization/issue-evidence","/api/v1/lab/android/registration/authorization/issue-confirm")
            .access((auth,ctx)->new org.springframework.security.authorization.AuthorizationDecision("127.0.0.1".equals(ctx.getRequest().getRemoteAddr())))
            .anyRequest().denyAll()).build();
    }
}
