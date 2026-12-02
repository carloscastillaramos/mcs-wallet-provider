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
@ConditionalOnProperty(name="MTC_LAB_REMOTE_POP_ENABLED", havingValue="true")
public class LabProofSecurity {
    @Bean @Order(1)
    SecurityFilterChain labProofChain(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/v1/lab/android/pop/**")
            .csrf(c -> c.disable()).sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.POST,"/api/v1/lab/android/pop/challenge","/api/v1/lab/android/pop/verify")
                .access((auth,ctx) -> new org.springframework.security.authorization.AuthorizationDecision("127.0.0.1".equals(ctx.getRequest().getRemoteAddr())))
                .anyRequest().denyAll()).build();
    }
}
