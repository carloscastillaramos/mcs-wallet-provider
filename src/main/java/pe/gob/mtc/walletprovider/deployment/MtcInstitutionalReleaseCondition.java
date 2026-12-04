package pe.gob.mtc.walletprovider.deployment;

import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/** Uses the same fail-closed policy as the application startup initializer. */
public final class MtcInstitutionalReleaseCondition implements Condition {
    @Override public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        var env = context.getEnvironment();
        return !"DISABLED".equals(MtcDeploymentPolicy.releaseMode(env.getProperty("MTC_DEPLOYMENT_PROFILE"), env.getActiveProfiles(), env::getProperty));
    }
}
