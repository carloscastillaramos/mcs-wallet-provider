package pe.gob.mtc.walletprovider.deployment;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.mock.env.MockEnvironment;
import static org.mockito.Mockito.*;

class MtcRc149ProductionReleaseContractTest {
    static final String FLAG=MtcDeploymentPolicy.RELEASE_FLAG;
    static final String SD="MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED", MD="MTC_RC149_MDOC_AUTHORIZATION_ENABLED";
    static Map<String,String> enabled(){var m=new HashMap<String,String>();for(String k:MtcDeploymentPolicy.REQUIRED)m.put(k,"true");m.put(FLAG,"true");return m;}
    static String mode(String declared,Map<String,String> m,String... profiles){return MtcDeploymentPolicy.releaseMode(declared,profiles,m::get);}
    static void denied(String declared,Map<String,String> m,String... profiles){assertThrows(IllegalStateException.class,()->mode(declared,m,profiles));}
    @Test void policyContract(){
        var empty=Map.<String,String>of(); var good=enabled();
        assertEquals("DISABLED",mode(null,empty));
        assertEquals("QA",mode(null,empty,"mtc-rc121-qa","rc149-disposable-test-only"));
        assertEquals("QA",mode("QA",empty,"mtc-rc121-qa"));
        for(String p:List.of("local","mtc-lab-secure-auth","mtc-lab-v076"))assertEquals("DISABLED",mode(null,empty,"mtc-rc121-qa",p));
        assertEquals("PRD",mode("PRD",good,"production","mtc-rc149-prd"));
        assertEquals("PRD",mode("PRD",good,"prd","mtc-rc149-prd"));
        denied("PRD",good,"production");denied("PRD",good,"mtc-rc149-prd");denied("QA",good,"production","mtc-rc149-prd");denied(null,good,"production","mtc-rc149-prd");
        denied("PRD",Map.of(SD,"true"),"production");denied("PRD",Map.of(MD,"true"),"production");denied("PRD",empty,"mtc-rc121-qa");
        for(String p:List.of("local","dev","qa","test","lab","default","mtc-lab-v0714","mtc-lab-v076","rc149-physical-test-only","rc149-disposable-test-only","mtc-rc121-qa"))denied("PRD",good,"production","mtc-rc149-prd",p);
        for(String v:List.of("false","invalid")){var bad=enabled();bad.put(FLAG,v);denied("PRD",bad,"production","mtc-rc149-prd");}
        for(String k:MtcDeploymentPolicy.REQUIRED){var bad=enabled();bad.remove(k);denied("PRD",bad,"production","mtc-rc149-prd");}
        for(String k:MtcDeploymentPolicy.LAB_ONLY){var bad=enabled();bad.put(k,"true");denied("PRD",bad,"production","mtc-rc149-prd");}

        System.out.println("RC149_PRD_POLICY_PASS mcs-wallet-provider");
    }
    @Test void actualBeanConditions(){
        Class<?>[] classes={ pe.gob.mtc.walletprovider.identity.Rc121InstitutionalIssuanceController.class,
                pe.gob.mtc.walletprovider.identity.Rc149InstitutionalMdocController.class };
        var condition=new MtcInstitutionalReleaseCondition();var env=new MockEnvironment();var ctx=mock(ConditionContext.class);when(ctx.getEnvironment()).thenReturn(env);
        for(Class<?> type:classes){
            var annotation=type.getAnnotation(Conditional.class);assertNotNull(annotation);assertTrue(Arrays.asList(annotation.value()).contains(MtcInstitutionalReleaseCondition.class));
            var metadata=AnnotationMetadata.introspect(type);
            env.setActiveProfiles("default");assertFalse(condition.matches(ctx,metadata));
            env.setActiveProfiles("mtc-rc121-qa","rc149-disposable-test-only");assertTrue(condition.matches(ctx,metadata));
        }
        for(var e:enabled().entrySet())env.setProperty(e.getKey(),e.getValue());env.setProperty("MTC_DEPLOYMENT_PROFILE","PRD");env.setActiveProfiles("production","mtc-rc149-prd");
        for(Class<?> type:classes)assertTrue(condition.matches(ctx,AnnotationMetadata.introspect(type)));
        env.setProperty(FLAG,"false");for(Class<?> type:classes)assertThrows(IllegalStateException.class,()->condition.matches(ctx,AnnotationMetadata.introspect(type)));
        System.out.println("RC149_PRD_BEAN_CONDITION_PASS mcs-wallet-provider "+classes.length);
    }
}
