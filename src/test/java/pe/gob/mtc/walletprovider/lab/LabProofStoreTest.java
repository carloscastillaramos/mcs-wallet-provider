package pe.gob.mtc.walletprovider.lab;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;
import static org.junit.jupiter.api.Assertions.*;

class LabProofStoreTest {
    @Test void noControllerInDevProdOrWithoutExplicitFlag() {
        for (String profiles : new String[]{"dev","prod","local,mtc-lab-v076,prod","local,mtc-lab-v076,dev"}) {
            new ApplicationContextRunner().withUserConfiguration(LabProofController.class)
                .withPropertyValues("spring.profiles.active="+profiles,"MTC_LAB_REMOTE_POP_ENABLED=true")
                .run(ctx -> {assertNull(ctx.getStartupFailure());assertFalse(ctx.containsBean("labProofController"));assertEquals(0,ctx.getBeansOfType(LabProofController.class).size());});
        }
        new ApplicationContextRunner().withUserConfiguration(LabProofController.class)
            .withPropertyValues("spring.profiles.active=local,mtc-lab-v076")
            .run(ctx -> {assertNull(ctx.getStartupFailure());assertEquals(0,ctx.getBeansOfType(LabProofController.class).size());});
    }
    @Test void rejectsNonLocalDatabaseAndProfiles() {
        MockEnvironment env=new MockEnvironment();env.setActiveProfiles("local","mtc-lab-v076");
        env.setProperty("MTC_LAB_LOCAL_ONLY","true");env.setProperty("server.address","127.0.0.1");
        env.setProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db");env.setProperty("spring.datasource.username","mtclab_provider");
        assertDoesNotThrow(()->new LabProofController(env));
        env.setProperty("spring.datasource.url","jdbc:postgresql://remote:5432/db");assertThrows(IllegalStateException.class,()->new LabProofController(env));
        env.setProperty("spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db");env.setActiveProfiles("local","mtc-lab-v076","custom");assertThrows(IllegalStateException.class,()->new LabProofController(env));
    }
}
