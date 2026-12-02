package pe.gob.mtc.walletprovider.lab;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LabPhysicalInstallationTest {
    @Test void deniesInvalidKeyBeforeDatabase() {
        JdbcTemplate jdbc=mock(JdbcTemplate.class);
        assertFalse(LabPhysicalInstallation.register(jdbc,UUID.randomUUID().toString(),"0".repeat(64),"invalid"));
        assertFalse(LabPhysicalInstallation.register(jdbc,"invalid","0".repeat(64),"invalid"));
        verifyNoInteractions(jdbc);
    }
    @Test void onlyExistingActiveExactKeyCanBeReused() throws Exception {
        var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));var k=g.generateKeyPair().getPublic();
        String spki=Base64.getEncoder().encodeToString(k.getEncoded()),fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(k.getEncoded())),run=UUID.randomUUID().toString();
        JdbcTemplate jdbc=mock(JdbcTemplate.class);
        when(jdbc.queryForObject(contains("i.status='ACTIVE'"),eq(Integer.class),eq(fp),eq(run),eq(LabPhysicalInstallation.APP))).thenReturn(1,0);
        assertTrue(LabPhysicalInstallation.register(jdbc,run,fp,spki));
        assertFalse(LabPhysicalInstallation.register(jdbc,run,fp,spki));
        assertFalse(LabPhysicalInstallation.register(jdbc,run,"0".repeat(64),spki));
        verify(jdbc,times(2)).queryForObject(contains("i.status='ACTIVE'"),eq(Integer.class),eq(fp),eq(run),eq(LabPhysicalInstallation.APP));
        verify(jdbc).update(contains("WITH installed AS"),eq(run),eq(fp),contains("BEGIN PUBLIC KEY"),eq(LabPhysicalInstallation.APP),eq(fp),eq(run),eq(run),eq(fp),eq(fp));
    }
    @Test void onlyLinkedActiveInstallationIsEligible() {
        assertTrue(LabPhysicalInstallation.ACTIVE.contains("i.id=r.last_run_id"));
        assertTrue(LabPhysicalInstallation.ACTIVE.contains("i.key_id=r.key_sha256"));
        assertTrue(LabPhysicalInstallation.ACTIVE.contains("i.status='ACTIVE'"));
        assertTrue(LabPhysicalInstallation.ACTIVE.contains("r.portal_installation_id IS NULL"));
        assertFalse(LabPhysicalInstallation.armed(null,UUID.randomUUID().toString()));
    }
}
