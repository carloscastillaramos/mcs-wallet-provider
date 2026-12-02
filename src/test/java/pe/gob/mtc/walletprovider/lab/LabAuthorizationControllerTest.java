package pe.gob.mtc.walletprovider.lab;

import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import pe.gob.mtc.walletprovider.security.AttestationSigner;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LabAuthorizationControllerTest {
    @TempDir Path tmp;
    private static final String RUN=UUID.randomUUID().toString(),G="a".repeat(64),M="b".repeat(64);
    private MockEnvironment env()throws Exception{
        Path dir=Files.createDirectory(tmp.resolve("android-rc69"));Path permit=dir.resolve("credential-authorization-run");Files.writeString(permit,RUN);Files.setPosixFilePermissions(permit,PosixFilePermissions.fromString("rw-------"));
        var e=new MockEnvironment();e.setActiveProfiles("local","mtc-lab-v076");Map.of("MTC_LAB_LOCAL_ONLY","true","MTC_LAB_REGISTRATION_ENABLED","true","server.address","127.0.0.1","spring.datasource.url","jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db","spring.datasource.username","mtclab_provider","ATTESTATION_ISSUER","mtc-local-lab-v070","MTC_LAB_AUTHORIZATION_PERMIT",permit.toString(),"MTC_LAB_AUTHORIZATION_GATEWAY_SECRET",G,"MTC_LAB_AUTHORIZATION_M2M_SECRET",M).forEach(e::setProperty);return e;
    }
    private Map<String,String> body(){return Map.of("runId",RUN,"credentialThumbprint","a".repeat(43),"nonceHash","a".repeat(64),"proofHash","b".repeat(64),"evidence","abc.def.ghi");}
    @Test void refusesInstitutionalProfile()throws Exception{var e=env();e.setActiveProfiles("prod");assertThrows(IllegalStateException.class,()->new LabAuthorizationController(e,mock(JdbcTemplate.class),mock(AttestationSigner.class)));}
    @Test void onlyDistinctM2mBearerAndOneRowCanReturn204()throws Exception{var e=env();var jdbc=mock(JdbcTemplate.class);var c=new LabAuthorizationController(e,jdbc,mock(AttestationSigner.class));assertEquals(403,c.confirm("Bearer "+G,body()).getStatusCode().value());verifyNoInteractions(jdbc);
        when(jdbc.update(contains("consumed_at IS NULL"),eq(RUN),anyString(),eq(RUN),anyString(),anyString(),anyString())).thenReturn(1,0);
        assertEquals(204,c.confirm("Bearer "+M,body()).getStatusCode().value());assertEquals(403,c.confirm("Bearer "+M,body()).getStatusCode().value());}
    @Test void removedPermitFailsClosedWithoutDatabaseCall()throws Exception{var e=env();var jdbc=mock(JdbcTemplate.class);var c=new LabAuthorizationController(e,jdbc,mock(AttestationSigner.class));Files.delete(Path.of(e.getRequiredProperty("MTC_LAB_AUTHORIZATION_PERMIT")));assertEquals(403,c.confirm("Bearer "+M,body()).getStatusCode().value());verifyNoInteractions(jdbc);}
    @Test void issuanceDisabledOrMissingPermitNeverConsumes()throws Exception{var e=env();var jdbc=mock(JdbcTemplate.class);var body=new HashMap<>(body());body.put("scope","mtc-lab-rc87-sdjwt-scope");assertEquals(403,new LabAuthorizationController(e,jdbc,mock(AttestationSigner.class)).issueConfirm("Bearer "+M,body).getStatusCode().value());e.setProperty("MTC_LAB_ISSUANCE_ENABLED","true");assertEquals(403,new LabAuthorizationController(e,jdbc,mock(AttestationSigner.class)).issueConfirm("Bearer "+M,body).getStatusCode().value());verifyNoInteractions(jdbc);}
    @Test void issuanceRequiresOwnPermitScopeAndOneUse()throws Exception{var e=env();e.setProperty("MTC_LAB_ISSUANCE_ENABLED","true");var file=Path.of(e.getRequiredProperty("MTC_LAB_AUTHORIZATION_PERMIT")).resolveSibling("credential-issuance-run");Files.writeString(file,RUN);Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));var jdbc=mock(JdbcTemplate.class);var c=new LabAuthorizationController(e,jdbc,mock(AttestationSigner.class));var b=new HashMap<>(body());b.put("scope","institutional");assertEquals(403,c.issueConfirm("Bearer "+M,b).getStatusCode().value());b.put("scope","mtc-lab-rc87-sdjwt-scope");assertEquals(403,c.issueConfirm("Bearer "+G,b).getStatusCode().value());verifyNoInteractions(jdbc);// Match all nine bind parameters, including the initial issuance epoch.
        String evidenceHash=LabAuthorizationContext.hash(b.get("evidence"));
        when(jdbc.update(contains("d.renewal_epoch=?"),eq(b.get("proofHash")),eq(RUN),eq(b.get("scope")),eq("initial"),eq(evidenceHash),eq(RUN),eq(b.get("credentialThumbprint")),eq(b.get("nonceHash")),eq(b.get("proofHash")))).thenReturn(1,0);
        assertEquals(204,c.issueConfirm("Bearer "+M,b).getStatusCode().value());
        assertEquals(403,c.issueConfirm("Bearer "+M,b).getStatusCode().value());
        verify(jdbc,times(2)).update(contains("i.status='ACTIVE'"),eq(b.get("proofHash")),eq(RUN),eq(b.get("scope")),eq("initial"),eq(evidenceHash),eq(RUN),eq(b.get("credentialThumbprint")),eq(b.get("nonceHash")),eq(b.get("proofHash")));}
}
