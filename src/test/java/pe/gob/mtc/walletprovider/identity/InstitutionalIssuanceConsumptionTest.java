package pe.gob.mtc.walletprovider.identity;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import java.time.Instant;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class InstitutionalIssuanceConsumptionTest {
    private final JdbcTemplate jdbc=mock(JdbcTemplate.class);
    private final HolderIdentityCrypto crypto=new HolderIdentityCrypto(Base64.getEncoder().encodeToString(new byte[32]),Base64.getEncoder().encodeToString("01234567890123456789012345678901".getBytes(java.nio.charset.StandardCharsets.US_ASCII)),1);
    private final InstitutionalIssuanceConsumption candidate=new InstitutionalIssuanceConsumption(jdbc,crypto,"pe.example.institutional.test");
    @Test void rejectsInvalidInputsWithoutDatabase(){
        assertThrows(SecurityException.class,()->candidate.consume("bad","nonce","99999999",UUID.randomUUID(),"a".repeat(64),Instant.now().plusSeconds(60),"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","a".repeat(64)));
        assertThrows(SecurityException.class,()->candidate.consume("a".repeat(43),"nonce","bad",UUID.randomUUID(),"a".repeat(64),Instant.now().plusSeconds(60),"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","a".repeat(64)));
        assertThrows(SecurityException.class,()->candidate.consume("a".repeat(43),"nonce","99999999",UUID.randomUUID(),"a".repeat(64),Instant.now().minusSeconds(1),"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","a".repeat(64)));
        verifyNoInteractions(jdbc);
    }
    @Test void labAppIdentifierRejected(){
        assertThrows(SecurityException.class,()->new InstitutionalIssuanceConsumption(jdbc,crypto,"pe.gob.mtc.bdigital.lab.revocation"));
    }
    @Test void noEligibleRowOrConsumedGrantDenies(){
        when(jdbc.queryForList(anyString(),eq(String.class),any(Object[].class))).thenReturn(List.of());
        assertThrows(SecurityException.class,()->candidate.consume("a".repeat(43),"nonce","99999999",UUID.randomUUID(),"a".repeat(64),Instant.now().plusSeconds(60),"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","a".repeat(64)));
    }
    @Test void returnsOnlyInstallationFromAtomicConsumption(){
        String installation="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        when(jdbc.queryForList(contains("ON CONFLICT DO NOTHING RETURNING installation_id"),eq(String.class),any(Object[].class))).thenReturn(List.of(installation));
        assertEquals(installation,candidate.consume("a".repeat(43),"nonce","99999999",UUID.randomUUID(),"a".repeat(64),Instant.now().plusSeconds(60),"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","a".repeat(64)));
    }
}
