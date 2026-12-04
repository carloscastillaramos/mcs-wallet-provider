package pe.gob.mtc.walletprovider.identity;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
class Rc149InstitutionalMdocControllerTest {
    private static final String APP="pe.gob.mtc.wallet",INSTALL="22f4303c-9c70-469c-a0d2-c78147e21bfa";
    private final JdbcTemplate jdbc=mock(JdbcTemplate.class);
    private final HolderIdentityCrypto crypto=new HolderIdentityCrypto(Base64.getEncoder().encodeToString(new byte[32]),Base64.getEncoder().encodeToString("01234567890123456789012345678901".getBytes(java.nio.charset.StandardCharsets.US_ASCII)),1);
    private final Rc149InstitutionalMdocController controller=new Rc149InstitutionalMdocController(jdbc,crypto,APP,true,true,"");
    private Rc149MdocGrant.Grant grant(String op){return new Rc149MdocGrant.Grant(UUID.randomUUID(),"00000000","FIXTURE",op,"MTC_MDL_AB","mtc_driving_license_ab_vc_mdoc","org.iso.18013.5.1.mDL",INSTALL,"A".repeat(43),"B".repeat(43),"nonce","a".repeat(64),Instant.now().plusSeconds(90));}
    @Test void rejectsDigestTamperBeforeDatabase(){var g=grant("MTC_MDL_A");assertThrows(ResponseStatusException.class,()->controller.consume(new Rc149InstitutionalMdocController.Request(g,"0".repeat(64))));verifyNoInteractions(jdbc);}
    @Test void rejectsWrongOperationBeforeDatabase(){var g=grant("MTC_SPECIAL_MDOC_E");assertThrows(ResponseStatusException.class,()->controller.consume(new Rc149InstitutionalMdocController.Request(g,g.contextDigest())));verifyNoInteractions(jdbc);}
    @Test void rejectsMissingInstallationBeforeConsumption(){var g=grant("MTC_MDL_B");when(jdbc.queryForList(anyString(),eq(String.class),eq(INSTALL),eq(APP))).thenReturn(List.of());assertEquals(403,assertThrows(ResponseStatusException.class,()->controller.consume(new Rc149InstitutionalMdocController.Request(g,g.contextDigest()))).getStatusCode().value());verify(jdbc).queryForList(anyString(),eq(String.class),eq(INSTALL),eq(APP));verifyNoMoreInteractions(jdbc);}
    @Test void refusesLifecycleDisabled(){assertThrows(IllegalStateException.class,()->new Rc149InstitutionalMdocController(jdbc,crypto,APP,false,true,""));}
}
