package pe.gob.mtc.walletprovider.identity;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;
class HolderStatusProofServiceTest {
    private static final String REF="a".repeat(64);
    @Test void proofDomainAndOrderedItems(){
        var a=new HolderStatusProofService.Item("vc+sd-jwt",REF);
        var b=new HolderStatusProofService.Item("mso_mdoc",REF);
        assertEquals("mtc-holder-status:v1:c:n:i:vc+sd-jwt:"+REF+",mso_mdoc:"+REF,HolderStatusProofService.message("c","n","i",List.of(a,b)));
        assertNotEquals(HolderStatusProofService.message("c","n","i",List.of(a,b)),HolderStatusProofService.message("c","n","i",List.of(b,a)));
    }
    @Test void noReferencesForDiagnostic(){assertEquals("",HolderStatusProofService.canonical(List.of()));}
    @Test void duplicatesRejected(){var a=new HolderStatusProofService.Item("vc+sd-jwt",REF);assertThrows(IllegalArgumentException.class,()->HolderStatusProofService.canonical(List.of(a,a)));}
    @Test void malformedRejected(){assertThrows(IllegalArgumentException.class,()->HolderStatusProofService.canonical(List.of(new HolderStatusProofService.Item("vc+sd-jwt","bad"))));}
    @Test void otherFormatsRejected(){assertThrows(IllegalArgumentException.class,()->HolderStatusProofService.canonical(List.of(new HolderStatusProofService.Item("ldp_vc",REF))));}
}
