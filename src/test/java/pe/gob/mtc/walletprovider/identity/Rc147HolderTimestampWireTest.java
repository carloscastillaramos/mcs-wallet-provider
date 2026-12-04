package pe.gob.mtc.walletprovider.identity;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import pe.gob.mtc.walletprovider.sync.CertifyHolderStatusTransport;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
class Rc147HolderTimestampWireTest {
 @Test void positiveAndRevokedWireStates() throws Exception { test(false,false); }
 @Test void numericTimestampRejectedWithExplicit503() throws Exception { test(true,false); }
 @Test void upstreamFailureReturnsExplicit503() throws Exception { test(false,true); }
 private void test(boolean numeric,boolean down) throws Exception {
  var proof=mock(HolderStatusProofService.class);var transport=mock(CertifyHolderStatusTransport.class);
  var controller=new HolderStatusController(proof,transport);
  var items=List.of(new HolderStatusProofService.Item("vc+sd-jwt","a".repeat(64)),new HolderStatusProofService.Item("mso_mdoc","b".repeat(64)));
  var req=new HolderStatusController.Request("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","proof",items);
  var proven=new HolderStatusProofService.Proven(req.installationId(),"thumbprint");
  when(proof.prove(req.installationId(),req.challengeId(),req.proofSignature(),items)).thenReturn(proven);
  when(proof.status(proven)).thenReturn(new HolderIdentityStatusService.Status(HolderIdentityStatusService.State.ACCREDITED,true,Instant.now()));
  var mapper=new ObjectMapper();
  when(transport.invoke(anyMap())).thenAnswer(call->{
   if(down)throw new IllegalStateException();
   Map<String,?> body=call.getArgument(0);
   return mapper.valueToTree(Map.of("nonce",body.get("nonce"),"checkedAt",numeric?Instant.now().getEpochSecond():Instant.now().toString(),"items",List.of(Map.of("format",items.get(0).format(),"reference",items.get(0).reference(),"state","REVOKED"),Map.of("format",items.get(1).format(),"reference",items.get(1).reference(),"state","ACTIVE"))));
  });
  var r=controller.check(req);assertTrue(r.getHeaders().getCacheControl().contains("no-store"));
  if(numeric||down){assertEquals(503,r.getStatusCode().value());assertNull(r.getBody());}
  else {assertEquals(200,r.getStatusCode().value());assertEquals("REVOKED",r.getBody().items().get(0).state());assertEquals("ACTIVE",r.getBody().items().get(1).state());assertDoesNotThrow(()->Instant.parse(r.getBody().checkedAt()));verify(proof,times(2)).status(proven);}
 }
}
