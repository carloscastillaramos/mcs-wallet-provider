package pe.gob.mtc.walletprovider.identity;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import pe.gob.mtc.walletprovider.sync.CertifyHolderStatusTransport;

/** Dedicated mobile PoP read endpoint; no credentials, claims or tokens returned. */
@RestController
@RequestMapping("/api/v1/holder-status")
@ConditionalOnProperty(name="WALLET_HOLDER_STATUS_ENABLED",havingValue="true")
public class HolderStatusController {
    private static final Logger LOG=LoggerFactory.getLogger(HolderStatusController.class);
    private final HolderStatusProofService proof;
    private final CertifyHolderStatusTransport transport;
    @Autowired
    public HolderStatusController(HolderStatusProofService proof,
            @Value("${WALLET_CERTIFY_HOLDER_STATUS_TOKEN_URL:}") String token,
            @Value("${WALLET_CERTIFY_HOLDER_STATUS_URL:}") String url,
            @Value("${WALLET_CERTIFY_HOLDER_STATUS_CLIENT_ID:}") String client,
            @Value("${WALLET_CERTIFY_HOLDER_STATUS_CLIENT_SECRET:}") String secret){
        this(proof,new CertifyHolderStatusTransport(token,url,client,secret));
    }
    HolderStatusController(HolderStatusProofService proof,CertifyHolderStatusTransport transport){
        this.proof=proof;this.transport=transport;
    }
    public record Request(String installationId,String challengeId,String proofSignature,List<HolderStatusProofService.Item> items) { }
    public record ResultItem(String format,String reference,String state) { }
    public record Result(String challengeId,String state,String checkedAt,List<ResultItem> items) { }
    @PostMapping("/challenge")
    public ResponseEntity<HolderStatusProofService.ChallengeResponse> challenge(){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(proof.challenge());
    }
    @PostMapping("/check")
    public ResponseEntity<Result> check(@RequestBody Request req) throws Exception {
        var proven=proof.prove(req.installationId(),req.challengeId(),req.proofSignature(),req.items());
        var status=proof.status(proven);
        var state=status.state().name();
        if(!"ACCREDITED".equals(state)||req.items().isEmpty())return result(req,state,status.checkedAt(),List.of());
        String stage="M2M_TRANSPORT";
        try {
            String nonce=UUID.randomUUID().toString();
            JsonNode response=transport.invoke(Map.of("installationId",proven.installationId(),"nonce",nonce,"items",req.items()));
            stage="RESPONSE_SHAPE";
            if(!nonce.equals(response.path("nonce").asText())||!response.path("items").isArray()||response.path("items").size()!=req.items().size())throw new IllegalStateException();
            stage="RESPONSE_TIMESTAMP";
            if(!response.path("checkedAt").isTextual())throw new IllegalStateException();
            Instant checked=Instant.parse(response.path("checkedAt").asText());
            Instant now=Instant.now();if(checked.isBefore(now.minusSeconds(30))||checked.isAfter(now.plusSeconds(5)))throw new IllegalStateException();
            stage="RESPONSE_ITEMS";
            List<ResultItem> output=new ArrayList<>();
            for(int j=0;j<req.items().size();j++){
                var item=req.items().get(j);var node=response.path("items").get(j);String s=node.path("state").asText();
                if(!item.format().equals(node.path("format").asText())||!item.reference().equals(node.path("reference").asText())||!Set.of("ACTIVE","REVOKED","DEVICE_REVOKED","UNKNOWN").contains(s))throw new IllegalStateException();
                output.add(new ResultItem(item.format(),item.reference(),s));
            }
            // Recheck installation after network access, never hold database locks over HTTP.
            stage="INSTALLATION_RECHECK";
            var again=proof.status(proven);
            if(!again.walletAccessAllowed())return result(req,again.state().name(),again.checkedAt(),List.of());
            return result(req,state,checked,List.copyOf(output));
        } catch(SecurityException ex){throw ex;}
        catch(RuntimeException ex){
            LOG.warn("HOLDER_STATUS_UNAVAILABLE stage={}",stage);
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore()).build();
        }
    }
    private static ResponseEntity<Result> result(Request req,String state,Instant checked,List<ResultItem> items){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new Result(req.challengeId(),state,checked.toString(),items));
    }
}
