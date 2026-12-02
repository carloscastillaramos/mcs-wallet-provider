package pe.gob.mtc.walletprovider.institutional;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/mtc/portal/governance")
@ConditionalOnProperty(prefix="wallet-provider.portal",name="enabled",havingValue="true")
public class MtcGovernanceController {
    private final MtcOperatorAccess access;
    private final MtcGovernanceDraftService drafts;
    public MtcGovernanceController(MtcOperatorAccess access,MtcGovernanceDraftService drafts) {this.access=access;this.drafts=drafts;}
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String,String>> rejected(ResponseStatusException ex) {return ResponseEntity.status(ex.getStatusCode()).cacheControl(CacheControl.noStore()).body(Map.of("code","GOVERNANCE_REQUEST_REJECTED"));}
    @GetMapping("/profiles")
    public ResponseEntity<List<MtcGovernancePolicy.Profile>> profiles(JwtAuthenticationToken token) {
        access.requireGovernance(token);return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(MtcGovernancePolicy.profiles());
    }
    @GetMapping("/profiles/{id}")
    public ResponseEntity<MtcGovernanceDraftService.View> current(@PathVariable("id") String id,JwtAuthenticationToken token) {return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(drafts.current(id,access.requireGovernance(token)));}
    @GetMapping("/profiles/{id}/history")
    public ResponseEntity<List<MtcGovernanceDraftService.Draft>> history(@PathVariable("id") String id,@RequestParam(name="before",required=false) Long before,JwtAuthenticationToken token) {return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(drafts.history(id,before,access.requireGovernance(token)));}
    @PostMapping("/profiles/{id}/drafts")
    public ResponseEntity<MtcGovernanceDraftService.View> save(@PathVariable("id") String id,@RequestBody JsonNode request,JwtAuthenticationToken token) {
        var actor=access.requireGovernance(token);
        return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(drafts.save(id,parse(request),actor));
    }
    static MtcGovernanceDraftService.Save parse(JsonNode node) {
        try {
            if(node==null||!node.isObject()||node.size()!=3||!node.has("expectedVersion")||!node.has("rules")||!node.has("reason"))throw new IllegalArgumentException();
            var version=node.get("expectedVersion");var rules=node.get("rules");var reason=node.get("reason");
            if(!version.isIntegralNumber()||!version.canConvertToLong()||!rules.isObject()||rules.size()>32||!reason.isTextual())throw new IllegalArgumentException();
            Map<String,MtcGovernancePolicy.Rule> decoded=new LinkedHashMap<>();
            var iterator=rules.fields();
            while(iterator.hasNext()) {
                var entry=iterator.next();var rule=entry.getValue();
                if(!rule.isObject()||rule.size()!=2||!rule.path("presence").isTextual()||!rule.path("disclosure").isTextual())throw new IllegalArgumentException();
                decoded.put(entry.getKey(),new MtcGovernancePolicy.Rule(MtcGovernancePolicy.Presence.valueOf(rule.get("presence").asText()),MtcGovernancePolicy.Disclosure.valueOf(rule.get("disclosure").asText())));
            }
            return new MtcGovernanceDraftService.Save(version.longValue(),decoded,reason.asText());
        } catch (IllegalArgumentException ex) {throw new ResponseStatusException(HttpStatus.BAD_REQUEST);}
    }
}
