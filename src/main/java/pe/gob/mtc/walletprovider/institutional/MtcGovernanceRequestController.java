package pe.gob.mtc.walletprovider.institutional;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.*;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
@RestController
@RequestMapping("/api/v1/mtc/portal/governance")
@ConditionalOnProperty(prefix="wallet-provider.portal",name="enabled",havingValue="true")
public class MtcGovernanceRequestController {
    private final MtcOperatorAccess access;private final MtcGovernanceRequestService service;private final ObjectMapper mapper;
    public MtcGovernanceRequestController(MtcOperatorAccess access,MtcGovernanceRequestService service,ObjectMapper mapper){this.access=access;this.service=service;this.mapper=mapper;}
    private <T> T parse(JsonNode n,Class<T> type,String... keys){try{if(n==null||!n.isObject()||n.size()!=keys.length)throw new IllegalArgumentException();for(String k:keys)if(!n.hasNonNull(k))throw new IllegalArgumentException();if(n.toString().length()>12000)throw new IllegalArgumentException();return mapper.treeToValue(n,type);}catch(Exception ex){throw new ResponseStatusException(HttpStatus.BAD_REQUEST);}}
    private <T> ResponseEntity<T> ok(T x){return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(x);}
    @ExceptionHandler(ResponseStatusException.class) public ResponseEntity<Map<String,String>> rejected(ResponseStatusException e){return ResponseEntity.status(e.getStatusCode()).cacheControl(CacheControl.noStore()).body(Map.of("code","GOVERNANCE_REQUEST_REJECTED"));}
    @GetMapping("/policy-entities") public ResponseEntity<?> entities(JwtAuthenticationToken token){return ok(service.entities(access.requireGovernance(token)));}
    @GetMapping("/policies") public ResponseEntity<?> list(JwtAuthenticationToken token){return ok(service.list(access.requireGovernance(token)));}
    @GetMapping("/metrics") public ResponseEntity<?> metrics(JwtAuthenticationToken token){return ok(service.metrics(access.requireGovernance(token)));}
    @PostMapping("/policies") public ResponseEntity<?> submit(JwtAuthenticationToken token,@RequestBody JsonNode n){var actor=access.requireGovernance(token);if(!n.path("draftVersion").isIntegralNumber()||!n.path("draftVersion").canConvertToLong()||!n.path("variant").isTextual()||!n.path("purpose").isTextual()||!n.path("reason").isTextual()||!n.path("entityId").isTextual()||!n.path("fields").isObject()||n.path("fields").size()!=2||!strings(n.path("fields").path("required"))||!strings(n.path("fields").path("optional")))throw new ResponseStatusException(HttpStatus.BAD_REQUEST);return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(service.submit(parse(n,MtcGovernanceRequestService.Proposal.class,"entityId","variant","purpose","draftVersion","fields","reason"),actor));}
    @PostMapping("/policies/{id}/review") public ResponseEntity<?> review(JwtAuthenticationToken token,@PathVariable("id") UUID id,@RequestBody JsonNode n){var actor=access.requireSuperAdmin(token);if(!n.path("decision").isTextual()||!n.path("reason").isTextual())throw new ResponseStatusException(HttpStatus.BAD_REQUEST);return ok(service.review(id,parse(n,MtcGovernanceRequestService.Review.class,"decision","reason"),actor));}
    @PostMapping("/policies/{id}/simulate") public ResponseEntity<?> simulate(JwtAuthenticationToken token,@PathVariable("id") UUID id,@RequestBody JsonNode n){var actor=access.requireGovernance(token);if(!strings(n.path("optionalAccepted")))throw new ResponseStatusException(HttpStatus.BAD_REQUEST);return ok(service.simulatePolicy(id,parse(n,MtcGovernanceRequestService.Simulation.class,"optionalAccepted"),actor));}
    private static boolean strings(JsonNode n){if(!n.isArray()||n.size()>32)return false;for(JsonNode x:n)if(!x.isTextual())return false;return true;}
}
