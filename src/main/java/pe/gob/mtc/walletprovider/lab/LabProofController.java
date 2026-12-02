package pe.gob.mtc.walletprovider.lab;

import java.time.Clock;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@Profile("mtc-lab-v076 & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="MTC_LAB_REMOTE_POP_ENABLED", havingValue="true")
@RequestMapping("/api/v1/lab/android/pop")
public class LabProofController {
    private final LabProofStore store = new LabProofStore(Clock.systemUTC());
    public LabProofController(Environment env) {
        if (!new java.util.HashSet<>(java.util.Arrays.asList(env.getActiveProfiles())).equals(java.util.Set.of("local","mtc-lab-v076")) ||
            !"true".equals(env.getProperty("MTC_LAB_LOCAL_ONLY")) ||
            !"127.0.0.1".equals(env.getProperty("server.address")) ||
            !"jdbc:postgresql://127.0.0.1:55440/mtclab_provider_db".equals(env.getProperty("spring.datasource.url")) ||
            !"mtclab_provider".equals(env.getProperty("spring.datasource.username"))) {
            throw new IllegalStateException("Lab proof isolation required");
        }
    }
    @PostMapping("/challenge")
    public ResponseEntity<?> challenge(@RequestBody Map<String,String> body) {
        if (!Map.of("purpose","LAB_POP").equals(body)) return ResponseEntity.badRequest().body(Map.of("status","DENIED"));
        try { return ResponseEntity.ok(store.challenge()); }
        catch (IllegalStateException e) { return ResponseEntity.status(429).body(Map.of("status","LIMITED")); }
    }
    @PostMapping("/verify")
    public ResponseEntity<?> verify(@RequestBody Map<String,String> body) {
        if (!body.keySet().equals(java.util.Set.of("challengeId","publicKeySpki","proofSignature")) || body.values().stream().anyMatch(java.util.Objects::isNull)) return ResponseEntity.badRequest().body(Map.of("status","DENIED"));
        boolean valid = store.verify(body.get("challengeId"),body.get("publicKeySpki"),body.get("proofSignature"));
        return ResponseEntity.status(valid?200:403).body(Map.of("status",valid?"PROOF_VALID_ONLY":"PROOF_REJECTED"));
    }
}
