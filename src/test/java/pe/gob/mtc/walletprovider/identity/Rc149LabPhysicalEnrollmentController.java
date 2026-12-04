package pe.gob.mtc.walletprovider.identity;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

/** No route in the production artifact. Loopback only, signed challenge and independent PKIX policy. */
@RestController
@Profile("rc149-physical-test-only & !local & !dev & !qa & !prod & !production")
@ConditionalOnProperty(name="RC149_PHYSICAL_ENROLLMENT_TEST_ONLY",havingValue="true")
@RequestMapping("/api/v1/rc149-lab/physical-enrollment")
class Rc149LabPhysicalEnrollmentController {
    private final Rc149LabPhysicalEnrollmentAuthority authority;
    Rc149LabPhysicalEnrollmentController(Rc149LabPhysicalEnrollmentAuthority authority){this.authority=authority;}
    private static void local(HttpServletRequest r){if(!r.isSecure()||!"127.0.0.1".equals(r.getRemoteAddr()))throw new SecurityException("RC149 LAB only");}
    @PostMapping("/challenge") ResponseEntity<?> challenge(@RequestBody Map<String,String> body,HttpServletRequest r){try{local(r);if(body==null||!body.keySet().equals(java.util.Set.of("runId")))throw new SecurityException();return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(authority.challenge(body.get("runId")));}catch(Exception ex){return denied();}}
    @PostMapping("/complete") ResponseEntity<?> complete(@RequestBody Rc149LabPhysicalEnrollmentAuthority.Completion body,HttpServletRequest r){try{local(r);return ResponseEntity.status(201).cacheControl(CacheControl.noStore()).body(authority.complete(body));}catch(Exception ex){return denied();}}
    private static ResponseEntity<?> denied(){return ResponseEntity.status(403).cacheControl(CacheControl.noStore()).body(Map.of("error","RC149_LAB_PHYSICAL_ENROLLMENT_DENIED"));}
}
