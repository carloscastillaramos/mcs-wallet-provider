package pe.gob.mtc.walletprovider.institutional;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import java.time.OffsetDateTime;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import static pe.gob.mtc.walletprovider.institutional.MtcGovernanceRequestPolicy.*;
@Service
@ConditionalOnProperty(prefix="wallet-provider.portal",name="enabled",havingValue="true")
public class MtcGovernanceRequestService {
    private final JdbcTemplate jdbc; private final ObjectMapper mapper; private final MtcGovernanceDraftService drafts;
    public MtcGovernanceRequestService(JdbcTemplate jdbc,ObjectMapper mapper,MtcGovernanceDraftService drafts){this.jdbc=jdbc;this.mapper=mapper;this.drafts=drafts;}
    public record Entity(UUID id,String code,String name) {}
    public record Proposal(UUID entityId,Variant variant,Purpose purpose,Long draftVersion,Fields fields,String reason) {}
    public record Review(String decision,String reason) {}
    public record Simulation(List<String> optionalAccepted) {}
    public record View(UUID id,UUID entityId,Variant variant,Purpose purpose,long draftVersion,Fields fields,String reason,UUID createdBy,OffsetDateTime createdAt,String state,UUID decidedBy,String decisionReason,OffsetDateTime decidedAt) {}
    private static final String SELECT="""
        SELECT p.*,r.decision,r.decided_by,r.reason AS decision_reason,r.decided_at FROM wallet_provider.wp_governance_request_policy p LEFT JOIN wallet_provider.wp_governance_policy_review r ON r.policy_id=p.id
        """;
    private static ResponseStatusException bad(){return new ResponseStatusException(HttpStatus.BAD_REQUEST);}
    private static ResponseStatusException conflict(){return new ResponseStatusException(HttpStatus.CONFLICT);}
    private static void guard(MtcOperatorAccess.Operator actor){if(actor==null||!actor.canGovern())throw MtcOperatorAccess.forbidden();}
    private static String reason(String s){if(s==null||s.strip().length()<10||s.strip().length()>300)throw bad();return s.strip();}
    private View row(java.sql.ResultSet r,int n)throws java.sql.SQLException {
        try{return new View(r.getObject("id",UUID.class),r.getObject("entity_id",UUID.class),Variant.valueOf(r.getString("variant")),Purpose.valueOf(r.getString("purpose")),r.getLong("draft_version"),mapper.readValue(r.getString("fields"),Fields.class),r.getString("reason"),r.getObject("created_by",UUID.class),r.getObject("created_at",OffsetDateTime.class),Objects.requireNonNullElse(r.getString("decision"),"PENDING_REVIEW"),r.getObject("decided_by",UUID.class),r.getString("decision_reason"),r.getObject("decided_at",OffsetDateTime.class));}
        catch(com.fasterxml.jackson.core.JsonProcessingException ex){throw new IllegalStateException("Invalid stored policy",ex);}
    }
    @Transactional(readOnly=true)
    public List<Entity> entities(MtcOperatorAccess.Operator actor){guard(actor);return jdbc.query("SELECT id,code,name FROM wallet_provider.wp_entity WHERE status='ACTIVE' ORDER BY code LIMIT 500",(r,n)->new Entity(r.getObject("id",UUID.class),r.getString("code"),r.getString("name")));}
    @Transactional(readOnly=true)
    public List<View> list(MtcOperatorAccess.Operator actor){guard(actor);return jdbc.query(SELECT+" WHERE p.issuer=? ORDER BY p.created_at DESC,p.id LIMIT 100",this::row,actor.issuer());}
    private View find(UUID id,MtcOperatorAccess.Operator actor){return jdbc.query(SELECT+" WHERE p.issuer=? AND p.id=?",this::row,actor.issuer(),id).stream().findFirst().orElseThrow(()->new ResponseStatusException(HttpStatus.NOT_FOUND));}
    private void activeEntity(UUID id){if(id==null||jdbc.query("SELECT id FROM wallet_provider.wp_entity WHERE id=? AND status='ACTIVE' FOR SHARE",(r,n)->r.getObject(1,UUID.class),id).size()!=1)throw bad();}
    private Fields check(Variant variant,long version,Fields fields,MtcOperatorAccess.Operator actor){drafts.lockVersion(variant.profile,actor);var current=drafts.current(variant.profile,actor).current();if(version<=0||version!=current.version())throw conflict();try{return validate(variant,current.rules(),fields);}catch(IllegalArgumentException ex){throw bad();}}
    @Transactional
    public View submit(Proposal p,MtcOperatorAccess.Operator actor){guard(actor);if(p==null||p.variant()==null||p.purpose()==null||p.draftVersion()==null)throw bad();activeEntity(p.entityId());String why=reason(p.reason());var fields=check(p.variant(),p.draftVersion(),p.fields(),actor);UUID id=UUID.randomUUID();String json;try{json=mapper.writeValueAsString(fields);}catch(com.fasterxml.jackson.core.JsonProcessingException ex){throw new IllegalStateException(ex);}
        jdbc.update("INSERT INTO wallet_provider.wp_governance_request_policy(id,issuer,entity_id,variant,purpose,profile_id,draft_version,fields,reason,created_by) VALUES (?,?,?,?,?,?,?,CAST(? AS jsonb),?,?)",id,actor.issuer(),p.entityId(),p.variant().name(),p.purpose().name(),p.variant().profile,p.draftVersion(),json,why,actor.id());return find(id,actor);
    }
    @Transactional
    public View review(UUID id,Review r,MtcOperatorAccess.Operator actor){guard(actor);if(!actor.isSuperAdmin())throw MtcOperatorAccess.forbidden();if(r==null||!Set.of("APPROVED_NOT_PUBLISHED","REJECTED").contains(Objects.requireNonNullElse(r.decision(),"")))throw bad();String why=reason(r.reason());var p=find(id,actor);if(actor.id().equals(p.createdBy()))throw MtcOperatorAccess.forbidden();if(!p.state().equals("PENDING_REVIEW"))throw conflict();if(r.decision().equals("APPROVED_NOT_PUBLISHED")){activeEntity(p.entityId());check(p.variant(),p.draftVersion(),p.fields(),actor);}
        if(jdbc.update("INSERT INTO wallet_provider.wp_governance_policy_review(policy_id,decision,reason,decided_by) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",id,r.decision(),why,actor.id())!=1)throw conflict();return find(id,actor);
    }
    @Transactional(readOnly=true)
    public Map<String,Object> simulatePolicy(UUID id,Simulation input,MtcOperatorAccess.Operator actor){guard(actor);var p=find(id,actor);if(input==null||p.state().equals("REJECTED"))throw bad();try{return Map.of("state","SIMULATION_ONLY","attributes",simulate(p.fields(),input.optionalAccepted()));}catch(IllegalArgumentException ex){throw bad();}}
    @Transactional(readOnly=true)
    public Map<String,Object> metrics(MtcOperatorAccess.Operator actor){guard(actor);var out=new LinkedHashMap<String,Object>();out.put("scope","PROVIDER_ONLY");out.put("draftVersions",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_governance_draft_version WHERE issuer=?",Long.class,actor.issuer()));out.put("pendingReviews",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_governance_request_policy p WHERE issuer=? AND NOT EXISTS(SELECT 1 FROM wallet_provider.wp_governance_policy_review r WHERE r.policy_id=p.id)",Long.class,actor.issuer()));out.put("approvedNotPublished",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_governance_request_policy p JOIN wallet_provider.wp_governance_policy_review r ON r.policy_id=p.id WHERE p.issuer=? AND r.decision='APPROVED_NOT_PUBLISHED'",Long.class,actor.issuer()));
        if(actor.isSuperAdmin()){out.put("activeInstallations",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_installation WHERE status='ACTIVE'",Long.class));out.put("revokedInstallations",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_installation WHERE status='REVOKED'",Long.class));out.put("pendingRevocations",jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_certify_revocation_outbox WHERE delivered_at IS NULL",Long.class));}out.put("issuance","NOT_CONNECTED");out.put("verification","NOT_CONNECTED");return out;
    }
}
