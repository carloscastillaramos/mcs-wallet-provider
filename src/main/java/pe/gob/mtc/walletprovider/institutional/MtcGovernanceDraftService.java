package pe.gob.mtc.walletprovider.institutional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(prefix="wallet-provider.portal", name="enabled", havingValue="true")
public class MtcGovernanceDraftService {
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    public MtcGovernanceDraftService(JdbcTemplate jdbc, ObjectMapper mapper) {this.jdbc=jdbc;this.mapper=mapper;}
    public record Draft(long version, Map<String,MtcGovernancePolicy.Rule> rules, String reason, UUID createdBy, OffsetDateTime createdAt) {}
    public record Save(Long expectedVersion, Map<String,MtcGovernancePolicy.Rule> rules, String reason) {}
    public record View(MtcGovernancePolicy.Profile profile, String state, Draft current) {}
    private static MtcGovernancePolicy.Profile profile(String id) {
        try {return MtcGovernancePolicy.profile(id);} catch (IllegalArgumentException ex) {throw new ResponseStatusException(HttpStatus.NOT_FOUND);}
    }
    private static void guard(MtcOperatorAccess.Operator actor) {
        if (actor == null || !actor.canGovern()) throw MtcOperatorAccess.forbidden();
    }
    private Draft read(java.sql.ResultSet r) throws java.sql.SQLException {
        try {return new Draft(r.getLong("version"), mapper.readValue(r.getString("rules"),new TypeReference<Map<String,MtcGovernancePolicy.Rule>>(){}),r.getString("reason"),r.getObject("created_by",UUID.class),r.getObject("created_at",OffsetDateTime.class));}
        catch (JsonProcessingException ex) {throw new IllegalStateException("Invalid governance draft in database",ex);}
    }
    @Transactional(readOnly=true)
    public View current(String id,MtcOperatorAccess.Operator actor) {
        guard(actor);var p=profile(id);
        var rows=jdbc.query("""
            SELECT version,rules,reason,created_by,created_at FROM wallet_provider.wp_governance_draft_version
            WHERE issuer=? AND profile_id=? ORDER BY version DESC LIMIT 1
            """,(rs,n)->read(rs),actor.issuer(),id);
        return new View(p,"DRAFT_NOT_PUBLISHABLE",rows.isEmpty()?new Draft(0,MtcGovernancePolicy.initial(p),null,null,null):rows.getFirst());
    }
    @Transactional(readOnly=true)
    public List<Draft> history(String id,Long before,MtcOperatorAccess.Operator actor) {
        guard(actor);profile(id);
        if (before!=null && before<=0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        return jdbc.query("""
            SELECT version,rules,reason,created_by,created_at FROM wallet_provider.wp_governance_draft_version
            WHERE issuer=? AND profile_id=? AND version < ? ORDER BY version DESC LIMIT 50
            """,(rs,n)->read(rs),actor.issuer(),id,before==null?Long.MAX_VALUE:before);
    }
    // Called only inside an active write transaction, shared with proposal review.
    void lockVersion(String id,MtcOperatorAccess.Operator actor) {
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?,0))",rs->{},actor.issuer()+"|"+id);
    }
    @Transactional
    public View save(String id,Save request,MtcOperatorAccess.Operator actor) {
        guard(actor);var p=profile(id);
        if (request==null || request.expectedVersion()==null || request.expectedVersion()<0 || request.expectedVersion()>=Long.MAX_VALUE-1 || request.reason()==null || request.reason().strip().length()<10 || request.reason().strip().length()>300) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        Map<String,MtcGovernancePolicy.Rule> rules;
        try {rules=MtcGovernancePolicy.validate(p,request.rules());} catch (IllegalArgumentException ex) {throw new ResponseStatusException(HttpStatus.BAD_REQUEST);}
        String payload;
        try {payload=mapper.writeValueAsString(rules);} catch (JsonProcessingException ex) {throw new IllegalStateException("Cannot encode draft",ex);}
        lockVersion(id,actor);
        long next=request.expectedVersion()+1;
        // Atomic optimistic concurrency: same expected version => one insert, never overwrite.
        int count=jdbc.update("""
            INSERT INTO wallet_provider.wp_governance_draft_version(issuer,profile_id,version,rules,reason,created_by)
            SELECT ?,?,?,CAST(? AS jsonb),?,?
            WHERE COALESCE((SELECT max(version) FROM wallet_provider.wp_governance_draft_version WHERE issuer=? AND profile_id=?),0)=?
            ON CONFLICT (issuer,profile_id,version) DO NOTHING
            """,actor.issuer(),id,next,payload,request.reason().strip(),actor.id(),actor.issuer(),id,request.expectedVersion());
        if(count!=1) throw new ResponseStatusException(HttpStatus.CONFLICT);
        return current(id,actor);
    }
}
