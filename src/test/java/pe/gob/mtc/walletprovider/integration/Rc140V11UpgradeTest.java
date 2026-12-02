package pe.gob.mtc.walletprovider.integration;

import java.util.UUID;
import java.util.List;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfEnvironmentVariable(named="WALLET_PG_IT", matches="true")
class Rc140V11UpgradeTest {
    @Test void upgradePreservesExistingRoles() {
        var target=LabPostgresGuard.verify();
        var ds=new DriverManagerDataSource(target.url(),target.user(),target.password());
        var jdbc=new JdbcTemplate(ds);
        assertNull(jdbc.queryForObject("SELECT to_regclass('wallet_provider.flyway_schema_history')::text",String.class));
        Flyway.configure().dataSource(ds).schemas("wallet_provider").defaultSchema("wallet_provider")
            .createSchemas(false).table("flyway_schema_history").locations("classpath:db/migration").target("11").load().migrate();
        UUID admin=UUID.randomUUID(), registrar=UUID.randomUUID(), approver=UUID.randomUUID();
        String issuer="https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Rc140Fixture";
        for (UUID id: List.of(admin,registrar,approver)) {
            jdbc.update("INSERT INTO wallet_provider.wp_mtc_operator(id,issuer,subject,role,status) VALUES (?,?,?,?, 'ACTIVE')",id,issuer,id.toString(),id.equals(admin)?"SUPER_ADMIN":"MESA_DE_PARTES");
            jdbc.update("INSERT INTO wallet_provider.wp_mtc_operator_role(operator_id,role) VALUES (?,?)",id,id.equals(admin)?"SUPER_ADMIN":id.equals(registrar)?"MESA_PARTES_REGISTRADOR":"MESA_PARTES_APROBADOR");
        }
        String snapshot="SELECT operator_id::text || ':' || role || ':' || assigned_at::text FROM wallet_provider.wp_mtc_operator_role ORDER BY operator_id,role";
        var before=jdbc.queryForList(snapshot,String.class);
        var migrationBefore=jdbc.queryForList("SELECT version || ':' || checksum::text FROM wallet_provider.flyway_schema_history WHERE version IS NOT NULL ORDER BY installed_rank",String.class);
        assertEquals(11,migrationBefore.size());
        var all=Flyway.configure().dataSource(ds).schemas("wallet_provider").defaultSchema("wallet_provider")
            .createSchemas(false).table("flyway_schema_history").locations("classpath:db/migration").load();
        assertEquals(2,all.migrate().migrationsExecuted);
        all.validate();
        assertEquals(before,jdbc.queryForList(snapshot,String.class));
        assertEquals(migrationBefore,jdbc.queryForList("SELECT version || ':' || checksum::text FROM wallet_provider.flyway_schema_history WHERE version IS NOT NULL ORDER BY installed_rank LIMIT 11",String.class));
        assertEquals(0L,jdbc.queryForObject("SELECT count(*) FROM wallet_provider.wp_mtc_operator_role WHERE role='GOVERNANCE_ADMIN'",Long.class));
        for(String table:List.of("wp_governance_draft_version","wp_governance_request_policy","wp_governance_policy_review")) {
            assertEquals(0L,jdbc.queryForObject("SELECT count(*) FROM wallet_provider."+table,Long.class));
        }
        assertEquals(0,all.migrate().migrationsExecuted);
        System.out.println("[RC140] V11_TO_V13_EXISTING_ROLES_AND_CHECKSUMS_PRESERVED_PASS");
    }
}
