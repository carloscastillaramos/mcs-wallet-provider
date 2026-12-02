package pe.gob.mtc.walletprovider.institutional;

import java.util.*;

/** Fixed candidate vocabulary; never a published configuration or a runtime verifier policy. */
public final class MtcGovernancePolicy {
    private MtcGovernancePolicy() {}
    public enum Presence { UNDECIDED, REQUIRED, OPTIONAL, EXCLUDED }
    public enum Disclosure { UNDECIDED, REQUIRED_IN_REQUEST, OPTIONAL_IN_REQUEST, NOT_ALLOWED }
    public record Rule(Presence presence, Disclosure disclosure) {}
    public record Field(String id, boolean minimumRequired) {}
    public record Profile(String id, String label, String format, String docType, List<Field> fields) {}
    private static List<Field> fields(boolean minimum, String... ids) {
        return Arrays.stream(ids).map(x -> new Field(x, minimum)).toList();
    }
    private static final List<Field> SD = fields(false, "documentNumber", "licenseNumber", "licenseClass", "name", "familyName", "birthDate", "issueDate", "countryId", "additionalInfo", "categories");
    private static final List<Field> MDL = fields(true, "family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country", "issuing_authority", "document_number", "portrait", "driving_privileges", "un_distinguishing_sign");
    // Source attributes only: no approved E namespace, no mapping to wire elements.
    private static final List<Field> E = fields(false, "NTipoDocumento", "additionalInfo", "birthDate", "category", "documentNumber", "documentType", "drivingLicenses", "expiryDate", "firstSurname", "foreignNumberId", "fullName", "issuedDate", "licenseNumber", "name", "renewalDate", "secondSurname");
    private static final List<Profile> PROFILES = List.of(
        new Profile("MTCDrivingLicenseACredential_SD_JWT", "Clase A", "vc+sd-jwt", null, SD),
        new Profile("MTCDrivingLicenseBCredential_SD_JWT", "Clase B", "vc+sd-jwt", null, SD),
        new Profile("MTCDrivingLicenseECredential_SD_JWT", "Especial", "vc+sd-jwt", null, SD),
        new Profile("MTC_MDL_AB", "Clases A y B (perfil compartido)", "mso_mdoc", "org.iso.18013.5.1.mDL", MDL),
        new Profile("MTC_SPECIAL_AUTH_MDOC", "Especial (atributos fuente, sin mapeo aprobado)", "mso_mdoc", null, E));
    public static List<Profile> profiles() { return PROFILES; }
    public static Profile profile(String id) {
        return PROFILES.stream().filter(p -> p.id().equals(id)).findFirst().orElseThrow(() -> new IllegalArgumentException("profile"));
    }
    public static Map<String,Rule> initial(Profile p) {
        Map<String,Rule> rules = new LinkedHashMap<>();
        for (Field f : p.fields()) rules.put(f.id(), new Rule(f.minimumRequired() ? Presence.REQUIRED : Presence.UNDECIDED, Disclosure.UNDECIDED));
        return Collections.unmodifiableMap(rules);
    }
    public static Map<String,Rule> validate(Profile p, Map<String,Rule> rules) {
        if (rules == null || !rules.keySet().equals(initial(p).keySet())) throw new IllegalArgumentException("fields");
        Map<String,Rule> normalized = new LinkedHashMap<>();
        for (Field f : p.fields()) {
            Rule r = rules.get(f.id());
            if (r == null || r.presence() == null || r.disclosure() == null) throw new IllegalArgumentException("rule");
            if (f.minimumRequired() && r.presence() != Presence.REQUIRED) throw new IllegalArgumentException("minimum");
            if (r.presence() == Presence.EXCLUDED && r.disclosure() != Disclosure.NOT_ALLOWED && r.disclosure() != Disclosure.UNDECIDED) throw new IllegalArgumentException("excluded");
            if (r.disclosure() == Disclosure.REQUIRED_IN_REQUEST && r.presence() != Presence.REQUIRED) throw new IllegalArgumentException("required disclosure without required presence");
            normalized.put(f.id(), r);
        }
        return Collections.unmodifiableMap(normalized);
    }
}
