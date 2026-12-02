package pe.gob.mtc.walletprovider.institutional;
import java.util.*;
/** Administrative simulation only: never an authorization for a real presentation. */
public final class MtcGovernanceRequestPolicy {
    private MtcGovernanceRequestPolicy() {}
    public enum Variant {
        SD_A("MTCDrivingLicenseACredential_SD_JWT"), SD_B("MTCDrivingLicenseBCredential_SD_JWT"), SD_E("MTCDrivingLicenseECredential_SD_JWT"),
        MDL_A("MTC_MDL_AB"), MDL_B("MTC_MDL_AB"), MDOC_E("MTC_SPECIAL_AUTH_MDOC");
        public final String profile; Variant(String profile){this.profile=profile;}
    }
    public enum Purpose { CONTROL_VIAL, TRAMITE_ADMINISTRATIVO }
    public record Fields(List<String> required,List<String> optional) {}
    private static Set<String> unique(List<String> xs) {
        if(xs==null||xs.size()>32||xs.stream().anyMatch(x->x==null||x.length()>80))throw new IllegalArgumentException("fields");
        Set<String> set=new TreeSet<>(xs);if(set.size()!=xs.size())throw new IllegalArgumentException("duplicates");return set;
    }
    public static Fields validate(Variant variant,Map<String,MtcGovernancePolicy.Rule> rules,Fields fields) {
        if(variant==null||fields==null)throw new IllegalArgumentException("policy");
        var base=MtcGovernancePolicy.validate(MtcGovernancePolicy.profile(variant.profile),rules);
        var required=unique(fields.required());var optional=unique(fields.optional());
        if(required.isEmpty()&&optional.isEmpty()||!Collections.disjoint(required,optional))throw new IllegalArgumentException("selection");
        for(String name:required){var r=base.get(name);if(r==null||r.presence()!=MtcGovernancePolicy.Presence.REQUIRED||r.disclosure()!=MtcGovernancePolicy.Disclosure.REQUIRED_IN_REQUEST)throw new IllegalArgumentException("required");}
        for(String name:optional){var r=base.get(name);if(r==null||(r.presence()!=MtcGovernancePolicy.Presence.REQUIRED&&r.presence()!=MtcGovernancePolicy.Presence.OPTIONAL)||r.disclosure()!=MtcGovernancePolicy.Disclosure.OPTIONAL_IN_REQUEST)throw new IllegalArgumentException("optional");}
        for(var e:base.entrySet())if(e.getValue().disclosure()==MtcGovernancePolicy.Disclosure.REQUIRED_IN_REQUEST&&!required.contains(e.getKey()))throw new IllegalArgumentException("missing required");
        return new Fields(List.copyOf(required),List.copyOf(optional));
    }
    public static List<String> simulate(Fields fields,List<String> acceptedOptional){
        var accepted=unique(acceptedOptional);if(!fields.optional().containsAll(accepted))throw new IllegalArgumentException("extra disclosure");
        var result=new TreeSet<>(fields.required());result.addAll(accepted);return List.copyOf(result);
    }
}
