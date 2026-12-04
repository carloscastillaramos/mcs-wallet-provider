package pe.gob.mtc.walletprovider.deployment;

import java.util.*;
import java.util.function.Function;

/** Pure, allowlisted startup policy; never returns property values other than booleans. */
final class MtcDeploymentPolicy {
    static final List<String> REQUIRED = List.of("wallet.cognito.enabled", "wallet-provider.portal.enabled", "wallet-provider.verifier-m2m.enabled", "wallet-provider.identity.enabled", "WALLET_IDENTITY_ENABLED", "wallet-provider.identity.mimoto-m2m.enabled", "wallet-provider.identity.certify-m2m.enabled", "wallet-provider.identity.credential-binding.enabled", "WALLET_IDENTITY_KEY_ATTESTATION_REQUIRED", "WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED", "WALLET_HOLDER_STATUS_ENABLED", "MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED", "mtc.verifier.recheck.enabled");
    static final List<String> OPTIONAL = List.of("MTC_RC149_MDOC_AUTHORIZATION_ENABLED", "wallet-provider.diagnostics-sync.enabled");
    static final List<String> LAB_ONLY = List.of("MTC_LAB_LOCAL_ONLY", "MTC_LAB_AUTHORIZATION_ENABLED", "MTC_LAB_ISSUANCE_ENABLED", "MTC_LAB_REGISTRATION_ENABLED", "MTC_LAB_REMOTE_POP_ENABLED", "MTC_LAB_RENEWAL_ENABLED", "MTC_LAB_CERTIFY_M2M_ENABLED", "MTC_LAB_VERIFIER_M2M_ENABLED");
    static String flag(String raw) {
        if (raw == null) return "UNSET";
        if ("true".equalsIgnoreCase(raw)) return "ENABLED";
        if ("false".equalsIgnoreCase(raw)) return "DISABLED";
        return "INVALID";
    }
    static String profile(String declared, String[] active, boolean kubernetes, boolean committed) {
        String profile = declared == null ? "UNSPECIFIED" : declared.toUpperCase(Locale.ROOT);
        if (!Set.of("UNSPECIFIED", "LOCAL", "LAB", "QA", "PRD").contains(profile))
            throw new IllegalStateException("MTC_CONFIGURATION_ACCEPTANCE FAIL INVALID_DEPLOYMENT_PROFILE");
        for (String p : active) {
            String a = p.toUpperCase(Locale.ROOT);
            if ((a.equals("QA") || a.equals("PRD") || a.equals("PROD") || a.equals("PRODUCTION")) &&
                !profile.equals(a.equals("QA") ? "QA" : "PRD"))
                throw new IllegalStateException("MTC_CONFIGURATION_ACCEPTANCE FAIL PROFILE_MISMATCH");
            if ((a.equals("LAB") || a.startsWith("MTC-LAB") || a.equals("LOCAL")) && institutional(profile))
                throw new IllegalStateException("MTC_CONFIGURATION_ACCEPTANCE FAIL LAB_PROFILE_IN_AWS");
        }
        if ((kubernetes || committed) && !institutional(profile))
            throw new IllegalStateException("MTC_CONFIGURATION_ACCEPTANCE FAIL INSTITUTIONAL_PROFILE_REQUIRED");
        return profile;
    }

    static final String RELEASE_FLAG = "MTC_RC149_INSTITUTIONAL_RELEASE_ENABLED";
    static final String RELEASE_PROFILE = "mtc-rc149-prd";
    /** Pure gate shared by startup and the actual Spring bean conditions. Old QA
     * fixtures remain supported outside PRD. A PRD request with mismatched controls
     * throws, rather than silently creating a partially wired issuance circuit. */
    static String releaseMode(String declared, String[] active, Function<String,String> read) {
        Set<String> profiles = new HashSet<>(Arrays.asList(active));
        boolean prod = profiles.stream().anyMatch(p -> Set.of("prd","prod","production").contains(p.toLowerCase(Locale.ROOT)));
        boolean prd = prod || "PRD".equalsIgnoreCase(declared);
        boolean marker = profiles.contains(RELEASE_PROFILE);
        boolean legacy = profiles.contains("mtc-rc121-qa");
        String release = flag(read.apply(RELEASE_FLAG));
        boolean feature = "ENABLED".equals(flag(read.apply("MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED"))) ||
            "ENABLED".equals(flag(read.apply("MTC_RC149_MDOC_AUTHORIZATION_ENABLED")));
        if ("INVALID".equals(release)) throw releaseDenied();
        if (marker || "ENABLED".equals(release) || (prd && (legacy || feature))) {
            if (!prod || !"PRD".equalsIgnoreCase(declared) || !marker || !"ENABLED".equals(release) || legacy ||
                profiles.stream().map(p -> p.toLowerCase(Locale.ROOT)).anyMatch(p ->
                    Set.of("local","dev","qa","test","lab","default").contains(p) || p.startsWith("mtc-lab") || p.contains("test-only") || p.startsWith("rc149-disposable"))) throw releaseDenied();
            if (!failures(read).isEmpty()) throw releaseDenied();

            return "PRD";
        }
        if (legacy && !prd && !profiles.contains("local") && !profiles.contains("mtc-lab-secure-auth") && !profiles.contains("mtc-lab-v076")) return "QA";
        return "DISABLED";
    }
    private static IllegalStateException releaseDenied() {
        return new IllegalStateException("MTC_RC149_INSTITUTIONAL_RELEASE_DENIED");
    }
    static boolean institutional(String p) { return p.equals("QA") || p.equals("PRD"); }
    static List<String> failures(Function<String,String> read) {
        List<String> bad = new ArrayList<>();
        for (String k : REQUIRED) if (!flag(read.apply(k)).equals("ENABLED")) bad.add(k);
        for (String k : LAB_ONLY) if (!Set.of("UNSET","DISABLED").contains(flag(read.apply(k)))) bad.add(k);
        for (String k : OPTIONAL) if (flag(read.apply(k)).equals("INVALID")) bad.add(k);
        return bad;
    }
}
