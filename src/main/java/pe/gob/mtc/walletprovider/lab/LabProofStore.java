package pe.gob.mtc.walletprovider.lab;

import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.time.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** Isolated proof-of-possession diagnostics. No installation, credential or attestation is issued. */
public final class LabProofStore {
    public record Challenge(String challengeId, String nonce, Instant expiresAt) {}
    private final Map<String, Challenge> pending = new HashMap<>();
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    public LabProofStore(Clock clock) { this.clock = Objects.requireNonNull(clock); }
    public synchronized Challenge challenge() {
        Instant now = clock.instant();
        pending.values().removeIf(c -> !c.expiresAt().isAfter(now));
        if (pending.size() >= 128) throw new IllegalStateException("Lab challenge capacity");
        byte[] nonce = new byte[32]; random.nextBytes(nonce);
        Challenge c = new Challenge(UUID.randomUUID().toString(), Base64.getUrlEncoder().withoutPadding().encodeToString(nonce), now.plusSeconds(120));
        pending.put(c.challengeId(), c);
        return c;
    }
    public synchronized boolean verify(String id, String spki, String signature) {
        // Every attempt consumes the diagnostic challenge, even a bad signature.
        Challenge c = pending.remove(id);
        if (c == null || !c.expiresAt().isAfter(clock.instant())) return false;
        return verifySignature("mtc-lab-pop:v1:"+c.challengeId()+":"+c.nonce(),spki,signature);
    }
    static boolean verifySignature(String message,String spki,String signature) {
        try {
            if (spki == null || signature == null || spki.length()>256 || signature.length()>128) return false;
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(spki)));
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec expected = params.getParameterSpec(ECParameterSpec.class);
            if (!(key instanceof ECPublicKey ec) || !ec.getParams().getCurve().equals(expected.getCurve()) || !ec.getParams().getGenerator().equals(expected.getGenerator()) || !ec.getParams().getOrder().equals(expected.getOrder()) || ec.getParams().getCofactor()!=expected.getCofactor()) return false;
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key);
            verifier.update(message.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(Base64.getUrlDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) { return false; }
    }
}
