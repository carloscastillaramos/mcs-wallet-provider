package pe.gob.mtc.walletprovider.lab;

import java.security.*;
import java.time.*;
import java.util.*;

/** Separate, one-use LAB registration challenges. No institutional attestation. */
public final class LabEnrollmentStore {
    public record Challenge(String challengeId,String nonce,Instant expiresAt) {}
    private record Pending(Challenge challenge,String runId) {}
    private final Map<String,Pending> pending=new HashMap<>();
    private final SecureRandom random=new SecureRandom();
    private final Clock clock;
    private final String domain;
    public LabEnrollmentStore(Clock clock){this(clock,"mtc-lab-register:v1:");}
    LabEnrollmentStore(Clock clock,String domain){this.clock=Objects.requireNonNull(clock);this.domain=Objects.requireNonNull(domain);}
    public static boolean validId(String v){return v!=null && v.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");}
    public synchronized Challenge challenge(String runId){
        if(!validId(runId))throw new IllegalArgumentException("Invalid run");
        Instant now=clock.instant();
        pending.values().removeIf(p->!p.challenge.expiresAt().isAfter(now));
        if(pending.size()>=128)throw new IllegalStateException("Capacity");
        byte[] nonce=new byte[32];random.nextBytes(nonce);
        Challenge c=new Challenge(UUID.randomUUID().toString(),Base64.getUrlEncoder().withoutPadding().encodeToString(nonce),now.plusSeconds(120));
        pending.put(c.challengeId(),new Pending(c,runId));return c;
    }
    public synchronized String verify(String id,String runId,String spki,String signature){
        return verify(id,runId,spki,signature,"");
    }
    synchronized String verify(String id,String runId,String spki,String signature,String suffix){
        Pending p=pending.remove(id);
        if(p==null || !p.runId.equals(runId) || !p.challenge.expiresAt().isAfter(clock.instant()))return null;
        String message=domain+id+":"+p.challenge.nonce()+":"+runId+suffix;
        if(!LabProofStore.verifySignature(message,spki,signature))return null;
        try {
            // Canonical public-key encoding, not the caller's Base64 representation.
            var key=KeyFactory.getInstance("EC").generatePublic(new java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(spki)));
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
        } catch(GeneralSecurityException|IllegalArgumentException e){return null;}
    }
}
