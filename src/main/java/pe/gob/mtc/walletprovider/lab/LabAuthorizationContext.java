package pe.gob.mtc.walletprovider.lab;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

final class LabAuthorizationContext {
    static final String PURPOSE="SYNTHETIC_LAB_AUTHORIZATION_DIAGNOSTIC_ONLY";
    static final String AUD="urn:mtc:lab:rc94:certify-diagnostic";
    static final String ISSUE_PURPOSE="SYNTHETIC_LAB_ISSUANCE_ONLY";
    static final String ISSUE_AUD="urn:mtc:lab:rc96:certify-issuance";
    static boolean issuanceScope(String s){return "mtc-lab-rc87-sdjwt-scope".equals(s)||"mtc-lab-rc87-mdoc-scope".equals(s)||MtcRc135LabOperations.find(s)!=null;}
    static Path issuancePermit(Path diagnostic){return diagnostic.resolveSibling("credential-issuance-run");}
    static final String ISS="mtc-local-lab-v070";
    static boolean secret(String value){return value!=null&&value.matches("[a-f0-9]{64}");}
    static boolean bearer(String header,String secret){return header!=null&&secret(secret)&&MessageDigest.isEqual(header.getBytes(StandardCharsets.US_ASCII),("Bearer "+secret).getBytes(StandardCharsets.US_ASCII));}
    static boolean run(String s){return s!=null&&s.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");}
    static boolean nonce(String s){return s!=null&&s.matches("[A-Za-z0-9._~-]{8,512}");}
    static boolean compact(String s){return s!=null&&s.length()<=16384&&s.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");}
    static String hash(String s){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));}catch(Exception ex){throw new IllegalStateException();}}
    static Path permitPath(String s){
        Path p=Path.of(s);if(!p.isAbsolute()||!p.normalize().equals(p)||!p.startsWith("/tmp")||!p.getFileName().toString().equals("credential-authorization-run")||!p.getParent().getFileName().toString().equals("android-rc69"))throw new IllegalStateException("Invalid LAB permit path");return p;
    }
    static boolean active(Path p,String run){
        try{if(!run(run)||!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)||!p.toRealPath().equals(p)||Files.size(p)!=36||Files.exists(p.getParent().getParent().resolve("stop"))||!Files.getPosixFilePermissions(p,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rw-------"))||!Files.getOwner(p).equals(Files.getOwner(p.getParent())))return false;
            Instant modified=Files.getLastModifiedTime(p,LinkOption.NOFOLLOW_LINKS).toInstant(),now=Instant.now();return !modified.isAfter(now)&&!modified.isBefore(now.minusSeconds(360))&&Files.readString(p).equals(run);
        }catch(Exception e){return false;}
    }
}
