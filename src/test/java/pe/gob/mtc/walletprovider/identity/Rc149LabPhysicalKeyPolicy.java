package pe.gob.mtc.walletprovider.identity;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.time.*;
import java.util.*;
import org.bouncycastle.asn1.*;

/** Test-classpath-only trust policy for a physical LAB APK. It is NOT a Play Integrity verdict.
 * Roots and offline status snapshot must be independently provisioned and pinned by the supervisor. */
final class Rc149LabPhysicalKeyPolicy {
    static final String APP="pe.gob.mtc.bdigital.lab.revocation", OID="1.3.6.1.4.1.11129.2.1.17";
    private final Set<TrustAnchor> anchors; private final Set<String> blocked; private final byte[] signer;
    private final Instant until; private final Clock clock;
    private static void require(boolean ok){if(!ok)throw new SecurityException("RC149_LAB_PHYSICAL_KEY_DENIED");}
    static byte[] pinned(Path path,String hash,int max)throws Exception{
        require(path!=null&&Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS)&&hash!=null&&hash.matches("[a-f0-9]{64}")&&Files.size(path)>0&&Files.size(path)<=max);
        byte[] b=Files.readAllBytes(path);require(b.length<=max&&MessageDigest.isEqual(HexFormat.of().parseHex(hash),MessageDigest.getInstance("SHA-256").digest(b)));return b;
    }
    Rc149LabPhysicalKeyPolicy(Path roots,String rootsHash,Path statuses,String statusHash,String signerHash,Clock clock)throws Exception{
        this.clock=Objects.requireNonNull(clock);require(signerHash!=null&&signerHash.matches("[a-f0-9]{64}"));signer=HexFormat.of().parseHex(signerHash);
        var factory=CertificateFactory.getInstance("X.509");var certs=factory.generateCertificates(new ByteArrayInputStream(pinned(roots,rootsHash,131072)));require(!certs.isEmpty()&&certs.size()<=16);
        Set<TrustAnchor> a=new HashSet<>();Set<String> rootPins=new HashSet<>();for(var c:certs){X509Certificate x=(X509Certificate)c;require(x.getBasicConstraints()>=0&&x.getSubjectX500Principal().equals(x.getIssuerX500Principal()));x.verify(x.getPublicKey());require(rootPins.add(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(x.getEncoded()))));a.add(new TrustAnchor(x,null));}anchors=Set.copyOf(a);
        String[] rows=new String(pinned(statuses,statusHash,2*1024*1024),StandardCharsets.US_ASCII).split("\n",-1);
        require(rows.length>=4&&rows[0].equals("RC149_ANDROID_STATUS_V1")&&rows[1].matches("[0-9]{10}")&&rows[2].matches("[0-9]{10}")&&rows[rows.length-1].isEmpty());
        Instant collected=Instant.ofEpochSecond(Long.parseLong(rows[1]));until=Instant.ofEpochSecond(Long.parseLong(rows[2]));require(!collected.isAfter(clock.instant())&&until.isAfter(collected)&&!until.isAfter(collected.plusSeconds(86400))&&until.isAfter(clock.instant()));
        Set<String> serials=new HashSet<>();for(int i=3;i<rows.length-1;i++){require(rows[i].matches("[1-9a-f][0-9a-f]{0,39}")&&serials.add(rows[i]));}blocked=Set.copyOf(serials);
    }
    private static void p256(PublicKey k)throws Exception{
        require(k instanceof ECPublicKey);var ec=(ECPublicKey)k;var p=AlgorithmParameters.getInstance("EC");p.init(new ECGenParameterSpec("secp256r1"));var a=p.getParameterSpec(ECParameterSpec.class);var b=ec.getParams();require(b!=null&&a.getCurve().equals(b.getCurve())&&a.getGenerator().equals(b.getGenerator())&&a.getOrder().equals(b.getOrder())&&a.getCofactor()==b.getCofactor());
    }
    private static Map<Integer,ASN1Encodable> tags(ASN1Sequence s){Map<Integer,ASN1Encodable> m=new HashMap<>();for(var v:s){require(v instanceof ASN1TaggedObject);var t=(ASN1TaggedObject)v;require(m.put(t.getTagNo(),t.getExplicitBaseObject())==null);}return m;}
    private static boolean number(ASN1Encodable a,int expected){return a instanceof ASN1Integer i&&i.getValue().equals(java.math.BigInteger.valueOf(expected));}
    private static boolean singletonNumber(ASN1Encodable a,int expected){return a instanceof ASN1Set s&&s.size()==1&&number(s.getObjectAt(0),expected);}
    String verify(List<String> chain,String nonce,PublicKey expectedKey)throws Exception{
        require(clock.instant().isBefore(until)&&nonce!=null&&nonce.matches("[A-Za-z0-9_-]{43}")&&chain!=null&&chain.size()>=2&&chain.size()<=8);p256(expectedKey);
        var f=CertificateFactory.getInstance("X.509");List<X509Certificate> certs=new ArrayList<>();Set<String> unique=new HashSet<>();
        for(String encoded:chain){require(encoded!=null&&encoded.length()<=32768&&unique.add(encoded));byte[] bytes=Base64.getDecoder().decode(encoded);require(Base64.getEncoder().encodeToString(bytes).equals(encoded));var in=new ByteArrayInputStream(bytes);X509Certificate cert=(X509Certificate)f.generateCertificate(in);require(in.available()==0&&Arrays.equals(cert.getEncoded(),bytes)&&!blocked.contains(cert.getSerialNumber().toString(16)));cert.checkValidity(Date.from(clock.instant()));certs.add(cert);}
        X509Certificate leaf=certs.getFirst();require(leaf.getBasicConstraints()<0&&MessageDigest.isEqual(leaf.getPublicKey().getEncoded(),expectedKey.getEncoded()));boolean[] ku=leaf.getKeyUsage();require(ku!=null&&ku.length>0&&ku[0]);
        if(anchors.stream().anyMatch(a->a.getTrustedCert().equals(certs.getLast())))certs.removeLast();require(!certs.isEmpty());
        PKIXParameters params=new PKIXParameters(anchors);params.setDate(Date.from(clock.instant()));params.setRevocationEnabled(false); // Offline pinned status list, not live OCSP/CRL.
        var result=(PKIXCertPathValidatorResult)CertPathValidator.getInstance("PKIX").validate(f.generateCertPath(certs),params);var anchor=result.getTrustAnchor().getTrustedCert();require(anchor!=null&&!blocked.contains(anchor.getSerialNumber().toString(16)));anchor.checkValidity(Date.from(clock.instant()));
        byte[] ext=leaf.getExtensionValue(OID);require(ext!=null);var desc=ASN1Sequence.getInstance(ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(ext)).getOctets());require(desc.size()==8);
        int att=ASN1Enumerated.getInstance(desc.getObjectAt(1)).getValue().intValueExact(),km=ASN1Enumerated.getInstance(desc.getObjectAt(3)).getValue().intValueExact();require((att==1||att==2)&&(km==1||km==2));
        require(MessageDigest.isEqual(ASN1OctetString.getInstance(desc.getObjectAt(4)).getOctets(),nonce.getBytes(StandardCharsets.US_ASCII)));
        var sw=tags(ASN1Sequence.getInstance(desc.getObjectAt(6)));var hw=tags(ASN1Sequence.getInstance(desc.getObjectAt(7)));
        require(singletonNumber(hw.get(1),2)&&number(hw.get(2),3)&&number(hw.get(3),256)&&singletonNumber(hw.get(5),4)&&number(hw.get(10),1)&&number(hw.get(702),0));
        var boot=ASN1Sequence.getInstance(hw.get(704));require((boot.size()==3||boot.size()==4)&&ASN1Boolean.getInstance(boot.getObjectAt(1)).isTrue()&&ASN1Enumerated.getInstance(boot.getObjectAt(2)).getValue().signum()==0);
        require(sw.containsKey(709)!=hw.containsKey(709));var app=ASN1Sequence.getInstance(ASN1OctetString.getInstance(sw.getOrDefault(709,hw.get(709))).getOctets());require(app.size()==2);var pkgs=ASN1Set.getInstance(app.getObjectAt(0));var digests=ASN1Set.getInstance(app.getObjectAt(1));require(pkgs.size()==1&&digests.size()==1);var pkg=ASN1Sequence.getInstance(pkgs.getObjectAt(0));require(pkg.size()==2&&MessageDigest.isEqual(ASN1OctetString.getInstance(pkg.getObjectAt(0)).getOctets(),APP.getBytes(StandardCharsets.US_ASCII))&&ASN1Integer.getInstance(pkg.getObjectAt(1)).getValue().signum()>0&&MessageDigest.isEqual(ASN1OctetString.getInstance(digests.getObjectAt(0)).getOctets(),signer));
        return att==2&&km==2?"LAB_PHYSICAL_STRONGBOX":"LAB_PHYSICAL_TEE";
    }
}
