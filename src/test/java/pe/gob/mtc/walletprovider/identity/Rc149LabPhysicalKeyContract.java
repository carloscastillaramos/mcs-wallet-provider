package pe.gob.mtc.walletprovider.identity;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.ECGenParameterSpec;
import java.time.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Pure JVM crypto contract with generated synthetic certificates. NOT physical evidence. */
public final class Rc149LabPhysicalKeyContract {
    static final String NONCE="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",APP=Rc149LabPhysicalKeyPolicy.APP;
    static final byte[] SIGNER=new byte[32];static final Instant NOW=Instant.now();static final Clock CLOCK=Clock.fixed(NOW,ZoneOffset.UTC);
    static final X500Name ROOT_NAME=new X500Name("CN=RC149 SYNTHETIC POLICY ROOT");static final X500Name LEAF_NAME=new X500Name("CN=RC149 SYNTHETIC POLICY LEAF");
    static int checks;
    static KeyPair key()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    static ASN1TaggedObject tag(int n,ASN1Encodable v){return new DERTaggedObject(true,n,v);}
    static ASN1Sequence seq(ASN1Encodable... v){return new DERSequence(v);}
    static ASN1Integer i(int n){return new ASN1Integer(n);}
    static ASN1OctetString oct(byte[] v){return new DEROctetString(v);}
    static X509Certificate cert(KeyPair pub,KeyPair signer,boolean ca,ASN1Sequence extension)throws Exception{
        var b=new JcaX509v3CertificateBuilder(ROOT_NAME,BigInteger.valueOf(ca?1:2),Date.from(NOW.minusSeconds(600)),Date.from(NOW.plusSeconds(3600)),ca?ROOT_NAME:LEAF_NAME,pub.getPublic());
        b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints,true,new BasicConstraints(ca));b.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage,true,new KeyUsage(ca?KeyUsage.keyCertSign|KeyUsage.cRLSign:KeyUsage.digitalSignature));if(extension!=null)b.addExtension(new ASN1ObjectIdentifier(Rc149LabPhysicalKeyPolicy.OID),false,extension);
        return new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer.getPrivate())));
    }
    static ASN1Sequence extension(String packageName,byte[] signer,String nonce,int level,int km,boolean locked,boolean generated,boolean purpose,boolean duplicate,boolean extraApp)throws Exception{
        ASN1Encodable pkg=seq(oct(packageName.getBytes(StandardCharsets.US_ASCII)),i(1));ASN1Encodable packages=extraApp?new DERSet(new ASN1Encodable[]{pkg,seq(oct("foreign".getBytes(StandardCharsets.US_ASCII)),i(1))}):new DERSet(pkg);
        var app=tag(709,oct(seq(packages,new DERSet(oct(signer))).getEncoded()));var sw=duplicate?seq(app,app):seq(app);
        var hw=seq(tag(1,new DERSet(i(purpose?2:3))),tag(2,i(3)),tag(3,i(256)),tag(5,new DERSet(i(4))),tag(10,i(1)),tag(702,i(generated?0:2)),tag(704,seq(oct(new byte[32]),ASN1Boolean.getInstance(locked),new ASN1Enumerated(0),oct(new byte[32]))));
        return seq(i(4),new ASN1Enumerated(level),i(4),new ASN1Enumerated(km),oct(nonce.getBytes(StandardCharsets.US_ASCII)),oct(new byte[0]),sw,hw);
    }
    static String hash(Path p)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));}
    static List<String> chain(X509Certificate leaf,X509Certificate root)throws Exception{return List.of(Base64.getEncoder().encodeToString(leaf.getEncoded()),Base64.getEncoder().encodeToString(root.getEncoded()));}
    interface Action{void run()throws Exception;}
    static void denied(Action action)throws Exception{try{action.run();}catch(Exception e){checks++;return;}throw new AssertionError("Unexpected acceptance "+checks);}
    static void eq(Object a,Object b){if(!Objects.equals(a,b))throw new AssertionError("Unexpected result "+a);checks++;}
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("rc149-synthetic-policy-");try{
            var rootKey=key();var holder=key();var root=cert(rootKey,rootKey,true,null);Path roots=dir.resolve("roots.der"),status=dir.resolve("status.txt");Files.write(roots,root.getEncoded());String header="RC149_ANDROID_STATUS_V1\n"+NOW.minusSeconds(60).getEpochSecond()+"\n"+NOW.plusSeconds(600).getEpochSecond()+"\n";Files.writeString(status,header+"ff\n");String signer=HexFormat.of().formatHex(SIGNER);
            var p=new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,hash(status),signer,CLOCK);
            var tee=cert(holder,rootKey,false,extension(APP,SIGNER,NONCE,1,1,true,true,true,false,false));var good=chain(tee,root);eq(p.verify(good,NONCE,holder.getPublic()),"LAB_PHYSICAL_TEE");
            eq(p.verify(chain(cert(holder,rootKey,false,extension(APP,SIGNER,NONCE,2,2,true,true,true,false,false)),root),NONCE,holder.getPublic()),"LAB_PHYSICAL_STRONGBOX");
            denied(()->p.verify(good,"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",holder.getPublic()));denied(()->p.verify(good,NONCE,key().getPublic()));
            for(var ext:List.of(extension("foreign",SIGNER,NONCE,1,1,true,true,true,false,false),extension(APP,new byte[]{1},NONCE,1,1,true,true,true,false,false),extension(APP,SIGNER,NONCE,0,1,true,true,true,false,false),extension(APP,SIGNER,NONCE,1,3,true,true,true,false,false),extension(APP,SIGNER,NONCE,1,1,false,true,true,false,false),extension(APP,SIGNER,NONCE,1,1,true,false,true,false,false),extension(APP,SIGNER,NONCE,1,1,true,true,false,false,false),extension(APP,SIGNER,NONCE,1,1,true,true,true,true,false),extension(APP,SIGNER,NONCE,1,1,true,true,true,false,true)))denied(()->p.verify(chain(cert(holder,rootKey,false,ext),root),NONCE,holder.getPublic()));
            var foreign=key();var foreignRoot=cert(foreign,foreign,true,null);denied(()->p.verify(chain(cert(holder,foreign,false,extension(APP,SIGNER,NONCE,1,1,true,true,true,false,false)),foreignRoot),NONCE,holder.getPublic()));
            denied(()->p.verify(List.of(good.getFirst(),good.getFirst()),NONCE,holder.getPublic()));
            denied(()->new Rc149LabPhysicalKeyPolicy(roots,"0".repeat(64),status,hash(status),signer,CLOCK));
            denied(()->new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,"0".repeat(64),signer,CLOCK));
            Files.writeString(status,header+"2\n");var revoked=new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,hash(status),signer,CLOCK);denied(()->revoked.verify(good,NONCE,holder.getPublic()));
            Files.writeString(status,header+"1\n");var revokedRoot=new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,hash(status),signer,CLOCK);denied(()->revokedRoot.verify(good,NONCE,holder.getPublic()));
            denied(()->new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,hash(status),signer,Clock.fixed(NOW.plusSeconds(601),ZoneOffset.UTC)));
            Files.writeString(status,header+"ff\nff\n");denied(()->new Rc149LabPhysicalKeyPolicy(roots,hash(roots),status,hash(status),signer,CLOCK));
            if(checks!=21)throw new AssertionError("Wrong test count "+checks);
            System.out.println("RC149_PHYSICAL_KEY_POLICY_PASS "+checks+" SYNTHETIC_CERTIFICATES NO_PHYSICAL_ATTESTATION NO_PLAY_VERDICT");
        }finally{try(var files=Files.list(dir)){for(Path p:files.toList())Files.delete(p);}Files.delete(dir);}
    }
}
