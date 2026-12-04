package pe.gob.mtc.walletprovider.lab;
import java.nio.file.Path;
/** Only exact additional synthetic operations, bound to private supervisor permits. */
final class MtcRc135LabOperations {
    private MtcRc135LabOperations(){}
    static String find(String s){if(s==null)return null;return switch(s){case "mtc-lab-rc135-a-scope"->"credential-rc135-a";case "mtc-lab-rc135-b-scope"->"credential-rc135-b";case "mtc-lab-rc135-e-scope"->"credential-rc135-e";default->null;};}
    static boolean active(Path permit,String run,String scope){String marker=find(scope);return marker!=null&&LabAuthorizationContext.active(permit.resolveSibling(marker),run)&&java.util.List.of("credential-rc135-a","credential-rc135-b","credential-rc135-e").stream().filter(x->!x.equals(marker)).noneMatch(x->present(permit,x));}
    static boolean noCampaign(Path permit){return java.util.List.of("credential-rc135-a","credential-rc135-b","credential-rc135-e").stream().noneMatch(x->present(permit,x));}
    private static boolean present(Path p,String name){return java.nio.file.Files.exists(p.resolveSibling(name),java.nio.file.LinkOption.NOFOLLOW_LINKS);}

}
