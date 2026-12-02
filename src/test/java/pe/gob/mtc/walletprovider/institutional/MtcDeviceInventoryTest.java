package pe.gob.mtc.walletprovider.institutional;

import java.util.List;
import pe.gob.mtc.walletprovider.identity.HolderIdentityCrypto;
import java.util.Base64;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import pe.gob.mtc.walletprovider.lab.LabDeviceInventory;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class MtcDeviceInventoryTest {
    private static HolderIdentityCrypto crypto(){byte[] a=new byte[32],b=new byte[32];Arrays.fill(b,(byte)1);return new HolderIdentityCrypto(Base64.getEncoder().encodeToString(a),Base64.getEncoder().encodeToString(b),1);}
    @Test void maskAndExactIndex(){
        var c=crypto();var q=new MtcDeviceInventory.DocumentQuery("00000001",0);
        assertArrayEquals(c.indexDni("00000001"),MtcDeviceInventory.documentIndex(q,c));
        assertEquals("••••0001",c.maskedDni(c.encryptDni("00000001"),1));
        assertThrows(SecurityException.class,()->c.maskedDni(c.encryptDni("00000001"),2));
        assertThrows(ResponseStatusException.class,()->MtcDeviceInventory.documentIndex(new MtcDeviceInventory.DocumentQuery("123",0),c));
        assertThrows(ResponseStatusException.class,()->MtcDeviceInventory.documentIndex(new MtcDeviceInventory.DocumentQuery("00000001",201),c));
        assertFalse(q.toString().contains("00000001"));
    }
    @Test void exactSearchRequiresSuperAdminBeforeAccess(){
        var access=mock(MtcOperatorAccess.class);var jdbc=mock(JdbcTemplate.class);var token=mock(JwtAuthenticationToken.class);
        when(access.requireSuperAdmin(token)).thenThrow(MtcOperatorAccess.forbidden());
        var q=new MtcDeviceInventory.DocumentQuery("00000001",0);
        assertThrows(ResponseStatusException.class,()->new MtcDeviceInventory(access,jdbc,crypto()).searchDocument(q,token));
        assertThrows(ResponseStatusException.class,()->new LabDeviceInventory(jdbc,access,crypto()).searchDocument(q,token));
        verifyNoInteractions(jdbc);
    }
    @Test void filterBoundsAndExactCharacters(){
        assertEquals(100,MtcDeviceInventory.filter("abc-123",2).offset());
        assertThrows(ResponseStatusException.class,()->MtcDeviceInventory.filter("x' OR 1=1",0));
        assertThrows(ResponseStatusException.class,()->MtcDeviceInventory.filter("",-1));
        assertThrows(ResponseStatusException.class,()->MtcDeviceInventory.filter("",201));
    }
    @Test void pageIsBounded(){
        var row=new MtcDeviceInventory.Device("id","ANDROID_LAB","ANDROID","lab","registered","synthetic","bound",null,0,2L,null,null);
        var result=MtcDeviceInventory.page(java.util.Collections.nCopies(51,row));
        assertEquals(50,result.items().size());assertTrue(result.hasMore());
        assertFalse(MtcDeviceInventory.page(List.of()).hasMore());
    }
    @Test void anonymousCannotQueryInstitutionalOrLab(){
        var access=mock(MtcOperatorAccess.class);var jdbc=mock(JdbcTemplate.class);
        when(access.require(null)).thenThrow(MtcOperatorAccess.forbidden());
        assertThrows(ResponseStatusException.class,()->new MtcDeviceInventory(access,jdbc,crypto()).list("",0,null));
        assertThrows(ResponseStatusException.class,()->new LabDeviceInventory(jdbc,access,crypto()).list("",0,null));
        verifyNoInteractions(jdbc);
    }
    @Test void labWrongDatabaseDeniedBeforeRows(){
        var access=mock(MtcOperatorAccess.class);var jdbc=mock(JdbcTemplate.class);
        var token=mock(JwtAuthenticationToken.class);
        when(jdbc.queryForObject("SELECT current_database()='mtclab_provider_db' AND current_user='mtclab_provider'",Boolean.class)).thenReturn(false);
        assertThrows(ResponseStatusException.class,()->new LabDeviceInventory(jdbc,access,crypto()).list("",0,token));
        verify(access).require(token);verify(jdbc).queryForObject(anyString(),eq(Boolean.class));verifyNoMoreInteractions(jdbc);
    }
    @Test void historyRejectsAnonymousAndInvalidRunBeforeDatabase(){
        var access=mock(MtcOperatorAccess.class);var jdbc=mock(JdbcTemplate.class);
        var inventory=new LabDeviceInventory(jdbc,access,crypto());
        when(access.require(null)).thenThrow(MtcOperatorAccess.forbidden());
        assertThrows(ResponseStatusException.class,()->inventory.history("invalid",null));
        var token=mock(JwtAuthenticationToken.class);
        assertThrows(ResponseStatusException.class,()->inventory.history("x' OR 1=1",token));
        verifyNoInteractions(jdbc);
    }
    @Test void historyRejectsWrongDatabaseBeforeQuery(){
        var access=mock(MtcOperatorAccess.class);var jdbc=mock(JdbcTemplate.class);
        var token=mock(JwtAuthenticationToken.class);
        when(jdbc.queryForObject("SELECT current_database()='mtclab_provider_db' AND current_user='mtclab_provider'",Boolean.class)).thenReturn(false);
        assertThrows(ResponseStatusException.class,()->new LabDeviceInventory(jdbc,access,crypto()).history("77148bcc-3e38-4969-a051-b9870fc2fc63",token));
        verify(access).require(token);verify(jdbc).queryForObject(anyString(),eq(Boolean.class));verifyNoMoreInteractions(jdbc);
    }
}
