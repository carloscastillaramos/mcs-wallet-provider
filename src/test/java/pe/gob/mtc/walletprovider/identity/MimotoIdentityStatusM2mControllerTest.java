package pe.gob.mtc.walletprovider.identity;

import org.junit.jupiter.api.Test;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class MimotoIdentityStatusM2mControllerTest {
    private static final String INSTALL = "2d37c660-9951-4a12-976e-d6a1cdac60e4";
    private static final String THUMB = "A".repeat(43);

    @Test void statusUsesOnlyBoundKeyAndDisablesCache() {
        var service = mock(HolderIdentityStatusService.class);
        var expected = new HolderIdentityStatusService.Status(
            HolderIdentityStatusService.State.ACCREDITED, true, Instant.now());
        when(service.get(INSTALL, THUMB)).thenReturn(expected);
        var controller = new MimotoIdentityStatusM2mController(service);
        var response = controller.status(new MimotoIdentityStatusM2mController.StatusRequest(INSTALL, THUMB));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(expected, response.getBody());
        assertTrue(response.getHeaders().getCacheControl().contains("no-store"));
        verify(service).get(INSTALL, THUMB);
    }

    @Test void eligibilityUsesAccreditedBindingNotEnrollmentStart() {
        var service = mock(HolderIdentityStatusService.class);
        var binding = mock(HolderInstallationBindingVerifier.class);
        var institution = mock(pe.gob.mtc.walletprovider.institutional.InstitutionalAuthorizationService.class);
        when(service.get(INSTALL, THUMB)).thenReturn(new HolderIdentityStatusService.Status(
            HolderIdentityStatusService.State.ACCREDITED, true, Instant.now()));
        when(institution.checkVerifiedInstallation(INSTALL,"PNP")).thenReturn(
            pe.gob.mtc.walletprovider.institutional.InstitutionalAuthorizationService.Decision.ALLOW);
        when(institution.authorizedEntityCodes(INSTALL)).thenReturn(java.util.List.of("PNP"));
        var controller = new MimotoIdentityStatusM2mController(service,binding,institution);
        assertTrue(controller.eligible(new MimotoIdentityStatusM2mController.EligibilityRequest(INSTALL, THUMB,"PNP")).getBody().authorized());
        var result = controller.entities(new MimotoIdentityStatusM2mController.StatusRequest(INSTALL,THUMB));
        assertEquals(java.util.List.of("PNP"),result.getBody().entities());
        assertTrue(result.getHeaders().getCacheControl().contains("no-store"));
        verify(binding,times(2)).verifyActiveInstallationForVerifier(INSTALL,THUMB);
        verify(binding,never()).verifyActiveInstallationForStart(anyString(),anyString());
    }
    @Test void discoveryDoesNotReturnGrantsWhenHolderIsBlocked() {
        var service = mock(HolderIdentityStatusService.class);
        var binding = mock(HolderInstallationBindingVerifier.class);
        var institution = mock(pe.gob.mtc.walletprovider.institutional.InstitutionalAuthorizationService.class);
        when(service.get(INSTALL,THUMB)).thenReturn(new HolderIdentityStatusService.Status(
            HolderIdentityStatusService.State.IDENTITY_BLOCKED,false,Instant.now()));
        var api = new MimotoIdentityStatusM2mController(service,binding,institution);
        assertTrue(api.entities(new MimotoIdentityStatusM2mController.StatusRequest(INSTALL,THUMB)).getBody().entities().isEmpty());
        verifyNoInteractions(institution);
        doThrow(new SecurityException("denied")).when(binding).verifyActiveInstallationForVerifier(INSTALL,THUMB);
        assertThrows(SecurityException.class,()->api.entities(new MimotoIdentityStatusM2mController.StatusRequest(INSTALL,THUMB)));
    }
    @Test void bindingErrorNeverReturnsFalsePositive() {
        var service = mock(HolderIdentityStatusService.class);
        doThrow(new SecurityException("binding denied")).when(service).get(INSTALL, THUMB);
        assertThrows(SecurityException.class, () -> new MimotoIdentityStatusM2mController(service)
            .status(new MimotoIdentityStatusM2mController.StatusRequest(INSTALL, THUMB)));
    }
}
