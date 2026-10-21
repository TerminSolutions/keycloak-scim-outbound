package es.diegosr.keycloak_scim_outbound.sync;

import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.ReadOnlyUserModelDelegate;
import org.keycloak.models.utils.StorageUnavailableUserModelDelegate;
import org.keycloak.models.utils.UserModelDelegate;
import java.util.Map;
import static es.diegosr.keycloak_scim_outbound.TestSupport.component;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class SourceAvailabilityTest {
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);

    @Test void transientFailureIsRecognizedThroughNestedDelegates() {
        var failed = new StorageUnavailableUserModelDelegate(user, name -> new IllegalStateException("offline"));
        assertTrue(SourceAvailability.unavailable(realm, "local-id", new UserModelDelegate(failed)));
        assertFalse(failed.isEnabled());
    }
    @Test void ordinaryReadOnlyOrDisabledUsersAreNotMistakenForAnOutage() {
        assertFalse(SourceAvailability.unavailable(realm, "local-id", new ReadOnlyUserModelDelegate(user, false)));
        assertFalse(SourceAvailability.unavailable(realm, "local-id", user));
        assertFalse(SourceAvailability.unavailable(realm, "local-id", null));
    }
    @Test void missingOrDisabledExternalStorageCannotEstablishUserAbsence() {
        assertTrue(SourceAvailability.unavailable(realm, "f:ldap:external-id", null));
        when(realm.getComponent("ldap")).thenReturn(component("ldap", Map.of("enabled", "false")));
        assertTrue(SourceAvailability.unavailable(realm, "f:ldap:external-id", null));
        when(realm.getComponent("ldap")).thenReturn(component("ldap", Map.of()));
        assertFalse(SourceAvailability.unavailable(realm, "f:ldap:external-id", null));
    }
    @Test void importedUserAlsoChecksItsFederationLink() {
        when(user.getFederationLink()).thenReturn("ldap");
        assertTrue(SourceAvailability.unavailable(realm, "local-id", user));
        when(realm.getComponent("ldap")).thenReturn(component("ldap", Map.of()));
        assertFalse(SourceAvailability.unavailable(realm, "local-id", user));
    }
    @Test void cyclicDelegatesFailClosed() {
        UserModelDelegate delegate = new UserModelDelegate(null) {
            @Override public UserModel getDelegate() { return this; }
        };
        assertTrue(SourceAvailability.unavailable(realm, "local-id", delegate));
    }
}
