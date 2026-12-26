package es.diegosr.keycloak_scim_outbound.ldapsync;

import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LdapSyncNotifierMapperTest {
    @Test void importsQueueFreshUsersAndGroupsWithoutReadingOrWritingReadonlyAttributes() {
        KeycloakSession session = mock(KeycloakSession.class); RealmModel realm = mock(RealmModel.class);
        UserModel user = mock(UserModel.class); when(user.getId()).thenReturn("source");
        var target = es.diegosr.keycloak_scim_outbound.TestSupport.component("target", java.util.Map.of("syncGroups", "true"));
        when(realm.getComponentsStream()).thenAnswer(i -> java.util.stream.Stream.of(target));
        try (var construction = mockConstruction(es.diegosr.keycloak_scim_outbound.sync.ScimQueue.class)) {
            new LdapSyncNotifierMapper(session, null).onImportUserFromLDAP(null, user, realm, true);
            var queue = construction.constructed().get(0);
            verify(queue).refreshUser(realm, target, "source"); verify(queue).directoryRefresh(realm, target);
        }
        verify(user).getId(); verifyNoMoreInteractions(user);
    }
    @Test void directorySweepDefersReadsAndSkipsInvalidTargets() {
        var session = mock(KeycloakSession.class);
        var realm = mock(RealmModel.class);
        var bad = es.diegosr.keycloak_scim_outbound.TestSupport.component("a", java.util.Map.of("token", ""));
        var good = es.diegosr.keycloak_scim_outbound.TestSupport.component("b", java.util.Map.of());
        when(realm.getComponentsStream()).thenReturn(java.util.stream.Stream.of(bad, good));
        try (var construction = mockConstruction(es.diegosr.keycloak_scim_outbound.sync.ScimQueue.class)) {
            new LdapSyncNotifierMapper(session, null).syncDataFromFederationProviderToKeycloak(realm);
            var queue = construction.constructed().get(0);
            verify(queue).directoryRefresh(realm, good);
            verifyNoMoreInteractions(queue);
        }
    }
    @Test void processingDoesNotRequeueReadOnlyLdapDelegates() {
        KeycloakSession session = mock(KeycloakSession.class);
        when(session.getAttribute(es.diegosr.keycloak_scim_outbound.sync.ScimQueue.PROCESSING)).thenReturn(true);
        UserModel readOnly = mock(UserModel.class);
        var mapper = new LdapSyncNotifierMapper(session, null);
        mapper.onImportUserFromLDAP(null, readOnly, null, true);
        verifyNoInteractions(readOnly);
        assertSame(readOnly, mapper.proxy(null, readOnly, null));
    }
    @Test void mapperReturnsEmptyListsNotNullAndDoesNotContributeRolesOrGroups() {
        var mapper = new LdapSyncNotifierMapper(mock(KeycloakSession.class), null);
        assertNotNull(mapper.getGroupMembers(null, null, 0, 10)); assertTrue(mapper.getGroupMembers(null, null, 0, 10).isEmpty());
        assertNotNull(mapper.getRoleMembers(null, null, 0, 10)); assertTrue(mapper.getRoleMembers(null, null, 0, 10).isEmpty());
    }
}
