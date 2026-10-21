package es.diegosr.keycloak_scim_outbound.sync;

import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import java.util.Map;
import java.util.stream.Stream;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;
import static org.junit.jupiter.api.Assertions.*;

class ScopeResolverTest {
    @Test void duplicateGroupNamesCannotChooseAnArbitraryScope() {
        KeycloakSession session = mock(KeycloakSession.class); RealmModel realm = mock(RealmModel.class);
        GroupProvider groups = mock(GroupProvider.class); when(session.groups()).thenReturn(groups);
        GroupModel one = mock(GroupModel.class), two = mock(GroupModel.class);
        when(one.getName()).thenReturn("team"); when(two.getName()).thenReturn("team");
        when(groups.searchForGroupByNameStream(eq(realm), eq("team"), eq(true), isNull(), isNull())).thenReturn(Stream.of(one, two));
        assertThrows(IllegalArgumentException.class, () -> ScopeResolver.group(session, realm, settings(Map.of("filterGroup", "team"))));
    }
    @Test void deletedScopeDoesNotRebindToARecreatedGroupWithSameName() {
        KeycloakSession session = mock(KeycloakSession.class); RealmModel realm = mock(RealmModel.class);
        GroupProvider groups = mock(GroupProvider.class); UserModel user = mock(UserModel.class);
        when(session.groups()).thenReturn(groups);
        assertFalse(ScopeResolver.inScope(session, realm, settings(Map.of("filterGroup", "team", "filterGroupId", "old-id")), user));
        verify(groups).getGroupById(realm, "old-id"); verifyNoMoreInteractions(groups);
    }
}
