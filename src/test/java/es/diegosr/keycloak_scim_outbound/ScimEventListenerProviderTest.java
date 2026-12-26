package es.diegosr.keycloak_scim_outbound;

import es.diegosr.keycloak_scim_outbound.sync.ScimQueue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.events.*;
import org.keycloak.events.admin.*;
import org.keycloak.models.*;
import java.util.Map;
import java.util.stream.Stream;
import static org.mockito.Mockito.*;
import static org.junit.jupiter.api.Assertions.*;

class ScimEventListenerProviderTest {
    private final KeycloakSession session = mock(KeycloakSession.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final RealmProvider realms = mock(RealmProvider.class);
    private final ScimQueue queue = mock(ScimQueue.class);
    private final Targets targets = new Targets();
    private final ScimEventListenerProvider listener = new ScimEventListenerProvider(session, s -> queue);
    private static class Targets {
        final org.keycloak.component.ComponentModel a = TestSupport.component("a", Map.of());
        final org.keycloak.component.ComponentModel b = TestSupport.component("b", Map.of());
    }
    @BeforeEach void setup() {
        when(session.realms()).thenReturn(realms); when(realms.getRealm("realm")).thenReturn(realm);
        when(realm.getComponentsStream()).thenAnswer(i -> Stream.of(targets.a, targets.b));
    }
    private AdminEvent event(ResourceType type, OperationType operation, String path) {
        AdminEvent event = new AdminEvent(); event.setRealmId("realm"); event.setResourceType(type);
        event.setOperationType(operation); event.setResourcePath(path); return event;
    }
    @Test void invalidLegacyEndpointDoesNotBlockAnotherTarget() {
        targets.a.getConfig().putSingle("baseUrl", "http://insecure.example");
        listener.onEvent(event(ResourceType.USER, OperationType.UPDATE, "users/user"), false);
        verify(queue).user(realm, targets.b, "user", false);
        verify(queue).affectedGroups(realm, targets.b, "user");
        verifyNoMoreInteractions(queue);
    }
    @Test void userEventFansOutAndDoesNotDropASecondChangedProfile() {
        var e = event(ResourceType.USER, OperationType.UPDATE, "users/user");
        listener.onEvent(e, false); listener.onEvent(e, false);
        verify(queue, times(2)).user(realm, targets.a, "user", false);
        verify(queue, times(2)).user(realm, targets.b, "user", false);
        verify(session, never()).users();
    }
    @Test void membershipFansOutAndReevaluatesStateInsteadOfDebouncingOppositeOperations() {
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.CREATE, "users/user/groups/group"), false);
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.DELETE, "groups/group/members/user"), false);
        for (var t : java.util.List.of(targets.a, targets.b)) {
            verify(queue, times(2)).refreshUser(realm, t, "user"); verify(queue, times(2)).group(realm, t, "group", false);
        }
    }
    @Test void adminDeleteNeedsNeitherUserModelNorRepresentation() {
        listener.onEvent(event(ResourceType.USER, OperationType.DELETE, "users/gone"), false);
        verify(queue).user(realm, targets.a, "gone", true); verify(queue).user(realm, targets.b, "gone", true);
    }
    @Test void groupDeletionQueuesRegistryReconciliation() {
        listener.onEvent(event(ResourceType.GROUP, OperationType.DELETE, "groups/gone"), false);
        verify(queue).group(realm, targets.a, "gone", true); verify(queue).reconcile(realm, targets.b);
    }
    @Test void failedAndMalformedEventsHaveNoEffects() {
        var e = event(ResourceType.USER, OperationType.DELETE, null); listener.onEvent(e, false);
        e.setResourcePath("users/user"); e.setError("failed"); listener.onEvent(e, false);
        listener.onEvent((Event) null); listener.onEvent((AdminEvent) null, false);
        verifyNoInteractions(queue);
    }
    @Test void credentialsAndLoginsAreNotPasswordSynchronization() {
        Event event = new Event(); event.setType(EventType.UPDATE_CREDENTIAL); listener.onEvent(event);
        event.setType(EventType.LOGIN); listener.onEvent(event); verifyNoInteractions(queue);
    }
    @Test void pathsUseWholeSegmentsAndDoNotCollideOnColonIds() {
        assertEquals("user:part", ScimEventListenerProvider.segment("/users/user:part/groups/group", "users"));
        assertNull(ScimEventListenerProvider.segment("/notusers/user", "users"));
    }
    @Test void federatedUserDeletePreservesOpaqueIdContainingSlashes() {
        listener.onEvent(event(ResourceType.USER, OperationType.DELETE, "users/f:provider:tenant/person"), false);
        verify(queue).user(realm, targets.a, "f:provider:tenant/person", true);
    }
    @Test void membershipPreservesEmbeddedGroupLikeSegmentsInTheUserId() {
        String user = "f:provider:tenant/groups/person";
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.DELETE, "users/" + user + "/groups/actual-group"), false);
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.CREATE, "groups/actual-group/members/" + user), false);
        verify(queue, times(2)).refreshUser(realm, targets.a, user);
        verify(queue, times(2)).group(realm, targets.a, "actual-group", false);
    }
    @Test void childGroupCreateQueuesTheActualChildNotItsParent() {
        listener.onEvent(event(ResourceType.GROUP, OperationType.CREATE, "groups/parent/children/child"), false);
        verify(queue).group(realm, targets.a, "child", false);
        verify(queue, never()).group(realm, targets.a, "parent", false);
    }
    @Test void incompleteMembershipPathsDoNotInventAnIdentity() {
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.DELETE, "users/id/groups/"), false);
        listener.onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.DELETE, "groups/id/members/"), false);
        listener.onEvent(event(ResourceType.USER, OperationType.UPDATE, "notusers/id"), false);
        verifyNoInteractions(queue);
    }
}
