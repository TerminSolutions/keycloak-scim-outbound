package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.http.ScimClient;
import es.diegosr.keycloak_scim_outbound.state.ScimResourceEntity;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import java.util.Map;
import java.util.stream.Stream;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class ScimProcessorTest {
    private final KeycloakSession session = mock(KeycloakSession.class);
    private final UserProvider users = mock(UserProvider.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final GroupModel group = mock(GroupModel.class);
    private final EntityManager em = mock(EntityManager.class);
    @BeforeEach void setup() {
        RealmProvider realms = mock(RealmProvider.class); when(session.realms()).thenReturn(realms);
        when(realms.getRealm("realm")).thenReturn(realm);
        when(session.getContext()).thenReturn(mock(KeycloakContext.class));
        when(realm.getComponent("target")).thenReturn(component("target", Map.of("syncGroups", "true")));
        GroupProvider groups = mock(GroupProvider.class); when(session.groups()).thenReturn(groups);
        when(groups.getGroupById(realm, "source")).thenReturn(group); when(group.getName()).thenReturn("team");
        when(session.users()).thenReturn(users);
        JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa); when(jpa.getEntityManager()).thenReturn(em);
    }
    @Test void partialDirectoryEnumerationCannotPruneAnyRemoteMembership() {
        UserModel first = mock(UserModel.class);
        when(users.getGroupMembersStream(realm, group)).thenReturn(Stream.concat(Stream.of(first), Stream.generate(() -> {
            throw new IllegalStateException("Directory unavailable after first result");
        })));
        try (var clients = mockConstruction(ScimClient.class)) {
            assertThrows(IllegalStateException.class, () -> ScimProcessor.process(session, work("Groups", false, "remote", false)));
            verifyNoInteractions(clients.constructed().get(0));
        }
        verifyNoInteractions(first, em);
    }
    @Test void pendingUserBindingDefersWholeGroupInsteadOfApplyingAPartialList() {
        UserModel user = mock(UserModel.class); when(user.getId()).thenReturn("member"); when(user.isEnabled()).thenReturn(true);
        when(users.getGroupMembersStream(realm, group)).thenReturn(Stream.of(user));
        ScimResourceEntity pending = new ScimResourceEntity(); pending.pending = true;
        when(em.find(eq(ScimResourceEntity.class), anyString())).thenReturn(pending);
        try (var clients = mockConstruction(ScimClient.class)) {
            var result = ScimProcessor.process(session, work("Groups", false, "remote", false));
            assertFalse(result.done()); assertEquals("user_dependencies_pending", result.reason());
            verifyNoInteractions(clients.constructed().get(0));
        }
    }
    @Test void unavailableImportedUserCannotTriggerScimDeactivation() {
        UserModel user = mock(UserModel.class);
        var unavailable = new org.keycloak.models.utils.StorageUnavailableUserModelDelegate(user, name -> new IllegalStateException("offline"));
        when(users.getUserById(realm, "source")).thenReturn(unavailable);
        try (var clients = mockConstruction(ScimClient.class)) {
            var result = ScimProcessor.process(session, work("Users", false, "remote", false));
            assertFalse(result.done()); assertEquals("source_storage_unavailable", result.reason());
            verifyNoInteractions(clients.constructed().get(0));
        }
    }
    @Test void unavailableGroupMemberCannotBeInterpretedAsDisabledAndPruned() {
        UserModel user = mock(UserModel.class); when(user.getId()).thenReturn("member");
        var unavailable = new org.keycloak.models.utils.StorageUnavailableUserModelDelegate(user, name -> new IllegalStateException("offline"));
        when(users.getGroupMembersStream(realm, group)).thenReturn(Stream.of(unavailable));
        try (var clients = mockConstruction(ScimClient.class)) {
            var result = ScimProcessor.process(session, work("Groups", false, "remote", false));
            assertFalse(result.done()); assertEquals("source_storage_unavailable", result.reason());
            verifyNoInteractions(clients.constructed().get(0));
        }
    }
    @Test void omittedFormerMemberIsRevalidatedBeforeRemovingItsMembership() {
        when(users.getGroupMembersStream(realm, group)).thenReturn(Stream.empty());
        UserModel user = mock(UserModel.class);
        when(users.getUserById(realm, "former")).thenReturn(new org.keycloak.models.utils.StorageUnavailableUserModelDelegate(user, name -> new IllegalStateException("offline")));
        ScimResourceEntity binding = new ScimResourceEntity(); binding.type = "Users"; binding.endpoint = "https://scim.example/v2";
        binding.sourceId = "former"; binding.remoteId = "old-member";
        jakarta.persistence.TypedQuery<ScimResourceEntity> query = mock(jakarta.persistence.TypedQuery.class);
        when(em.createQuery(anyString(), eq(ScimResourceEntity.class))).thenReturn(query);
        when(query.setParameter(eq("target"), any())).thenReturn(query); when(query.getResultList()).thenReturn(java.util.List.of(binding));
        var w = work("Groups", false, "remote", false);
        var tracked = new es.diegosr.keycloak_scim_outbound.state.ScimStore.Work(w.id(), w.targetId(), w.realmId(), w.endpoint(), w.type(), w.sourceId(),
                w.remoteId(), w.lastName(), w.desired(), "[\"old-member\"]", false, w.generation(), w.attempts(), w.uncertain(), w.canCreate(), w.leaseOwner());
        try (var clients = mockConstruction(ScimClient.class)) {
            var result = ScimProcessor.process(session, tracked);
            assertFalse(result.done()); assertEquals("source_storage_unavailable", result.reason());
            verifyNoInteractions(clients.constructed().get(0));
        }
    }
    @Test void nullValidationResultWithAnExistingLocalImportDoesNotProveDeletion() {
        UserProvider local = mock(UserProvider.class); when(local.getUserById(realm, "source")).thenReturn(mock(UserModel.class));
        try (var storage = mockStatic(org.keycloak.storage.UserStoragePrivateUtil.class); var clients = mockConstruction(ScimClient.class)) {
            storage.when(() -> org.keycloak.storage.UserStoragePrivateUtil.userLocalStorage(session)).thenReturn(local);
            var result = ScimProcessor.process(session, work("Users", true, "remote", false));
            assertFalse(result.done()); assertEquals("source_storage_unavailable", result.reason());
            verifyNoInteractions(clients.constructed().get(0));
        }
    }
}
