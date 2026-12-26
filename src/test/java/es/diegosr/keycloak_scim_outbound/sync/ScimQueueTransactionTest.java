package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.state.ScimStore;
import org.junit.jupiter.api.Test;
import org.keycloak.models.*;
import org.mockito.ArgumentCaptor;
import java.util.Map;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static org.mockito.Mockito.*;
import static org.junit.jupiter.api.Assertions.*;

class ScimQueueTransactionTest {
    @Test void directorySweepIsNotEligibleDuringImportAndNeverReadsUsers() {
        var session = mock(KeycloakSession.class);
        var transactions = mock(KeycloakTransactionManager.class);
        var realm = mock(RealmModel.class);
        var store = mock(ScimStore.class);
        var row = new es.diegosr.keycloak_scim_outbound.state.ScimResourceEntity();
        when(session.getTransactionManager()).thenReturn(transactions);
        when(realm.getId()).thenReturn("realm");
        when(store.find(any(), eq("Reconcile"), eq("scope"))).thenReturn(row);
        long start = System.currentTimeMillis();
        new ScimQueue(session, store).directoryRefresh(realm, component("target", Map.of()));
        assertTrue(row.nextAttempt >= start + 3000);
        verify(store).enqueue(eq("realm"), any(), eq("Reconcile"), eq("scope"), anyString(), eq(false), eq(true));
        verify(session, never()).users();
        verify(transactions).enlistAfterCompletion(any());
    }
    @Test void missingMappedNameDoesNotPreventRecordingADisable() {
        KeycloakSession session = mock(KeycloakSession.class); RealmModel realm = mock(RealmModel.class);
        ScimStore store = mock(ScimStore.class); UserProvider users = mock(UserProvider.class); UserModel user = mock(UserModel.class);
        when(session.users()).thenReturn(users); when(users.getUserById(realm, "source")).thenReturn(user);
        when(user.getId()).thenReturn("source"); when(user.isEnabled()).thenReturn(false);
        when(session.getTransactionManager()).thenReturn(mock(KeycloakTransactionManager.class)); when(realm.getId()).thenReturn("realm");
        new ScimQueue(session, store).user(realm, component("target", Map.of("userNameStrategy", "attribute", "userNameAttribute", "missing")), "source", false);
        verify(store).enqueue(eq("realm"), any(), eq("Users"), eq("source"), contains("\"active\":false"), eq(false), eq(true));
    }
    @Test void originatingTransactionOnlyEnqueuesAndRollbackDispatchesNothing() {
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakTransactionManager transactions = mock(KeycloakTransactionManager.class);
        RealmModel realm = mock(RealmModel.class); ScimStore store = mock(ScimStore.class);
        when(session.getTransactionManager()).thenReturn(transactions); when(realm.getId()).thenReturn("realm");
        new ScimQueue(session, store).refreshUser(realm, component("target", Map.of()), "source");
        verify(store).enqueue(eq("realm"), any(), eq("Users"), eq("source"), isNull(), eq(false), eq(true));
        ArgumentCaptor<KeycloakTransaction> callback = ArgumentCaptor.forClass(KeycloakTransaction.class);
        verify(transactions).enlistAfterCompletion(callback.capture());
        callback.getValue().begin(); callback.getValue().rollback();
        verify(session, never()).users();
        assertFalse(callback.getValue().isActive());
    }
}
