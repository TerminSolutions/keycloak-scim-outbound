package es.diegosr.keycloak_scim_outbound.sync;

import com.fasterxml.jackson.databind.JsonNode;
import es.diegosr.keycloak_scim_outbound.http.*;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import java.util.Map;
import java.util.Set;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;
import static es.diegosr.keycloak_scim_outbound.http.ScimResult.Outcome.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class ScimProvisionerTest {
    @Test void targetDiagnosticsCannotExposeBearerTokens() {
        var target = settings(Map.of("token", "not-a-real-secret-for-this-test"));
        assertFalse(target.toString().contains(target.token())); assertTrue(target.toString().contains("<redacted>"));
    }
    private final ScimClient client = mock(ScimClient.class);
    private final UserSnapshot user = new UserSnapshot("source", "alice", "Alice", "Example", "alice@example.com", true);
    private static JsonNode remote(String external) {
        var node = JSON.createObjectNode();
        node.putArray("schemas").add("urn:ietf:params:scim:schemas:core:2.0:User");
        node.put("id", "remote").put("userName", "alice").put("active", true);
        node.putObject("name").put("givenName", "Alice").put("familyName", "Example");
        if (external != null) node.put("externalId", external);
        return node;
    }
    private ScimProvisioner provisioner(Map<String, String> config) { return new ScimProvisioner(settings(config), client); }
    private Completion run(ScimProvisioner p, Work work) { return p.provision(work, user, null, Set.of()); }

    @ParameterizedTest @EnumSource(value = ScimResult.Outcome.class, names = {"ERROR", "AMBIGUOUS"})
    void failedOrAmbiguousLookupDoesNotDeleteCreateFallbackOrComplete(ScimResult.Outcome outcome) {
        when(client.lookup("Users", "externalId", "source")).thenReturn(new ScimResult(outcome, null, 503, 0, "lookup_failed"));
        Completion result = run(provisioner(Map.of()), work("Users", true, null, false));
        assertFalse(result.done());
        verify(client, never()).lookup(eq("Users"), eq("userName"), anyString());
        verify(client, never()).delete(anyString(), anyString()); verify(client, never()).patch(anyString(), anyString(), anyString());
        result = run(provisioner(Map.of()), work("Users", false, null, false));
        assertFalse(result.done()); verify(client, never()).create(anyString(), anyString());
    }
    @Test void conflictingExternalIdAlwaysBlocksFallbackAdoptionIncludingDelete() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.found(remote("another-realm")));
        for (boolean delete : new boolean[]{false, true}) {
            Completion result = run(provisioner(Map.of("adoptExisting", "true")), work("Users", delete, null, false));
            assertFalse(result.done()); assertEquals("foreign_external_id", result.reason());
        }
        verify(client, never()).patch(anyString(), anyString(), anyString()); verify(client, never()).delete(anyString(), anyString());
    }
    @Test void accountsWithoutExternalIdRequireExplicitAdoption() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.found(remote(null)));
        assertEquals("legacy_adoption_disabled", run(provisioner(Map.of()), work("Users", false, null, false)).reason());
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void failedNameFallbackDoesNotMeanNotFound() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.error("http_503"));
        assertFalse(run(provisioner(Map.of()), work("Users", true, null, false)).done());
        assertFalse(run(provisioner(Map.of()), work("Users", false, null, false)).done());
        verify(client, never()).create(anyString(), anyString());
    }
    @ParameterizedTest @org.junit.jupiter.params.provider.ValueSource(strings = {"delete", "deactivate"})
    void adoptionNeverAuthorizesNameOnlyRemoval(String mode) {
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.found(remote(null)));
        var p = provisioner(Map.of("profile", "passbolt", "deprovisionAction", mode, "adoptExisting", "true"));
        var result = run(p, work("Users", true, null, false));
        assertFalse(result.done());
        assertEquals("unverified_deprovision_identity", result.reason());
        assertNull(result.remoteId());
        verify(client, never()).delete(anyString(), anyString());
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void confirmedAbsenceIsTheOnlyNoWriteSuccessfulDeprovision() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        assertTrue(run(provisioner(Map.of()), work("Users", true, null, false)).done());
        assertFalse(run(provisioner(Map.of()), work("Users", true, null, true)).done());
    }
    @Test void passboltDeleteUsesDurableIdWithNoLocalUserOrEventRepresentation() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")));
        when(client.delete("Users", "remote")).thenReturn(ScimResult.absent());
        Completion result = provisioner(Map.of("profile", "passbolt", "deprovisionAction", "delete"))
                .provision(work("Users", true, "remote", false), null, null, Set.of());
        assertTrue(result.done()); assertNull(result.remoteId());
        verify(client, never()).lookup(anyString(), anyString(), anyString());
    }
    @Test void forbiddenAdminDeactivationRemainsPendingAndBound() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(new ScimResult(ERROR, null, 403, 0, "http_403"));
        Completion result = run(provisioner(Map.of("profile", "passbolt")), work("Users", true, "remote", false));
        assertFalse(result.done()); assertTrue(result.bindingKnown()); assertEquals("remote", result.remoteId());
    }
    @Test void ignoredDeactivationIsNotReportedAsSuccess() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        Completion result = run(provisioner(Map.of()), work("Users", true, "remote", false));
        assertFalse(result.done()); assertEquals("deactivation_not_applied", result.reason());
    }
    @Test void disablesBeforeAttemptingOptionalProfilePatch() {
        var disabled = remote("source").deepCopy(); ((com.fasterxml.jackson.databind.node.ObjectNode) disabled).put("active", false);
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")), ScimResult.found(disabled));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()), ScimResult.error("profile_failed"));
        UserSnapshot changed = new UserSnapshot("source", "alice", "New", "Example", null, false);
        Completion result = provisioner(Map.of()).provision(work("Users", false, "remote", false), changed, null, Set.of());
        assertFalse(result.done());
        var order = inOrder(client);
        order.verify(client).get("Users", "remote");
        order.verify(client).patch(eq("Users"), eq("remote"), contains("\"active\",\"value\":false"));
        order.verify(client).get("Users", "remote");
        order.verify(client).patch(eq("Users"), eq("remote"), contains("name.givenName"));
    }
    @Test void renameUpdatesBoundUserRatherThanCreatingAnotherAccount() {
        JsonNode renamed = remote("source").deepCopy(); ((com.fasterxml.jackson.databind.node.ObjectNode) renamed).put("userName", "new-alice");
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")), ScimResult.found(renamed));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        Completion result = provisioner(Map.of("profile", "passbolt"))
                .provision(work("Users", false, "remote", false), new UserSnapshot("source", "new-alice", "Alice", "Example", "new@example.com", true), null, Set.of());
        assertTrue(result.done()); assertEquals("new-alice", result.name());
        verify(client).patch(eq("Users"), eq("remote"), contains("userName")); verify(client, never()).create(anyString(), anyString());
    }
    @Test void uncertainCreateIsNeverBlindlyReplayed() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        when(client.create(eq("Users"), anyString())).thenReturn(ScimResult.error("transport_error"));
        assertFalse(run(provisioner(Map.of()), work("Users", false, null, false)).clearUncertain());
        assertEquals("create_outcome_unknown", run(provisioner(Map.of()), work("Users", false, null, true)).reason());
        verify(client, times(1)).create(eq("Users"), anyString());
    }
    @Test void recoveredUncertainCreateBindsTheMatchingResourceWithoutAnotherPost() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.found(remote("source")));
        Completion result = run(provisioner(Map.of()), work("Users", false, null, true));
        assertTrue(result.done()); assertEquals("remote", result.remoteId()); assertTrue(result.clearUncertain());
        verify(client, never()).create(anyString(), anyString());
    }
    @Test void successfulCreateKeepsItsIdWhenVerificationFails() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        when(client.create(eq("Users"), anyString())).thenReturn(new ScimResult(FOUND, remote("source"), 201, 0, null));
        when(client.get("Users", "remote")).thenReturn(ScimResult.error("http_503"));
        Completion result = run(provisioner(Map.of()), work("Users", false, null, false));
        assertFalse(result.done()); assertTrue(result.bindingKnown()); assertEquals("remote", result.remoteId());
    }
    @Test void changedEndpointDoesNotReceiveOldIdentifiersOrAnyHttp() {
        var p = provisioner(Map.of("baseUrl", "https://other.example/scim"));
        assertEquals("endpoint_changed", run(p, work("Users", true, "remote", false)).reason());
        verifyNoInteractions(client);
    }
    @Test void malformedOrForeignBoundResourceIsNotModified() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("foreign")));
        assertFalse(run(provisioner(Map.of()), work("Users", true, "remote", false)).done());
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void passboltProfileOverridesDangerousOrUnsupportedOptions() {
        var target = settings(Map.of("profile", "passbolt", "syncEmail", "true", "discoverSchema", "true", "lookupMode", "externalId"));
        assertFalse(target.syncEmail()); assertFalse(target.discoverSchema()); assertEquals("name", target.lookupMode());
        assertThrows(IllegalArgumentException.class, () -> settings(Map.of("profile", "passbolt", "syncGroups", "true")));
    }
    @Test void journalCommitsCreateIntentBeforeAnyPostAndBindingBeforeVerification() {
        java.util.function.Consumer<Checkpoint> journal = mock(java.util.function.Consumer.class);
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        when(client.create(eq("Users"), anyString())).thenReturn(new ScimResult(FOUND, remote("source"), 201, 0, null));
        when(client.get("Users", "remote")).thenReturn(ScimResult.error("http_503"));
        assertFalse(run(new ScimProvisioner(settings(Map.of()), client, journal), work("Users", false, null, false)).done());
        var order = inOrder(client, journal);
        order.verify(journal).accept(Checkpoint.beginCreate("alice"));
        order.verify(client).create(eq("Users"), anyString());
        order.verify(journal).accept(new Checkpoint("remote", "alice", "[]"));
        order.verify(client).get("Users", "remote");
    }
    @Test void journalFailurePreventsThePost() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        ScimProvisioner p = new ScimProvisioner(settings(Map.of()), client, binding -> { throw new IllegalStateException("Database unavailable"); });
        assertThrows(IllegalStateException.class, () -> run(p, work("Users", false, null, false)));
        verify(client, never()).create(anyString(), anyString());
    }
    @Test void requestTimeoutStatusDoesNotAuthorizeBlindCreateReplay() {
        when(client.lookup("Users", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.absent());
        when(client.create(eq("Users"), anyString())).thenReturn(new ScimResult(ERROR, null, 408, 0, "http_408"));
        assertFalse(run(provisioner(Map.of()), work("Users", false, null, false)).clearUncertain());
    }
    @Test void foreignResourceReturnedAfterPatchCannotBeReportedAsSuccess() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")), ScimResult.found(remote("foreign")));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        assertEquals("foreign_external_id", run(provisioner(Map.of()), work("Users", true, "remote", false)).reason());
    }
    @Test void nonemptyWhitespaceExternalIdIsStillAForeignIdentifier() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote(" ")));
        assertEquals("foreign_external_id", run(provisioner(Map.of("adoptExisting", "true")), work("Users", true, "remote", false)).reason());
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void successfulDeleteResponseWithAnExistingResourceIsNotReportedAsSuccess() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")));
        when(client.delete("Users", "remote")).thenReturn(new ScimResult(FOUND, JSON.nullNode(), 204, 0, null));
        Completion result = run(provisioner(Map.of("deprovisionAction", "delete")), work("Users", true, "remote", false));
        assertFalse(result.done()); assertEquals("deletion_not_applied", result.reason()); assertEquals("remote", result.remoteId());
    }
    @Test void failedDeleteVerificationRetainsTheBindingForLaterRecovery() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")), ScimResult.error("http_503"));
        when(client.delete("Users", "remote")).thenReturn(new ScimResult(FOUND, JSON.nullNode(), 204, 0, null));
        Completion result = run(provisioner(Map.of("deprovisionAction", "delete")), work("Users", true, "remote", false));
        assertFalse(result.done()); assertEquals("remote", result.remoteId()); assertTrue(result.bindingKnown());
    }
    @Test void verifiedDeleteClearsBindingOnlyOnConfirmedAbsence() {
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")), ScimResult.absent());
        when(client.delete("Users", "remote")).thenReturn(new ScimResult(FOUND, JSON.nullNode(), 204, 0, null));
        Completion result = run(provisioner(Map.of("deprovisionAction", "delete")), work("Users", true, "remote", false));
        assertTrue(result.done()); assertNull(result.remoteId());
    }
    @Test void overlongProviderNameCannotLoseAKnownRemoteBinding() {
        var unusual = (com.fasterxml.jackson.databind.node.ObjectNode) remote("source"); unusual.put("userName", "x".repeat(5000));
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(unusual));
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.error("http_503"));
        java.util.function.Consumer<Checkpoint> journal = mock(java.util.function.Consumer.class);
        Completion result = run(new ScimProvisioner(settings(Map.of()), client, journal), work("Users", true, "remote", false));
        assertFalse(result.done()); assertTrue(result.bindingKnown()); assertEquals("remote", result.remoteId()); assertNull(result.name());
        verify(journal).accept(new Checkpoint("remote", null, "[]"));
    }
    @Test void uncertainCreationUsesJournaledNameAfterSourceRename() {
        Work initial = work("Users", false, null, true);
        Work renamed = new Work(initial.id(), initial.targetId(), initial.realmId(), initial.endpoint(), initial.type(), initial.sourceId(),
                null, "alice", initial.desired(), initial.members(), false, initial.generation(), 1, true, false, initial.leaseOwner());
        when(client.lookup("Users", "userName", "alice")).thenReturn(ScimResult.found(remote("source")));
        var updated = (com.fasterxml.jackson.databind.node.ObjectNode) remote("source"); updated.put("userName", "new-alice");
        when(client.patch(eq("Users"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(updated));
        Completion result = provisioner(Map.of("profile", "passbolt")).provision(renamed,
                new UserSnapshot("source", "new-alice", "Alice", "Example", "new@example.com", true), null, Set.of());
        assertTrue(result.done()); assertEquals("remote", result.remoteId()); assertEquals("new-alice", result.name());
        verify(client, never()).lookup("Users", "userName", "new-alice"); verify(client, never()).create(anyString(), anyString());
    }
    @Test void alreadyInactiveUserNeedsNoSchemaDiscoveryForDeprovisioning() {
        var inactive = (com.fasterxml.jackson.databind.node.ObjectNode) remote("source"); inactive.put("active", false);
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(inactive));
        assertTrue(run(provisioner(Map.of("discoverSchema", "true")), work("Users", true, "remote", false)).done());
        verify(client, never()).schema(anyString()); verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void unreadableActiveCannotBeWrittenWithoutVerifiablePostcondition() {
        var schema = read("{\"id\":\"urn:ietf:params:scim:schemas:core:2.0:User\",\"attributes\":[{\"name\":\"active\",\"returned\":\"never\"}]}");
        when(client.schema("Users")).thenReturn(ScimResult.found(schema));
        when(client.get("Users", "remote")).thenReturn(ScimResult.found(remote("source")));
        Completion result = run(provisioner(Map.of("discoverSchema", "true")), work("Users", true, "remote", false));
        assertFalse(result.done()); assertEquals("active_not_readable", result.reason());
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
}
