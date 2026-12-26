package es.diegosr.keycloak_scim_outbound.sync;

import com.fasterxml.jackson.databind.JsonNode;
import es.diegosr.keycloak_scim_outbound.http.*;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import org.junit.jupiter.api.Test;
import java.util.Map;
import java.util.Set;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class ScimGroupsTest {
    private final ScimClient client = mock(ScimClient.class);
    private final ScimProvisioner provisioner = new ScimProvisioner(settings(Map.of("syncGroups", "true")), client);
    private static JsonNode group(String members) {
        return read("{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:Group\"],\"id\":\"remote\",\"externalId\":\"source\",\"displayName\":\"team\",\"members\":" + members + "}");
    }
    private Work tracked(String members, boolean delete) {
        Work w = work("Groups", delete, "remote", false);
        return new Work(w.id(), w.targetId(), w.realmId(), w.endpoint(), w.type(), w.sourceId(), w.remoteId(), "team", "{}", members,
                delete, w.generation(), 0, false, true, w.leaseOwner());
    }
    @Test void groupNameFallback503DoesNotDeleteOrCreate() {
        when(client.lookup("Groups", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookupGroupByName("team", "source")).thenReturn(ScimResult.error("http_503"));
        Completion result = provisioner.provision(work("Groups", false, null, false), null, "team", Set.of());
        assertFalse(result.done()); verify(client, never()).create(anyString(), anyString());
    }
    @Test void deletedEmptyGroupCanBeRemovedWithoutAnyGroupModel() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
        when(client.delete("Groups", "remote")).thenReturn(ScimResult.absent());
        Completion result = provisioner.provision(tracked("[]", true), null, null, Set.of());
        assertTrue(result.done()); assertNull(result.remoteId());
    }
    @Test void removesOnlyPreviouslyManagedMembershipsAndPreservesUnrelatedOnes() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[{\"value\":\"owned\"},{\"value\":\"unmanaged\"}]")),
                ScimResult.found(group("[{\"value\":\"unmanaged\"}]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        Completion result = provisioner.provision(tracked("[\"owned\"]", false), null, "team", Set.of());
        assertTrue(result.done()); assertEquals("[]", result.members());
        verify(client).patch(eq("Groups"), eq("remote"), contains("owned"));
        verify(client, never()).patch(eq("Groups"), eq("remote"), contains("unmanaged"));
    }
    @Test void preexistingUntrackedMembershipIsNotSilentlyClaimed() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[{\"value\":\"unmanaged\"}]")));
        Completion result = provisioner.provision(tracked("[]", false), null, "team", Set.of("unmanaged"));
        assertTrue(result.done()); assertEquals("[]", result.members()); verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void failureDoesNotClearMembershipState() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[{\"value\":\"owned\"}]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.error("http_503"));
        Completion result = provisioner.provision(tracked("[\"owned\"]", false), null, "team", Set.of());
        assertFalse(result.done()); assertEquals("[\"owned\"]", result.members());
    }
    @Test void legacyGroupFilterSemanticsRemainBlankAllAndCommaCaseInsensitive() {
        var all = settings(Map.of("syncGroups", "true")); assertTrue(all.groupAllowed("any-name"));
        var some = settings(Map.of("syncGroups", "true", "syncGroupsFilter", "admins, Developers"));
        assertTrue(some.groupAllowed("developers")); assertTrue(some.groupAllowed("ADMINS")); assertFalse(some.groupAllowed("other"));
        assertFalse(settings(Map.of()).groupAllowed("admins"));
    }
    @Test void journalsOwnershipBeforeAddingAnyMemberAndRetainsItOnFailure() {
        java.util.function.Consumer<Checkpoint> journal = mock(java.util.function.Consumer.class);
        var p = new ScimProvisioner(settings(Map.of("syncGroups", "true")), client, journal);
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.error("transport_error"));
        Completion result = p.provision(tracked("[]", false), null, "team", Set.of("new-member"));
        assertFalse(result.done()); assertEquals("[\"new-member\"]", result.members());
        var order = inOrder(journal, client);
        order.verify(journal).accept(new Checkpoint("remote", "team", "[\"new-member\"]"));
        order.verify(client).patch(eq("Groups"), eq("remote"), contains("new-member"));
    }
    @Test void nameOnlyGroupCannotBeAdoptedForDeletion() {
        var legacy = (com.fasterxml.jackson.databind.node.ObjectNode) group("[]");
        legacy.remove("externalId");
        when(client.lookup("Groups", "externalId", "source")).thenReturn(ScimResult.absent());
        when(client.lookupGroupByName("team", "source")).thenReturn(ScimResult.found(legacy));
        var p = new ScimProvisioner(settings(Map.of("adoptExisting", "true")), client);
        var result = p.provision(work("Groups", true, null, false), null, "team", Set.of());
        assertEquals("unverified_deprovision_identity", result.reason());
        verify(client, never()).delete(anyString(), anyString());
    }
    @Test void batchLimitLeavesUnsentMembershipsUnowned() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        var ids = new java.util.LinkedHashSet<String>();
        for (int i = 0; i < 101; i++) ids.add("member-" + i);
        var result = provisioner.provision(tracked("[]", false), null, "team", ids);
        assertEquals("membership_batch_pending", result.reason());
        assertEquals(100, read(result.members()).size());
        assertFalse(result.members().contains("member-100"));
        verify(client, times(100)).patch(anyString(), anyString(), anyString());
    }
    @Test void removalContinuesPastOneHundredAndDoesNotTouchUnownedMembers() {
        var ids = new java.util.LinkedHashSet<String>();
        for (int i = 0; i < 101; i++) ids.add("m" + i);
        var before = ids.stream().map(id -> Map.of("value", id)).toList();
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group(write(before))),
                ScimResult.found(group("[{\"value\":\"m100\"},{\"value\":\"other\"}]")),
                ScimResult.found(group("[{\"value\":\"other\"}]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        var first = provisioner.provision(tracked(write(ids), false), null, "team", Set.of());
        assertEquals("membership_batch_pending", first.reason());
        var last = provisioner.provision(tracked(first.members(), false), null, "team", Set.of());
        assertTrue(last.done());
        assertEquals("[]", last.members());
        verify(client, times(101)).patch(eq("Groups"), eq("remote"), anyString());
        verify(client, never()).patch(anyString(), anyString(), contains("other"));
    }
    @Test void failedFirstWriteDoesNotClaimUnsentOrRejectedMembers() {
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(
                new ScimResult(ScimResult.Outcome.ERROR, null, 403, 0, "denied"));
        var result = provisioner.provision(tracked("[]", false), null, "team", Set.of("a", "b"));
        assertFalse(result.done());
        assertEquals("[]", result.members());
        verify(client).patch(anyString(), anyString(), anyString());
    }
    @Test void ignoredExternalIdBackfillIsNotReportedAsSuccess() {
        var missing = (com.fasterxml.jackson.databind.node.ObjectNode) group("[]"); missing.remove("externalId");
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(missing));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        assertEquals("external_id_not_applied", provisioner.provision(tracked("[]", false), null, "team", Set.of()).reason());
    }
    @Test void readOnlyMemberIdentifiersCannotBeWrittenUnderAMutableParent() {
        var schema = read("{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:Schema\"],\"id\":\"urn:ietf:params:scim:schemas:core:2.0:Group\",\"attributes\":[{\"name\":\"members\",\"subAttributes\":[{\"name\":\"value\",\"mutability\":\"readOnly\"}]}]}");
        when(client.schema("Groups")).thenReturn(ScimResult.found(schema));
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
        var p = new ScimProvisioner(settings(Map.of("syncGroups", "true", "discoverSchema", "true")), client);
        Completion result = p.provision(tracked("[]", false), null, "team", Set.of("new"));
        assertEquals("member_id_not_writable", result.reason()); verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void unreadableMembershipCannotDiscardPreviouslyManagedState() {
        for (String characteristic : java.util.List.of("\"returned\":\"never\"", "\"mutability\":\"writeOnly\"")) {
            var schema = read("{\"id\":\"urn:ietf:params:scim:schemas:core:2.0:Group\",\"attributes\":[{\"name\":\"members\"," + characteristic + ",\"subAttributes\":[{\"name\":\"value\"}]}]}");
            when(client.schema("Groups")).thenReturn(ScimResult.found(schema));
            when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")));
            var p = new ScimProvisioner(settings(Map.of("syncGroups", "true", "discoverSchema", "true")), client);
            Completion result = p.provision(tracked("[\"owned\"]", false), null, "team", Set.of());
            assertFalse(result.done()); assertEquals("members_not_readable", result.reason()); assertEquals("[\"owned\"]", result.members());
        }
        verify(client, never()).patch(anyString(), anyString(), anyString());
    }
    @Test void schemaDiscoveryWithoutSchemasTagSupportsImmutableMemberValues() {
        var schema = read("{\"id\":\"urn:ietf:params:scim:schemas:core:2.0:Group\",\"attributes\":[{\"name\":\"members\",\"subAttributes\":[{\"name\":\"value\",\"mutability\":\"immutable\"}]}]}");
        when(client.schema("Groups")).thenReturn(ScimResult.found(schema));
        when(client.get("Groups", "remote")).thenReturn(ScimResult.found(group("[]")), ScimResult.found(group("[{\"value\":\"new\"}]")));
        when(client.patch(eq("Groups"), eq("remote"), anyString())).thenReturn(ScimResult.found(JSON.nullNode()));
        var p = new ScimProvisioner(settings(Map.of("syncGroups", "true", "discoverSchema", "true")), client);
        assertTrue(p.provision(tracked("[]", false), null, "team", Set.of("new")).done());
    }
}
