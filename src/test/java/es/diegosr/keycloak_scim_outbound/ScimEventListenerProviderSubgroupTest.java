package es.diegosr.keycloak_scim_outbound;

import es.diegosr.keycloak_scim_outbound.http.ScimClient;
import es.diegosr.keycloak_scim_outbound.ui.ScimTargetProviderFactory;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.GroupModel;
import org.keycloak.models.GroupProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Filter group with subgroups (filterGroupIncludeSubgroups) and GROUP events for subgroups.
 * Hierarchy: /funktionaere with /funktionaere/vorstand and /funktionaere/jugend; /mitglieder apart.
 */
class ScimEventListenerProviderSubgroupTest {

    private static final String REALM_ID = "realm-id";
    private static final String USER_ID = "user-id";
    private static final String BASE = "https://target.example/scim/v2";

    private final KeycloakSession session = mock(KeycloakSession.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);
    private final GroupProvider groups = mock(GroupProvider.class);
    private final ScimClient scim = mock(ScimClient.class);
    private final GroupModel funktionaere = group("g-funk", "funktionaere", null);
    private final GroupModel vorstand = group("g-vorstand", "vorstand", funktionaere);
    private final GroupModel jugend = group("g-jugend", "jugend", funktionaere);
    private final GroupModel mitglieder = group("g-mitglieder", "mitglieder", null);
    /** The user's direct groups after the event (Keycloak reports events after the change). */
    private final List<GroupModel> userGroups = new ArrayList<>();

    private GroupModel group(String id, String name, GroupModel parent) {
        GroupModel g = mock(GroupModel.class);
        when(g.getId()).thenReturn(id);
        when(g.getName()).thenReturn(name);
        when(g.getParent()).thenReturn(parent);
        return g;
    }

    private ScimEventListenerProvider provider(Map<String, String> extraConfig) {
        RealmProvider realms = mock(RealmProvider.class);
        UserProvider users = mock(UserProvider.class);
        when(session.realms()).thenReturn(realms);
        when(session.users()).thenReturn(users);
        when(session.groups()).thenReturn(groups);
        when(realms.getRealm(REALM_ID)).thenReturn(realm);
        when(users.getUserById(realm, USER_ID)).thenReturn(user);
        for (GroupModel g : List.of(funktionaere, vorstand, jugend, mitglieder)) {
            when(groups.getGroupById(realm, g.getId())).thenReturn(g);
        }
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn("realm");
        when(user.getId()).thenReturn(USER_ID);
        when(user.getUsername()).thenReturn("alice");
        when(user.getFirstName()).thenReturn("Alice");
        when(user.getLastName()).thenReturn("Example");
        when(user.getEmail()).thenReturn("alice@example.com");
        when(user.isEnabled()).thenReturn(true);
        when(user.getGroupsStream()).thenAnswer(ignored -> userGroups.stream());

        ComponentModel target = new ComponentModel();
        target.setId("target");
        target.setName("target");
        target.setProviderId(ScimTargetProviderFactory.ID);
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle(ScimTargetProviderFactory.CFG_BASE_URL, BASE);
        config.putSingle(ScimTargetProviderFactory.CFG_TOKEN, "token");
        config.putSingle(ScimTargetProviderFactory.CFG_FILTER_GROUP, "funktionaere");
        extraConfig.forEach(config::putSingle);
        target.setConfig(config);
        when(realm.getComponentsStream()).thenAnswer(ignored -> Stream.of(target));

        return new ScimEventListenerProvider(session, (baseUrl, token) -> scim, () -> 1_000L);
    }

    private static Map<String, String> subgroupsOn() {
        return Map.of(ScimTargetProviderFactory.CFG_FILTER_GROUP_SUBGROUPS, "true");
    }

    private static AdminEvent event(ResourceType type, OperationType op, String path, String representation) {
        AdminEvent event = new AdminEvent();
        event.setRealmId(REALM_ID);
        event.setResourceType(type);
        event.setOperationType(op);
        event.setResourcePath(path);
        event.setRepresentation(representation);
        return event;
    }

    private static AdminEvent membership(OperationType op, GroupModel group) {
        return event(ResourceType.GROUP_MEMBERSHIP, op, "users/" + USER_ID + "/groups/" + group.getId(), null);
    }

    // --- provisioning through subgroups -------------------------------------------------

    @Test
    void withoutTheSettingSubgroupMembershipDoesNotProvision() {
        userGroups.add(vorstand);
        provider(Map.of()).onEvent(membership(OperationType.CREATE, vorstand), false);
        verify(scim, never()).createUser(anyString());
    }

    @Test
    void joiningASubgroupProvisionsTheUser() {
        when(scim.createUser(anyString())).thenReturn(true);
        userGroups.add(vorstand);
        provider(subgroupsOn()).onEvent(membership(OperationType.CREATE, vorstand), false);
        verify(scim).createUser(argThat(body -> body.contains("\"userName\": \"alice\"")));
    }

    @Test
    void groupsOutsideTheFilterGroupStayIgnored() {
        userGroups.add(mitglieder);
        provider(subgroupsOn()).onEvent(membership(OperationType.CREATE, mitglieder), false);
        verify(scim, never()).createUser(anyString());
    }

    @Test
    void userUpdateOfASubgroupMemberIsProvisioned() {
        when(scim.findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-alice"));
        when(scim.patchUser(anyString(), anyString())).thenReturn(true);
        userGroups.add(vorstand);

        provider(subgroupsOn()).onEvent(event(ResourceType.USER, OperationType.UPDATE, "users/" + USER_ID, null), false);
        verify(scim).patchUser(eq("scim-alice"), anyString());
    }

    @Test
    void withoutTheSettingAUserUpdateOfASubgroupMemberIsSkipped() {
        userGroups.add(vorstand);
        provider(Map.of()).onEvent(event(ResourceType.USER, OperationType.UPDATE, "users/" + USER_ID, null), false);
        verify(scim, never()).patchUser(anyString(), anyString());
        verify(scim, never()).createUser(anyString());
    }

    // --- deprovisioning ---------------------------------------------------------------

    @Test
    void leavingOneSubgroupKeepsAUserWhoIsStillBelowTheFilterGroup() {
        // A wrong deprovisioning would find the user and PATCH active=false.
        when(scim.findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-alice"));
        when(scim.patchUser(anyString(), anyString())).thenReturn(true);
        userGroups.add(jugend); // left vorstand, still in jugend
        provider(subgroupsOn()).onEvent(membership(OperationType.DELETE, vorstand), false);
        verify(scim, never()).patchUser(anyString(), anyString());
        verify(scim, never()).deleteUser(anyString());
    }

    @Test
    void leavingTheLastGroupBelowTheFilterGroupDeprovisions() {
        when(scim.findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-alice"));
        when(scim.patchUser(anyString(), anyString())).thenReturn(true);
        userGroups.add(mitglieder); // only outside the filter group left

        provider(subgroupsOn()).onEvent(membership(OperationType.DELETE, vorstand), false);
        verify(scim).patchUser(eq("scim-alice"), argThat(body -> body.contains("\"active\"") && body.contains("false")));
    }

    @Test
    void leavingTheFilterGroupItselfKeepsASubgroupMember() {
        // A wrong deprovisioning would find the user and PATCH active=false.
        when(scim.findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-alice"));
        when(scim.patchUser(anyString(), anyString())).thenReturn(true);
        userGroups.add(vorstand); // removed from /funktionaere directly, still in /funktionaere/vorstand
        provider(subgroupsOn()).onEvent(membership(OperationType.DELETE, funktionaere), false);
        verify(scim, never()).patchUser(anyString(), anyString());
    }

    // --- effective membership of synced groups --------------------------------------------

    private Map<String, String> groupSync(String filter, boolean includeSubgroups) {
        when(scim.findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-alice"));
        when(scim.findGroupIdByExternalId("g-funk")).thenReturn(Optional.of("scim-funk"));
        when(scim.findGroupIdByExternalId("g-vorstand")).thenReturn(Optional.of("scim-vorstand"));
        when(scim.findGroupIdByExternalId("g-jugend")).thenReturn(Optional.of("scim-jugend"));
        when(scim.patchGroup(anyString(), anyString())).thenReturn(true);
        when(scim.createUser(anyString())).thenReturn(true);
        when(scim.patchUser(anyString(), anyString())).thenReturn(true);
        return Map.of(ScimTargetProviderFactory.CFG_SYNC_GROUPS, "true",
                ScimTargetProviderFactory.CFG_SYNC_GROUPS_FILTER, filter,
                ScimTargetProviderFactory.CFG_SYNC_GROUPS_SUBGROUPS, String.valueOf(includeSubgroups),
                ScimTargetProviderFactory.CFG_FILTER_GROUP_SUBGROUPS, "true");
    }

    private static String add() { return argThat(b -> b.contains("\"op\":\"add\"") && b.contains("scim-alice")); }
    private static String remove() { return argThat(b -> b.contains("\"op\":\"remove\"") && b.contains("scim-alice")); }

    @Test
    void joiningASubgroupAlsoJoinsTheSyncedParentGroup() {
        userGroups.add(vorstand);
        provider(groupSync("funktionaere,vorstand", true)).onEvent(membership(OperationType.CREATE, vorstand), false);
        verify(scim).patchGroup(eq("scim-vorstand"), add());
        verify(scim).patchGroup(eq("scim-funk"), add());
    }

    @Test
    void withoutTheSettingOnlyTheDirectGroupIsJoined() {
        userGroups.add(vorstand);
        provider(groupSync("funktionaere,vorstand", false)).onEvent(membership(OperationType.CREATE, vorstand), false);
        verify(scim).patchGroup(eq("scim-vorstand"), add());
        verify(scim, never()).patchGroup(eq("scim-funk"), anyString());
    }

    @Test
    void parentsOutsideTheSyncFilterAreNotTouched() {
        userGroups.add(vorstand);
        provider(groupSync("vorstand", true)).onEvent(membership(OperationType.CREATE, vorstand), false);
        verify(scim).patchGroup(eq("scim-vorstand"), add());
        verify(scim, never()).patchGroup(eq("scim-funk"), anyString());
    }

    @Test
    void leavingASubgroupKeepsTheParentWhileStillBelowIt() {
        userGroups.add(jugend); // left vorstand, still in jugend (not synced itself)
        provider(groupSync("funktionaere,vorstand", true)).onEvent(membership(OperationType.DELETE, vorstand), false);
        verify(scim).patchGroup(eq("scim-vorstand"), remove());
        verify(scim, never()).patchGroup(eq("scim-funk"), anyString());
    }

    @Test
    void leavingTheLastSubgroupAlsoLeavesTheParent() {
        userGroups.add(mitglieder); // nothing below funktionaere left
        provider(groupSync("funktionaere,vorstand", true)).onEvent(membership(OperationType.DELETE, vorstand), false);
        verify(scim).patchGroup(eq("scim-vorstand"), remove());
        verify(scim).patchGroup(eq("scim-funk"), remove());
    }

    @Test
    void leavingTheParentDirectlyKeepsItWhileInASubgroup() {
        userGroups.add(vorstand); // removed from /funktionaere directly, still in /funktionaere/vorstand
        provider(groupSync("funktionaere,vorstand", true)).onEvent(membership(OperationType.DELETE, funktionaere), false);
        verify(scim, never()).patchGroup(eq("scim-funk"), anyString());
    }

    // --- GROUP events for subgroups ---------------------------------------------------

    @Test
    void creatingASubgroupCreatesThatGroupNotItsParent() {
        when(scim.createGroup(anyString())).thenReturn(true);
        provider(Map.of(ScimTargetProviderFactory.CFG_SYNC_GROUPS, "true")).onEvent(event(ResourceType.GROUP, OperationType.CREATE,
                "groups/" + funktionaere.getId() + "/children", "{\"id\":\"g-vorstand\",\"name\":\"vorstand\"}"), true);

        verify(scim).createGroup(argThat(body -> body.contains("\"displayName\": \"vorstand\"") && body.contains("g-vorstand")));
        verify(scim, never()).createGroup(argThat(body -> body.contains("\"funktionaere\"")));
    }

    @Test
    void subgroupEventWithoutRepresentationIsSkipped() {
        provider(Map.of(ScimTargetProviderFactory.CFG_SYNC_GROUPS, "true")).onEvent(event(ResourceType.GROUP, OperationType.CREATE,
                "groups/" + funktionaere.getId() + "/children", null), false);
        verify(scim, never()).createGroup(anyString());
    }

    @Test
    void groupIdOfGroupEventReadsPlainAndChildrenPaths() {
        assertEquals("g1", ScimEventListenerProvider.groupIdOfGroupEvent(
                event(ResourceType.GROUP, OperationType.UPDATE, "groups/g1", null), "/groups/g1"));
        assertEquals("child", ScimEventListenerProvider.groupIdOfGroupEvent(
                event(ResourceType.GROUP, OperationType.CREATE, "groups/parent/children", "{\"id\":\"child\"}"),
                "/groups/parent/children"));
        assertNull(ScimEventListenerProvider.groupIdOfGroupEvent(
                event(ResourceType.GROUP, OperationType.CREATE, "groups/parent/children", "{}"),
                "/groups/parent/children"));
    }
}
