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

import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ScimEventListenerProviderFanOutTest {

    private static final String REALM_ID = "realm-id";
    private static final String USER_ID = "user-id";
    private static final String GROUP_ID = "group-id";

    @Test
    void membershipEventReachesEveryTargetAndDuplicateIsDebouncedPerTarget() {
        Fixture fixture = fixture();
        when(fixture.targetA().findGroupIdByExternalId(GROUP_ID))
                .thenReturn(Optional.of("scim-group-a"));
        when(fixture.targetB().findGroupIdByExternalId(GROUP_ID))
                .thenReturn(Optional.of("scim-group-b"));
        when(fixture.targetA().findUserIdByExternalId(USER_ID))
                .thenReturn(Optional.of("scim-user-a"));
        when(fixture.targetB().findUserIdByExternalId(USER_ID))
                .thenReturn(Optional.of("scim-user-b"));
        when(fixture.targetA().patchGroup(anyString(), anyString())).thenReturn(true);
        when(fixture.targetB().patchGroup(anyString(), anyString())).thenReturn(true);

        AdminEvent event = event(
                ResourceType.GROUP_MEMBERSHIP,
                OperationType.CREATE,
                "users/" + USER_ID + "/groups/" + GROUP_ID);

        fixture.provider().onEvent(event, false);
        fixture.provider().onEvent(event, false);

        verify(fixture.targetA(), times(1)).patchGroup(eq("scim-group-a"), anyString());
        verify(fixture.targetB(), times(1)).patchGroup(eq("scim-group-b"), anyString());
    }

    @Test
    void userEventReachesEveryTargetBeforeGlobalDuplicateIsDebounced() {
        Fixture fixture = fixture();
        when(fixture.targetA().findUserIdByExternalId(USER_ID))
                .thenReturn(Optional.of("scim-user-a"));
        when(fixture.targetB().findUserIdByExternalId(USER_ID))
                .thenReturn(Optional.of("scim-user-b"));
        when(fixture.targetA().patchUser(anyString(), anyString())).thenReturn(true);
        when(fixture.targetB().patchUser(anyString(), anyString())).thenReturn(true);

        AdminEvent event = event(ResourceType.USER, OperationType.UPDATE, "users/" + USER_ID);

        fixture.provider().onEvent(event, false);
        fixture.provider().onEvent(event, false);

        verify(fixture.targetA(), times(1)).patchUser(eq("scim-user-a"), anyString());
        verify(fixture.targetB(), times(1)).patchUser(eq("scim-user-b"), anyString());
    }

    @Test
    void groupCrudEventReachesEveryTarget() {
        Fixture fixture = fixture();
        when(fixture.targetA().createGroup(anyString())).thenReturn(true);
        when(fixture.targetB().createGroup(anyString())).thenReturn(true);

        AdminEvent event = event(ResourceType.GROUP, OperationType.CREATE, "groups/" + GROUP_ID);

        fixture.provider().onEvent(event, false);

        verify(fixture.targetA(), times(1)).createGroup(anyString());
        verify(fixture.targetB(), times(1)).createGroup(anyString());
    }

    @Test
    void groupCreateAppliesEachTargetsTemplate() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(ScimTargetProviderFactory.CFG_GROUP_CREATE_TEMPLATE,
                "{\"urn:example:ext\": {\"email\": \"{name}@{attr:domain}\"}}")));
        when(fixture.group().getFirstAttribute("domain")).thenReturn("example.com");
        when(fixture.targetA().createGroup(anyString())).thenReturn(true);
        when(fixture.targetB().createGroup(anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP, OperationType.CREATE, "groups/" + GROUP_ID), false);

        verify(fixture.targetA()).createGroup(argThat(body ->
                body.contains("\"urn:example:ext\"") && body.contains("\"team@example.com\"")));
        verify(fixture.targetB()).createGroup(argThat(body -> !body.contains("urn:example:ext")));
    }

    @Test
    void groupCreateIsSkippedWhenTemplateAttributeIsMissing() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(ScimTargetProviderFactory.CFG_GROUP_CREATE_TEMPLATE,
                "{\"urn:example:ext\": {\"email\": \"{attr:mail}\"}}")));
        when(fixture.targetB().createGroup(anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP, OperationType.CREATE, "groups/" + GROUP_ID), false);

        verify(fixture.targetA(), never()).createGroup(anyString());
        verify(fixture.targetB(), times(1)).createGroup(anyString());
    }

    @Test
    void groupCreateSendsTheDisplayNameAttributeAndKeepsTheNameForTheTemplate() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(
                ScimTargetProviderFactory.CFG_GROUP_DISPLAY_NAME_ATTRIBUTE, "displayName",
                ScimTargetProviderFactory.CFG_GROUP_CREATE_TEMPLATE,
                "{\"urn:example:ext\": {\"email\": \"{name}@example.com\"}}")));
        when(fixture.group().getFirstAttribute("displayName")).thenReturn("Team Österreich");
        when(fixture.targetA().createGroup(anyString())).thenReturn(true);
        when(fixture.targetB().createGroup(anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP, OperationType.CREATE, "groups/" + GROUP_ID), false);

        verify(fixture.targetA()).createGroup(argThat(body ->
                body.contains("\"displayName\" : \"Team Österreich\"") && body.contains("\"team@example.com\"")));
        // target-b has no display name attribute configured: plain group name
        verify(fixture.targetB()).createGroup(argThat(body -> body.contains("\"displayName\": \"team\"")));
    }

    @Test
    void groupWithoutTheAttributeUsesItsName() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(
                ScimTargetProviderFactory.CFG_GROUP_DISPLAY_NAME_ATTRIBUTE, "displayName")));
        when(fixture.group().getFirstAttribute("displayName")).thenReturn("  ");
        when(fixture.targetA().createGroup(anyString())).thenReturn(true);
        when(fixture.targetB().createGroup(anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP, OperationType.CREATE, "groups/" + GROUP_ID), false);

        verify(fixture.targetA()).createGroup(argThat(body -> body.contains("\"displayName\": \"team\"")));
    }

    @Test
    void groupUpdatePatchesTheDisplayNameAttribute() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(
                ScimTargetProviderFactory.CFG_GROUP_DISPLAY_NAME_ATTRIBUTE, "displayName")));
        when(fixture.group().getFirstAttribute("displayName")).thenReturn("Team Österreich");
        when(fixture.targetA().findGroupIdByExternalId(GROUP_ID)).thenReturn(Optional.of("scim-group-a"));
        when(fixture.targetA().patchGroup(anyString(), anyString())).thenReturn(true);
        when(fixture.targetB().findGroupIdByExternalId(GROUP_ID)).thenReturn(Optional.of("scim-group-b"));
        when(fixture.targetB().patchGroup(anyString(), anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP, OperationType.UPDATE, "groups/" + GROUP_ID), false);

        verify(fixture.targetA()).patchGroup(eq("scim-group-a"), argThat(body -> body.contains("Team Österreich")));
        verify(fixture.targetB()).patchGroup(eq("scim-group-b"), argThat(body -> body.contains("\"value\":\"team\"")));
    }

    @Test
    void firstMemberCreatesAMissingSyncedGroup() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(
                ScimTargetProviderFactory.CFG_GROUP_DISPLAY_NAME_ATTRIBUTE, "displayName",
                ScimTargetProviderFactory.CFG_GROUP_CREATE_TEMPLATE,
                "{\"urn:example:ext\": {\"email\": \"{name}@example.com\"}}")));
        when(fixture.group().getFirstAttribute("displayName")).thenReturn("Team");
        // missing at first, found after the create
        when(fixture.targetA().findGroupIdByExternalId(GROUP_ID)).thenReturn(Optional.empty(), Optional.of("scim-group-a"));
        when(fixture.targetA().createGroup(anyString())).thenReturn(true);
        when(fixture.targetA().findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-user-a"));
        when(fixture.targetA().patchGroup(anyString(), anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.CREATE,
                "users/" + USER_ID + "/groups/" + GROUP_ID), false);

        verify(fixture.targetA()).createGroup(argThat(body -> body.contains("team@example.com") && body.contains("Team")));
        verify(fixture.targetA()).patchGroup(eq("scim-group-a"), argThat(body -> body.contains("scim-user-a")));
    }

    @Test
    void removingAMemberNeverCreatesAGroup() {
        Fixture fixture = fixture(Map.of());
        when(fixture.targetA().findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-user-a"));

        fixture.provider().onEvent(event(ResourceType.GROUP_MEMBERSHIP, OperationType.DELETE,
                "users/" + USER_ID + "/groups/" + GROUP_ID), false);

        verify(fixture.targetA(), never()).createGroup(anyString());
    }

    @Test
    void userUpdateHonoursEachTargetsEmailSettings() {
        Fixture fixture = fixture(Map.of("target-a", Map.of(
                ScimTargetProviderFactory.CFG_EMAIL_SYNC, "create",
                ScimTargetProviderFactory.CFG_EMAIL_TYPE, "home",
                ScimTargetProviderFactory.CFG_EMAIL_PRIMARY, "false")));
        when(fixture.targetA().findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-user-a"));
        when(fixture.targetB().findUserIdByExternalId(USER_ID)).thenReturn(Optional.of("scim-user-b"));
        when(fixture.targetA().patchUser(anyString(), anyString())).thenReturn(true);
        when(fixture.targetB().patchUser(anyString(), anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.USER, OperationType.UPDATE, "users/" + USER_ID), false);

        verify(fixture.targetA()).patchUser(eq("scim-user-a"),
                argThat(body -> !body.contains("emails") && !body.contains("alice@example.com")));
        verify(fixture.targetB()).patchUser(eq("scim-user-b"),
                argThat(body -> body.contains("emails[primary eq true].value")));
    }

    @Test
    void userCreateFollowsEachTargetsEmailSettings() {
        Fixture fixture = fixture(Map.of(
                "target-a", Map.of(ScimTargetProviderFactory.CFG_EMAIL_SYNC, "create",
                        ScimTargetProviderFactory.CFG_EMAIL_TYPE, "home",
                        ScimTargetProviderFactory.CFG_EMAIL_PRIMARY, "false"),
                "target-b", Map.of(ScimTargetProviderFactory.CFG_EMAIL_SYNC, "never")));
        when(fixture.targetA().createUser(anyString())).thenReturn(true);
        when(fixture.targetB().createUser(anyString())).thenReturn(true);

        fixture.provider().onEvent(event(ResourceType.USER, OperationType.CREATE, "users/" + USER_ID), false);

        verify(fixture.targetA()).createUser(argThat(body ->
                body.contains("\"type\": \"home\"") && body.contains("alice@example.com") && !body.contains("\"primary\"")));
        verify(fixture.targetB()).createUser(argThat(body -> !body.contains("emails")));
    }

    private static Fixture fixture() {
        return fixture(Map.of());
    }

    /** extraConfig: target id -> additional config entries for that target. */
    private static Fixture fixture(Map<String, Map<String, String>> extraConfig) {
        KeycloakSession session = mock(KeycloakSession.class);
        RealmProvider realms = mock(RealmProvider.class);
        UserProvider users = mock(UserProvider.class);
        GroupProvider groups = mock(GroupProvider.class);
        RealmModel realm = mock(RealmModel.class);
        UserModel user = mock(UserModel.class);
        GroupModel group = mock(GroupModel.class);

        ComponentModel componentA = target("target-a", "https://target-a.example/scim/v2", extraConfig.getOrDefault("target-a", Map.of()));
        ComponentModel componentB = target("target-b", "https://target-b.example/scim/v2", extraConfig.getOrDefault("target-b", Map.of()));

        when(session.realms()).thenReturn(realms);
        when(session.users()).thenReturn(users);
        when(session.groups()).thenReturn(groups);
        when(realms.getRealm(REALM_ID)).thenReturn(realm);
        when(users.getUserById(realm, USER_ID)).thenReturn(user);
        when(groups.getGroupById(realm, GROUP_ID)).thenReturn(group);
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn("realm");
        when(realm.getComponentsStream()).thenAnswer(ignored -> Stream.of(componentA, componentB));
        when(user.getId()).thenReturn(USER_ID);
        when(user.getUsername()).thenReturn("alice");
        when(user.getFirstName()).thenReturn("Alice");
        when(user.getLastName()).thenReturn("Example");
        when(user.getEmail()).thenReturn("alice@example.com");
        when(user.isEnabled()).thenReturn(true);
        when(group.getName()).thenReturn("team");
        when(group.getId()).thenReturn(GROUP_ID);

        ScimClient targetA = mock(ScimClient.class);
        ScimClient targetB = mock(ScimClient.class);
        Map<String, ScimClient> clients = Map.of(
                "https://target-a.example/scim/v2", targetA,
                "https://target-b.example/scim/v2", targetB);

        ScimEventListenerProvider provider = new ScimEventListenerProvider(
                session, (baseUrl, token) -> clients.get(baseUrl), () -> 1_000L);
        return new Fixture(provider, targetA, targetB, group);
    }

    private static ComponentModel target(String id, String baseUrl, Map<String, String> extraConfig) {
        ComponentModel target = new ComponentModel();
        target.setId(id);
        target.setName(id);
        target.setProviderId(ScimTargetProviderFactory.ID);

        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle(ScimTargetProviderFactory.CFG_BASE_URL, baseUrl);
        config.putSingle(ScimTargetProviderFactory.CFG_TOKEN, "token");
        config.putSingle(ScimTargetProviderFactory.CFG_SYNC_GROUPS, "true");
        extraConfig.forEach(config::putSingle);
        target.setConfig(config);
        return target;
    }

    private static AdminEvent event(ResourceType resourceType, OperationType operation, String path) {
        AdminEvent event = new AdminEvent();
        event.setRealmId(REALM_ID);
        event.setResourceType(resourceType);
        event.setOperationType(operation);
        event.setResourcePath(path);
        return event;
    }

    private record Fixture(ScimEventListenerProvider provider, ScimClient targetA, ScimClient targetB, GroupModel group) { }
}
