package es.diegosr.keycloak_scim_outbound;

import es.diegosr.keycloak_scim_outbound.sync.ScimQueue;
import es.diegosr.keycloak_scim_outbound.ui.ScimTargetProviderFactory;
import org.keycloak.component.ComponentModel;
import org.keycloak.events.*;
import org.keycloak.events.admin.*;
import org.keycloak.models.*;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/** Transactional source intents only. Never sends HTTP inside a Keycloak event. */
public class ScimEventListenerProvider implements EventListenerProvider {
    private static final Set<EventType> EVENTS = Set.of(EventType.REGISTER, EventType.UPDATE_PROFILE,
            EventType.UPDATE_EMAIL, EventType.DELETE_ACCOUNT);
    private final KeycloakSession session;
    private final Function<KeycloakSession, ScimQueue> queues;
    public ScimEventListenerProvider(KeycloakSession session) { this(session, ScimQueue::new); }
    ScimEventListenerProvider(KeycloakSession session, Function<KeycloakSession, ScimQueue> queues) {
        this.session = session; this.queues = queues;
    }
    @Override public void onEvent(Event event) {
        if (event == null || event.getError() != null || !EVENTS.contains(event.getType()) || event.getUserId() == null) return;
        RealmModel realm = session.realms().getRealm(event.getRealmId());
        if (realm == null) return;
        ScimQueue queue = queues.apply(session);
        for (ComponentModel target : targets(realm)) {
            queue.user(realm, target, event.getUserId(), event.getType() == EventType.DELETE_ACCOUNT);
            queue.affectedGroups(realm, target, event.getUserId());
        }
    }
    @Override public void onEvent(AdminEvent event, boolean includeRepresentation) {
        if (event == null || event.getError() != null || event.getResourcePath() == null || event.getOperationType() == null) return;
        if (!Set.of(OperationType.CREATE, OperationType.UPDATE, OperationType.DELETE).contains(event.getOperationType())) return;
        RealmModel realm = session.realms().getRealm(event.getRealmId());
        if (realm == null) return;
        String path = "/" + event.getResourcePath().replaceFirst("^/+", "");
        // Keycloak URI event paths are decoded, so a federated user ID can itself contain '/'.
        String user = path.startsWith("/users/") ? path.substring("/users/".length()) : null;
        String group = segment(path, "groups");
        if (event.getResourceType() == ResourceType.GROUP_MEMBERSHIP) {
            if (path.startsWith("/users/")) {
                int delimiter = path.lastIndexOf("/groups/");
                if (delimiter <= "/users/".length()) return;
                user = path.substring("/users/".length(), delimiter);
                group = path.substring(delimiter + "/groups/".length());
            } else if (path.startsWith("/groups/")) {
                int delimiter = path.indexOf("/members/", "/groups/".length());
                if (delimiter <= "/groups/".length()) return;
                group = path.substring("/groups/".length(), delimiter);
                user = path.substring(delimiter + "/members/".length());
            } else return;
        } else if (event.getResourceType() == ResourceType.GROUP) {
            int child = path.lastIndexOf("/children/");
            if (child >= 0) group = path.substring(child + "/children/".length());
        }
        if (user != null && user.isBlank()) user = null;
        if (group != null && group.isBlank()) group = null;
        if (event.getResourceType() == ResourceType.USER && user != null) {
            ScimQueue queue = queues.apply(session);
            for (ComponentModel target : targets(realm)) {
                queue.user(realm, target, user, event.getOperationType() == OperationType.DELETE);
                queue.affectedGroups(realm, target, user);
            }
        } else if (event.getResourceType() == ResourceType.GROUP_MEMBERSHIP && user != null && group != null) {
            ScimQueue queue = queues.apply(session);
            for (ComponentModel target : targets(realm)) {
                queue.refreshUser(realm, target, user);
                queue.group(realm, target, group, false);
                // Scope entry/exit can affect this user's membership in other managed groups too.
                queue.affectedGroups(realm, target, user);
            }
        } else if (event.getResourceType() == ResourceType.GROUP && group != null) {
            ScimQueue queue = queues.apply(session);
            for (ComponentModel target : targets(realm)) {
                queue.group(realm, target, group, event.getOperationType() == OperationType.DELETE);
                queue.reconcile(realm, target);
            }
        }
    }
    private static List<ComponentModel> targets(RealmModel realm) {
        return realm.getComponentsStream().filter(c -> ScimTargetProviderFactory.ID.equals(c.getProviderId()))
                .filter(c -> new org.keycloak.storage.UserStorageProviderModel(c).isEnabled())
                .sorted(java.util.Comparator.comparing(ComponentModel::getId)).toList();
    }
    static String segment(String path, String key) {
        if (path == null) return null;
        String[] parts = path.split("/");
        for (int i = 0; i + 1 < parts.length; i++) if (parts[i].equals(key) && !parts[i + 1].isBlank()) return parts[i + 1];
        return null;
    }
    @Override public void close() { }
}
