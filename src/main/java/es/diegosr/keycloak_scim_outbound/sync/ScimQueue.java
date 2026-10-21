package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.state.ScimStore;
import es.diegosr.keycloak_scim_outbound.util.ScimJson;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.*;
import java.util.Map;

/** Durable intents are written in the originating transaction, including LDAP imports. */
public class ScimQueue {
    public static final String PROCESSING = "scim.outbound.processing";
    private static final String DISPATCH = "scim.outbound.dispatch";
    private static final Logger LOG = Logger.getLogger(ScimQueue.class);
    private final KeycloakSession session;
    private final ScimStore store;
    public ScimQueue(KeycloakSession session) { this(session, new ScimStore(session)); }
    public ScimQueue(KeycloakSession session, ScimStore store) { this.session = session; this.store = store; }

    public void user(RealmModel realm, ComponentModel model, String id, boolean deleted) {
        TargetSettings settings = TargetSettings.from(model);
        UserModel user = deleted ? null : session.users().getUserById(realm, id);
        String desired = null;
        if (user != null) {
            UserSnapshot snapshot;
            try { snapshot = UserSnapshot.from(user, settings); }
            catch (IllegalArgumentException e) {
                // Keep the intent (especially a disable) even if the configured name is missing.
                snapshot = new UserSnapshot(user.getId(), null, user.getFirstName(), user.getLastName(), user.getEmail(), user.isEnabled());
            }
            desired = ScimJson.write(snapshot);
        }
        store.enqueue(realm.getId(), settings, "Users", id, desired, deleted, true);
        dispatchAfterCommit();
    }
    public void refreshUser(RealmModel realm, ComponentModel model, String id) {
        // Reading profile/membership before the other LDAP mappers finish is unsafe.
        TargetSettings settings = TargetSettings.from(model);
        store.enqueue(realm.getId(), settings, "Users", id, null, false, true);
        dispatchAfterCommit();
    }
    public void group(RealmModel realm, ComponentModel model, String id, boolean deleted) {
        TargetSettings settings = TargetSettings.from(model);
        GroupModel group = deleted ? null : session.groups().getGroupById(realm, id);
        if (!settings.groups()) return;
        boolean allowed = group != null && settings.groupAllowed(group.getName());
        if (!allowed && store.find(settings, "Groups", id) == null) return;
        String desired = group == null ? null : ScimJson.write(Map.of("name", group.getName()));
        store.enqueue(realm.getId(), settings, "Groups", id, desired, deleted || !allowed, true);
        dispatchAfterCommit();
    }
    public void reconcile(RealmModel realm, ComponentModel model) {
        reconcile(realm, model, false);
    }
    public void reconcile(RealmModel realm, ComponentModel model, boolean full) {
        store.enqueue(realm.getId(), TargetSettings.from(model), "Reconcile", "scope", ScimJson.write(Map.of("full", full)), false, true);
        dispatchAfterCommit();
    }
    public void affectedGroups(RealmModel realm, ComponentModel model, String userId) {
        TargetSettings target = TargetSettings.from(model);
        if (!target.groups()) return;
        java.util.Set<String> ids = new java.util.HashSet<>();
        UserModel user = session.users().getUserById(realm, userId);
        if (user != null) user.getGroupsStream().forEach(g -> ids.add(g.getId()));
        store.resources(target.id()).stream().filter(r -> r.endpoint.equals(target.endpoint()) && r.type.equals("Groups"))
                .forEach(r -> ids.add(r.sourceId));
        for (String id : ids) group(realm, model, id, session.groups().getGroupById(realm, id) == null);
    }

    private void dispatchAfterCommit() {
        if (Boolean.TRUE.equals(session.getAttribute(PROCESSING)) || session.getAttribute(DISPATCH) != null) return;
        session.setAttribute(DISPATCH, true);
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override protected void commitImpl() {
                // Do not propagate remote failures into an already-committed Keycloak request.
                try { ScimWorker.schedule(factory); }
                catch (RuntimeException e) { LOG.error("SCIM dispatch failed; durable work remains pending"); }
            }
            @Override protected void rollbackImpl() { }
        });
    }
}
