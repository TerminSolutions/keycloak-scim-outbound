package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.state.*;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import es.diegosr.keycloak_scim_outbound.util.ScimJson;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.*;
import java.util.LinkedHashSet;
import java.util.Set;

public final class ScimProcessor {
    private ScimProcessor() { }
    public static Completion process(KeycloakSession session, Work work) {
        session.setAttribute(ScimQueue.PROCESSING, true);
        RealmModel realm = session.realms().getRealm(work.realmId());
        if (realm == null) return Completion.notAttempted(work, "realm_missing");
        session.getContext().setRealm(realm);
        ComponentModel model = realm.getComponent(work.targetId());
        if (model == null) return Completion.notAttempted(work, "target_missing");
        TargetSettings target = TargetSettings.from(model);
        if (!target.endpoint().equals(work.endpoint())) return Completion.notAttempted(work, "endpoint_changed");
        if (!new org.keycloak.storage.UserStorageProviderModel(model).isEnabled()) {
            return Completion.notAttempted(work, "target_disabled");
        }
        if (work.type().equals("Reconcile")) {
            boolean full = work.desired() != null && ScimJson.field(ScimJson.read(work.desired()), "full").asBoolean(false);
            ScimReconciler.enqueue(session, realm, model, full);
            return new Completion(true, false, null, null, null, true, null, 0, false, false);
        }
        ScimProvisioner provisioner = new ScimProvisioner(target, target.client(), binding ->
                org.keycloak.models.utils.KeycloakModelUtils.suspendJtaTransaction(session.getKeycloakSessionFactory(), () ->
                        org.keycloak.models.utils.KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), checkpointSession ->
                                new ScimStore(checkpointSession).checkpoint(work, binding, System.currentTimeMillis()))));
        if (work.type().equals("Users")) {
            UserModel user = session.users().getUserById(realm, work.sourceId());
            if (sourceUnavailable(session, realm, work.sourceId(), user)) return Completion.notAttempted(work, "source_storage_unavailable");
            boolean delete = user == null || !ScopeResolver.inScope(session, realm, target, user);
            UserSnapshot snapshot = null;
            if (user != null) {
                if (delete) {
                    try { snapshot = UserSnapshot.from(user, target); } catch (IllegalArgumentException ignored) { }
                } else {
                    try { snapshot = UserSnapshot.from(user, target); }
                    catch (IllegalArgumentException e) {
                        if (user.isEnabled()) return Completion.notAttempted(work, "missing_user_name");
                        snapshot = new UserSnapshot(user.getId(), null, user.getFirstName(), user.getLastName(), user.getEmail(), false);
                    }
                }
            }
            if (snapshot == null && work.desired() != null) {
                try { snapshot = ScimJson.JSON.readValue(work.desired(), UserSnapshot.class); }
                catch (Exception e) { return Completion.notAttempted(work, "invalid_user_snapshot"); }
            }
            Completion result = provisioner.provision(withDelete(work, delete), snapshot, null, Set.of());
            return result;
        }
        if (work.type().equals("Groups")) {
            if (!target.groups()) return Completion.notAttempted(work, "group_sync_disabled");
            GroupModel group = session.groups().getGroupById(realm, work.sourceId());
            boolean delete = group == null || !target.groupAllowed(group.getName());
            String name = group == null ? work.lastName() : group.getName();
            if (name == null && work.desired() != null) name = ScimJson.string(ScimJson.read(work.desired()), "name");
            Set<String> members = new LinkedHashSet<>();
            if (!delete) {
                ScimStore store = new ScimStore(session);
                ScimQueue queue = new ScimQueue(session, store);
                boolean incomplete = false;
                for (UserModel user : session.users().getGroupMembersStream(realm, group).toList()) {
                    if (sourceUnavailable(session, realm, user.getId(), user)) return Completion.notAttempted(work, "source_storage_unavailable");
                    if (!user.isEnabled() || !ScopeResolver.inScope(session, realm, target, user)) continue;
                    ScimResourceEntity binding = store.find(target, "Users", user.getId());
                    if (binding == null || binding.pending || binding.remoteId == null) {
                        if (binding == null || !binding.pending) queue.refreshUser(realm, model, user.getId());
                        incomplete = true;
                    } else members.add(binding.remoteId);
                }
                if (incomplete) return Completion.notAttempted(work, "user_dependencies_pending");
                // A failed federation query can omit old members rather than throwing.
                Set<String> previous = new LinkedHashSet<>();
                var tracked = ScimJson.read(work.members() == null ? "[]" : work.members());
                if (!tracked.isArray()) return Completion.notAttempted(work, "invalid_membership_state");
                for (var member : tracked) {
                    if (!member.isTextual()) return Completion.notAttempted(work, "invalid_membership_state");
                    if (!members.contains(member.textValue())) previous.add(member.textValue());
                }
                if (!previous.isEmpty()) {
                    for (ScimResourceEntity binding : store.resources(target.id())) {
                        if (!binding.type.equals("Users") || !binding.endpoint.equals(target.endpoint()) || !previous.contains(binding.remoteId)) continue;
                        UserModel former = session.users().getUserById(realm, binding.sourceId);
                        if (sourceUnavailable(session, realm, binding.sourceId, former)) return Completion.notAttempted(work, "source_storage_unavailable");
                    }
                }
            }
            return provisioner.provision(withDelete(work, delete), null, name, members);
        }
        return Completion.notAttempted(work, "unknown_resource_type");
    }
    private static boolean sourceUnavailable(KeycloakSession session, RealmModel realm, String id, UserModel user) {
        if (SourceAvailability.unavailable(realm, id, user)) return true;
        // Import validation can return null while the local imported row still exists.
        return user == null && org.keycloak.storage.StorageId.isLocalStorage(id)
                && org.keycloak.storage.UserStoragePrivateUtil.userLocalStorage(session).getUserById(realm, id) != null;
    }
    public static Work withDelete(Work w, boolean delete) {
        return new Work(w.id(), w.targetId(), w.realmId(), w.endpoint(), w.type(), w.sourceId(), w.remoteId(), w.lastName(),
                w.desired(), w.members(), delete, w.generation(), w.attempts(), w.uncertain(), w.canCreate(), w.leaseOwner());
    }
}
