package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.ldapsync.MembershipState;
import es.diegosr.keycloak_scim_outbound.state.*;
import org.keycloak.models.*;
import org.keycloak.storage.UserStoragePrivateUtil;
import org.keycloak.component.ComponentModel;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Source enumeration only. Writes are queued; partial enumeration never removes remote memberships. */
public final class ScimReconciler {
    private ScimReconciler() { }
    public static void enqueue(KeycloakSession session, RealmModel realm, ComponentModel model, boolean full) {
        TargetSettings target = TargetSettings.from(model);
        ScimStore store = new ScimStore(session);
        ScimQueue queue = new ScimQueue(session, store);
        Set<String> users = new HashSet<>(), groups = new HashSet<>();
        if (target.filterGroup().isBlank()) {
            if (full) {
                int offset = 0;
                while (true) {
                    var page = session.users().searchForUserStream(realm, Map.of(), offset, 200).toList();
                    for (UserModel user : page) users.add(user.getId());
                    if (page.size() < 200) break;
                    offset += page.size();
                }
            }
        } else {
            GroupModel filter = ScopeResolver.group(session, realm, target);
            if (filter != null) {
                session.users().getGroupMembersStream(realm, filter).forEach(u -> users.add(u.getId()));
                String sentinel = new MembershipState(target.id(), filter.getId(), MembershipState.State.SENT).toValue();
                UserStoragePrivateUtil.userLocalStorage(session).searchForUserByUserAttributeStream(realm, MembershipState.ATTRIBUTE_NAME, sentinel)
                        .forEach(u -> users.add(u.getId()));
            }
        }
        UserStoragePrivateUtil.userLocalStorage(session).searchForUserByUserAttributeStream(realm, MembershipState.PENDING_ATTRIBUTE_NAME,
                MembershipState.pendingValue(target.id()))
                .filter(u -> MembershipState.findForComponent(u.getAttributeStream(MembershipState.ATTRIBUTE_NAME).toList(), target.id()).isPresent())
                .forEach(u -> users.add(u.getId()));
        for (ScimResourceEntity row : store.resources(target.id())) {
            if (!row.endpoint.equals(target.endpoint())) continue;
            if (row.type.equals("Users")) users.add(row.sourceId);
            if (row.type.equals("Groups")) groups.add(row.sourceId);
        }
        if (target.groups()) {
            session.groups().getGroupsStream(realm).filter(g -> target.groupAllowed(g.getName())).forEach(g -> {
                groups.add(g.getId());
                session.users().getGroupMembersStream(realm, g).forEach(u -> users.add(u.getId()));
            });
        }
        // Per-user reads are delayed until processing, after the entire LDAP transaction commits.
        for (String id : users) queue.refreshUser(realm, model, id);
        for (String id : groups) queue.group(realm, model, id, session.groups().getGroupById(realm, id) == null);
    }
}
