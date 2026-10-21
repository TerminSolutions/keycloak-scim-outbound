package es.diegosr.keycloak_scim_outbound.sync;

import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import java.util.List;

public final class ScopeResolver {
    private ScopeResolver() { }
    public static GroupModel group(KeycloakSession session, RealmModel realm, TargetSettings target) {
        if (target.filterGroup().isBlank()) return null;
        if (!target.filterGroupId().isBlank()) {
            // A deleted filter group has an empty scope; never switch to a reused name.
            return session.groups().getGroupById(realm, target.filterGroupId());
        }
        return resolveConfiguredGroup(session, realm, target.filterGroup());
    }
    public static GroupModel resolveConfiguredGroup(KeycloakSession session, RealmModel realm, String name) {
        if (name.startsWith("/")) {
            GroupModel group = KeycloakModelUtils.findGroupByPath(session, realm, name);
            if (group == null) throw new IllegalArgumentException("Filter Group path does not exist");
            return group;
        }
        List<GroupModel> groups = session.groups().searchForGroupByNameStream(realm, name, true, null, null)
                .filter(g -> name.equals(g.getName())).limit(2).toList();
        if (groups.size() != 1) throw new IllegalArgumentException("Filter Group must identify exactly one group; use its full path");
        return groups.get(0);
    }
    public static boolean inScope(KeycloakSession session, RealmModel realm, TargetSettings target, UserModel user) {
        if (target.filterGroup().isBlank()) return true;
        GroupModel group = group(session, realm, target);
        return group != null && user.getGroupsStream().anyMatch(g -> group.getId().equals(g.getId()));
    }
}
