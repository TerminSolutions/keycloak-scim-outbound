package es.diegosr.keycloak_scim_outbound.ldapsync;

import es.diegosr.keycloak_scim_outbound.util.ScimJson;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;

/** Read-only migration support for the attributes used before the durable outbox. */
public record MembershipState(String componentId, String groupId, State state) {
    public static final String ATTRIBUTE_NAME = "ldapSyncNotifier.filterGroupMembership";
    public static final String PENDING_ATTRIBUTE_NAME = "ldapSyncNotifier.pending";
    public enum State { NEW_ADDED, NEW_DELETED, SENT }
    public String toValue() {
        var value = new LinkedHashMap<String, String>();
        value.put("c", componentId); value.put("g", groupId); value.put("s", state.name());
        return ScimJson.write(value);
    }
    public static String pendingValue(String componentId) { return componentId + ":1"; }
    public static Optional<MembershipState> parse(String value) {
        if (value == null || value.isBlank()) return Optional.empty();
        try {
            var node = ScimJson.read(value);
            if (!node.isObject() || node.size() != 3) return Optional.empty();
            String component = ScimJson.string(node, "c"), group = ScimJson.string(node, "g"), state = ScimJson.string(node, "s");
            if (component == null || component.isBlank() || group == null || group.isBlank() || state == null) return Optional.empty();
            return Optional.of(new MembershipState(component, group, State.valueOf(state)));
        } catch (IllegalArgumentException e) { return Optional.empty(); }
    }
    public static Optional<MembershipState> findForComponent(List<String> values, String id) {
        return values.stream().map(MembershipState::parse).flatMap(Optional::stream).filter(s -> s.componentId.equals(id)).findFirst();
    }
}
