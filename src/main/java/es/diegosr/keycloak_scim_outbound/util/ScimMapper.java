package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import es.diegosr.keycloak_scim_outbound.sync.UserSnapshot;
import java.util.List;
import java.util.Map;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;

public final class ScimMapper {
    public static final String PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    public static final String USER = "urn:ietf:params:scim:schemas:core:2.0:User";
    public static final String GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
    private ScimMapper() { }

    public static String createUser(UserSnapshot user, SchemaRules rules) {
        ObjectNode node = JSON.createObjectNode();
        node.putArray("schemas").add(USER);
        put(node, "externalId", user.id(), rules);
        put(node, "userName", user.userName(), rules);
        if (!node.has("userName")) throw new IllegalArgumentException("userName is not writable");
        ObjectNode name = JSON.createObjectNode();
        if (user.givenName() != null && rules.writable("name.givenName", false)) name.put("givenName", user.givenName());
        if (user.familyName() != null && rules.writable("name.familyName", false)) name.put("familyName", user.familyName());
        if (!name.isEmpty()) node.set("name", name);
        if (user.email() != null && !user.email().isBlank() && rules.writable("emails", false) && rules.writable("emails.value", false)) {
            ObjectNode email = JSON.createObjectNode().put("value", user.email());
            if (rules.writable("emails.type", false)) email.put("type", "work");
            if (rules.writable("emails.primary", false)) email.put("primary", true);
            node.putArray("emails").add(email);
        }
        if (rules.writable("active", false)) node.put("active", user.active());
        else if (!user.active()) throw new IllegalArgumentException("Cannot create an inactive user");
        return write(node);
    }

    public static String userPatch(UserSnapshot user, JsonNode remote, SchemaRules rules, boolean syncEmail) {
        ArrayNode operations = JSON.createArrayNode();
        String external = string(remote, "externalId");
        if ((external == null || external.isEmpty()) && rules.writable("externalId", false)) add(operations, "add", "externalId", user.id());
        replace(operations, "userName", user.userName(), string(remote, "userName"), rules);
        JsonNode name = field(remote, "name");
        if (rules.writable("name", !name.isEmpty())) {
            replace(operations, "name.givenName", user.givenName(), string(name, "givenName"), rules);
            replace(operations, "name.familyName", user.familyName(), string(name, "familyName"), rules);
        }
        if (syncEmail && user.email() != null && !user.email().isBlank()
                && rules.writable("emails", !field(remote, "emails").isEmpty())) {
            JsonNode emails = field(remote, "emails");
            if (!emails.isNull() && !emails.isArray()) throw new IllegalArgumentException("Invalid remote emails");
            JsonNode selected = null;
            boolean primary = false;
            for (JsonNode email : emails) {
                if (field(email, "primary").asBoolean(false)) primary = true;
                if ("work".equalsIgnoreCase(string(email, "type")) && selected == null) selected = email;
            }
            if (selected == null) {
                // New work entries require a writable discriminator; do not overwrite read-only metadata.
                if (rules.writable("emails.type", false) && rules.writable("emails.value", false)) {
                    ObjectNode email = JSON.createObjectNode().put("value", user.email()).put("type", "work");
                    if (rules.writable("emails.primary", false)) email.put("primary", !primary);
                    add(operations, "add", "emails", List.of(email));
                }
            } else {
                String old = string(selected, "value");
                if (old == null || old.isBlank()) throw new IllegalArgumentException("Invalid work email");
                long count = java.util.stream.StreamSupport.stream(emails.spliterator(), false)
                        .filter(e -> old.equalsIgnoreCase(string(e, "value"))).count();
                if (count != 1) throw new IllegalArgumentException("Ambiguous work email");
                if (!old.equalsIgnoreCase(user.email()) && rules.writable("emails.value", true)) {
                    add(operations, "replace", "emails[value eq " + write(old) + "].value", user.email());
                }
            }
        }
        return operations.isEmpty() ? null : patch(operations);
    }
    public static String activePatch(boolean active) { return one("replace", "active", active); }
    public static String createGroup(String name, String id, SchemaRules rules) {
        ObjectNode node = JSON.createObjectNode();
        node.putArray("schemas").add(GROUP);
        put(node, "externalId", id, rules);
        put(node, "displayName", name, rules);
        if (!node.has("displayName")) throw new IllegalArgumentException("displayName is not writable");
        return write(node);
    }
    public static String buildGroupMemberPatch(String op, String memberId) {
        if ("remove".equals(op)) return one("remove", "members[value eq " + write(memberId) + "]", null);
        if (!"add".equals(op)) throw new IllegalArgumentException("Invalid membership operation");
        return one("add", "members", List.of(Map.of("value", memberId)));
    }
    public static String buildPatchGroupDisplayName(String name) { return one("replace", "displayName", name); }
    public static String one(String op, String path, Object value) {
        ArrayNode operations = JSON.createArrayNode();
        add(operations, op, path, value);
        return patch(operations);
    }
    private static void replace(ArrayNode ops, String path, String desired, String old, SchemaRules rules) {
        boolean equal = desired != null && (path.equals("userName") ? desired.equalsIgnoreCase(old) : desired.equals(old));
        if (desired != null && !equal && rules.writable(path, old != null)) add(ops, old == null ? "add" : "replace", path, desired);
    }
    private static void put(ObjectNode node, String path, String value, SchemaRules rules) {
        if (value != null && rules.writable(path, false)) node.put(path, value);
    }
    private static void add(ArrayNode ops, String op, String path, Object value) {
        ObjectNode operation = ops.addObject().put("op", op).put("path", path);
        if (value != null) operation.set("value", JSON.valueToTree(value));
    }
    private static String patch(ArrayNode ops) {
        ObjectNode node = JSON.createObjectNode();
        node.putArray("schemas").add(PATCH);
        node.set("Operations", ops);
        return write(node);
    }
}
