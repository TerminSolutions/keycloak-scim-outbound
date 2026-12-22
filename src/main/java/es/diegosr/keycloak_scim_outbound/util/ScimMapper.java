package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.keycloak.models.UserModel;

import java.util.Iterator;
import java.util.Map;

/**
 * Builds SCIM v2 User payloads from Keycloak's UserModel.
 * Keep all string escaping / normalization here.
 */
public final class ScimMapper {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String GROUP_SCHEMA = GroupCreateTemplate.GROUP_SCHEMA;

    private ScimMapper() {}

    /** Backward-compatible wrapper: uses Keycloak username if no explicit SCIM userName is provided. */
    public static String buildCreateUser(UserModel user) {
        String fallback = user != null ? user.getUsername() : "";
        return buildCreateUser(user, fallback);
    }

    /** Build SCIM User JSON for POST /Users with explicit SCIM userName (strategy-based). */
    public static String buildCreateUser(UserModel user, String scimUserName) {
        return buildCreateUser(user, scimUserName, EmailSettings.DEFAULT);
    }

    /**
     * Build SCIM User JSON for POST /Users. The "emails" attribute follows {@code email}: one entry
     * with the configured type, marked primary if configured. It is omitted when the settings say
     * so or the user has no email.
     */
    public static String buildCreateUser(UserModel user, String scimUserName, EmailSettings email) {
        final String given     = esc(nvl(user != null ? user.getFirstName()  : null));
        final String family    = esc(nvl(user != null ? user.getLastName()   : null));
        final String address   = esc(nvl(user != null ? user.getEmail()      : null));
        final String uname     = esc(nvl(scimUserName));
        final String extId     = esc(nvl(user != null ? user.getId()         : null));
        final String active    = (user != null && user.isEnabled()) ? "true" : "false";

        final String emails = (email.onCreate() && !address.isBlank())
            ? "\n  \"emails\": [ { \"value\": \"" + address + "\", \"type\": \"" + email.type() + "\""
                + (email.primary() ? ", \"primary\": true" : "") + " } ],"
            : "";

        return """
            {
              "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
              "externalId": "%s",
              "userName": "%s",
              "name": { "givenName": "%s", "familyName": "%s" },%s
              "active": %s
            }
            """.formatted(extId, uname, given, family, emails, active);
    }

    /** Backward-compatible wrapper: PATCH without touching externalId. */
    public static String buildPatchUser(UserModel user) {
        return buildPatchUser(user, null);
    }

    /**
     * Build SCIM PatchOp JSON for PATCH /Users/{id}.
     * When {@code externalId} is provided, an "add" op is included so already-provisioned
     * users that lack an externalId get one set on update/upsert.
     */
    public static String buildPatchUser(UserModel user, String externalId) {
        return buildPatchUser(user, externalId, EmailSettings.DEFAULT);
    }

    /**
     * Build SCIM PatchOp JSON for PATCH /Users/{id}. The email is replaced only when
     * {@code email} syncs on update and the user has one, at {@link EmailSettings#patchPath()}.
     */
    public static String buildPatchUser(UserModel user, String externalId, EmailSettings email) {
        final String given  = esc(nvl(user != null ? user.getFirstName() : null));
        final String family = esc(nvl(user != null ? user.getLastName()  : null));
        final String address = esc(nvl(user != null ? user.getEmail()     : null));
        final String active = (user != null && user.isEnabled()) ? "true" : "false";
        final String extId  = esc(nvl(externalId));

        StringBuilder ops = new StringBuilder();
        if (!extId.isEmpty()) {
            ops.append("    {\"op\":\"add\",\"path\":\"externalId\",\"value\":\"").append(extId).append("\"},\n");
        }
        ops.append("    {\"op\":\"replace\",\"path\":\"name.givenName\",\"value\":\"").append(given).append("\"},\n");
        ops.append("    {\"op\":\"replace\",\"path\":\"name.familyName\",\"value\":\"").append(family).append("\"},\n");
        if (email.onUpdate() && !address.isBlank()) {
            ops.append("    {\"op\":\"replace\",\"path\":\"").append(esc(email.patchPath()))
               .append("\",\"value\":\"").append(address).append("\"},\n");
        }
        ops.append("    {\"op\":\"replace\",\"path\":\"active\",\"value\":").append(active).append("}");

        return "{\n"
             + "  \"schemas\": [\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\n"
             + "  \"Operations\": [\n"
             + ops
             + "\n  ]\n}\n";
    }

    /** Patch to deactivate (active=false). */
    public static String buildDeactivatePatch() {
        return """
            {
              "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              "Operations": [
                {"op":"replace","path":"active","value":false}
              ]
            }
            """;
    }

    /** Build SCIM Group JSON for POST /Groups. externalId should be the Keycloak group ID. */
    public static String buildCreateGroup(String displayName, String externalId) {
        final String name  = esc(nvl(displayName));
        final String extId = esc(nvl(externalId));
        return """
            {
              "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
              "externalId": "%s",
              "displayName": "%s"
            }
            """.formatted(extId, name);
    }

    /**
     * Build SCIM Group JSON for POST /Groups with extra attributes from a rendered
     * {@link GroupCreateTemplate}. Top-level keys starting with "urn:" are added to schemas.
     * With a null or empty {@code extra} the result matches {@link #buildCreateGroup(String, String)}.
     */
    public static String buildCreateGroup(String displayName, String externalId, ObjectNode extra) {
        ObjectNode group = JSON.createObjectNode();
        ArrayNode schemas = group.putArray("schemas");
        schemas.add(GROUP_SCHEMA);
        group.put("externalId", nvl(externalId));
        group.put("displayName", nvl(displayName));
        if (extra != null) {
            Iterator<Map.Entry<String, JsonNode>> fields = extra.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                if (GroupCreateTemplate.isSchemaExtension(e.getKey())
                        && !containsIgnoreCase(schemas, e.getKey())) {
                    schemas.add(e.getKey());
                }
                group.set(e.getKey(), e.getValue());
            }
        }
        return group.toPrettyString();
    }

    /**
     * Build PatchOp to add a member to a SCIM group.
     * Uses the standard path+value form: {"op":"add","path":"members","value":[{"value":"id"}]}
     */
    public static String buildGroupMemberPatch(String op, String memberId) {
        final String escapedId = esc(nvl(memberId));
        if ("remove".equals(op)) {
            // RFC 7644 §3.5.2: for remove, use the path-filter form for better interoperability.
            // {"op":"remove","path":"members[value eq \"id\"]"}  (no value array)
            return "{\n"
                 + "  \"schemas\": [\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\n"
                 + "  \"Operations\": [\n"
                 + "    {\"op\":\"remove\",\"path\":\"members[value eq \\\""
                 + escapedId
                 + "\\\"]\"}\n"
                 + "  ]\n"
                 + "}\n";
        }
        return """
            {
              "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              "Operations": [
                {"op":"add","path":"members","value":[{"value":"%s"}]}
              ]
            }
            """.formatted(escapedId);
    }

    /** Build PatchOp to rename a SCIM group (replace displayName). */
    public static String buildPatchGroupDisplayName(String newDisplayName) {
        final String name = esc(nvl(newDisplayName));
        return """
            {
              "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              "Operations": [
                {"op":"replace","path":"displayName","value":"%s"}
              ]
            }
            """.formatted(name);
    }

    /* ===== helpers ===== */

    /** RFC 7643 §3: no duplicate values in schemas. URNs compare case-insensitively. */
    private static boolean containsIgnoreCase(ArrayNode values, String value) {
        for (JsonNode v : values) {
            if (v.asText().equalsIgnoreCase(value)) return true;
        }
        return false;
    }

    /** JSON escape for string values. */
    public static String esc(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    /** Null-to-empty helper. */
    public static String nvl(String s) {
        return (s == null) ? "" : s;
    }
}
