package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;

/** Only mapped core attributes are considered; unknown schema attributes are never written. */
public final class SchemaRules {
    private final Map<String, String> mutability;
    private final Map<String, Boolean> readability;
    private SchemaRules(Map<String, String> values) { this(values, Map.of()); }
    private SchemaRules(Map<String, String> values, Map<String, Boolean> readable) {
        mutability = Map.copyOf(values); readability = Map.copyOf(readable);
    }
    public static SchemaRules manual() {
        Map<String, String> values = new HashMap<>();
        for (String path : java.util.List.of("externalid", "username", "name", "name.givenname", "name.familyname",
                "active", "emails", "emails.value", "emails.type", "emails.primary", "displayname", "members", "members.value")) {
            values.put(path, "readWrite");
        }
        return new SchemaRules(values);
    }
    public static SchemaRules passbolt() {
        Map<String, String> values = new HashMap<>(manual().mutability);
        values.put("emails", "immutable");
        values.put("emails.value", "immutable");
        return new SchemaRules(values);
    }
    public static SchemaRules from(JsonNode schema) {
        Map<String, String> values = new HashMap<>();
        Map<String, Boolean> readable = new HashMap<>();
        parse(field(schema, "attributes"), "", "readWrite", true, values, readable);
        // RFC 7643 common attributes need not appear in the resource schema's list.
        values.putIfAbsent("externalid", "readWrite");
        return new SchemaRules(values, readable);
    }
    private static void parse(JsonNode attributes, String prefix, String parent, boolean parentReadable,
                              Map<String, String> values, Map<String, Boolean> readable) {
        if (!attributes.isArray()) throw new IllegalArgumentException("Missing schema attributes");
        for (JsonNode attribute : attributes) {
            String name = string(attribute, "name");
            String mode = string(attribute, "mutability");
            String returned = string(attribute, "returned");
            if (name == null || name.isBlank()) throw new IllegalArgumentException("Invalid schema attribute");
            if (mode == null) mode = "readWrite";
            if (!java.util.Set.of("readWrite", "readOnly", "immutable", "writeOnly").contains(mode)) throw new IllegalArgumentException("Invalid mutability");
            if (returned != null && !java.util.Set.of("always", "default", "request", "never").contains(returned)) throw new IllegalArgumentException("Invalid returned characteristic");
            boolean writeOnly = mode.equals("writeOnly");
            if (parent.equals("readOnly") || parent.equals("immutable")) mode = parent;
            String path = prefix + name.toLowerCase(Locale.ROOT);
            if (values.put(path, mode) != null) throw new IllegalArgumentException("Duplicate schema attribute");
            boolean canRead = parentReadable && !writeOnly && !"never".equals(returned);
            readable.put(path, canRead);
            JsonNode children = field(attribute, "subAttributes");
            if (!children.isNull()) parse(children, path + ".", mode, canRead, values, readable);
        }
    }
    public boolean writable(String path, boolean alreadySet) {
        String mode = mutability.get(path.toLowerCase(Locale.ROOT));
        return "readWrite".equals(mode) || "writeOnly".equals(mode) || !alreadySet && "immutable".equals(mode);
    }
    public boolean readable(String path) { return readability.getOrDefault(path.toLowerCase(Locale.ROOT), true); }
}
