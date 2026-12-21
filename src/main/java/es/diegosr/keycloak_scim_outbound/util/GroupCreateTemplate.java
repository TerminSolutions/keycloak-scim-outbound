package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extra attributes merged into the SCIM Group sent on POST /Groups.
 *
 * <p>The template is a JSON object. String values may contain placeholders:
 * <ul>
 *   <li>{@code {name}} - the Keycloak group name</li>
 *   <li>{@code {id}} - the Keycloak group id</li>
 *   <li>{@code {attr:<name>}} - the first value of a Keycloak group attribute</li>
 * </ul>
 * Top-level keys that start with {@code urn:} are schema extensions and are added to
 * {@code schemas}. Example for Google Cloud Identity, which requires a group email:
 * <pre>
 * {"urn:ietf:params:scim:schemas:extension:google:2.0:CloudIdentityGroup":
 *   {"email": "{name}@example.com"}}
 * </pre>
 */
public final class GroupCreateTemplate {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** {keyword} or {keyword:argument}. Other braces are left as they are. */
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([a-z]+)(?::([^{}]*))?}");

    /** Attributes the extension sets itself; the template may not override them. */
    private static final Set<String> RESERVED =
            Set.of("schemas", "id", "externalId", "displayName", "members", "meta");

    private GroupCreateTemplate() {}

    /** Thrown when a template is malformed or cannot be filled for a group. */
    public static final class TemplateException extends Exception {
        public TemplateException(String message) { super(message); }
    }

    /** Parse and check a template without a group. Used when the configuration is saved. */
    public static ObjectNode parse(String template) throws TemplateException {
        final JsonNode root;
        try {
            root = JSON.readTree(template);
        } catch (Exception e) {
            throw new TemplateException("not valid JSON: " + e.getMessage());
        }
        if (root == null || !root.isObject()) {
            throw new TemplateException("must be a JSON object");
        }
        Iterator<String> names = root.fieldNames();
        while (names.hasNext()) {
            String key = names.next();
            if (RESERVED.contains(key)) {
                throw new TemplateException("may not set '" + key + "'; the extension sets it");
            }
            if (key.startsWith("urn:") && !root.get(key).isObject()) {
                throw new TemplateException("schema extension '" + key + "' must be a JSON object");
            }
        }
        checkPlaceholders(root);
        return (ObjectNode) root;
    }

    /**
     * Fill the template for one group.
     *
     * @param attribute returns the first value of a group attribute, or null when it is not set
     * @throws TemplateException when a referenced attribute is not set on the group
     */
    public static ObjectNode render(String template, String name, String id,
                                    Function<String, String> attribute) throws TemplateException {
        ObjectNode root = parse(template);
        return (ObjectNode) fill(root, name, id, attribute);
    }

    private static void checkPlaceholders(JsonNode node) throws TemplateException {
        if (node.isTextual()) {
            Matcher m = PLACEHOLDER.matcher(node.textValue());
            while (m.find()) {
                String keyword = m.group(1);
                String arg = m.group(2);
                boolean ok = switch (keyword) {
                    case "name", "id" -> arg == null;
                    case "attr" -> arg != null && !arg.isBlank();
                    default -> false;
                };
                if (!ok) {
                    throw new TemplateException("unknown placeholder '" + m.group()
                            + "'; use {name}, {id} or {attr:<attribute>}");
                }
            }
        } else if (node.isContainerNode()) {
            for (JsonNode child : node) checkPlaceholders(child);
        }
    }

    private static JsonNode fill(JsonNode node, String name, String id,
                                 Function<String, String> attribute) throws TemplateException {
        if (node.isTextual()) {
            Matcher m = PLACEHOLDER.matcher(node.textValue());
            StringBuilder out = new StringBuilder();
            while (m.find()) {
                String value = switch (m.group(1)) {
                    case "name" -> name;
                    case "id" -> id;
                    default -> attribute.apply(m.group(2));
                };
                if (value == null || value.isEmpty()) {
                    throw new TemplateException("placeholder '" + m.group() + "' has no value for group '" + name + "'");
                }
                m.appendReplacement(out, Matcher.quoteReplacement(value));
            }
            m.appendTail(out);
            return TextNode.valueOf(out.toString());
        }
        if (node.isObject()) {
            ObjectNode obj = (ObjectNode) node;
            Iterator<Map.Entry<String, JsonNode>> fields = obj.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                e.setValue(fill(e.getValue(), name, id, attribute));
            }
            return obj;
        }
        if (node.isArray()) {
            ArrayNode arr = (ArrayNode) node;
            for (int i = 0; i < arr.size(); i++) {
                arr.set(i, fill(arr.get(i), name, id, attribute));
            }
            return arr;
        }
        return node;
    }
}
