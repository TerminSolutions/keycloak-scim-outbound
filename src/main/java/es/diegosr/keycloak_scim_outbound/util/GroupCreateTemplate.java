package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Locale;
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
 * Top-level keys must be schema extension URNs (RFC 7643 §3); they are added to
 * {@code schemas}. Inside an extension, attribute names and nesting follow RFC 7643 §2.1 and §2.3.8. Attribute names are compared case-insensitively, as SCIM does
 * (RFC 7643 §2.1). Example for Google Cloud Identity, which requires a group email:
 * <pre>
 * {"urn:ietf:params:scim:schemas:extension:google:2.0:CloudIdentityGroup":
 *   {"email": "{name}@example.com"}}
 * </pre>
 */
public final class GroupCreateTemplate {

    /** Rejects duplicate keys and anything after the top-level value. */
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    /** Core Group schema; the extension always sends it, so it is not an extension. */
    public static final String GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";

    /** {keyword} or {keyword:argument}. Other braces are left as they are. */
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([a-z]+)(?::([^{}]*))?}");

    /** RFC 7643 §2.1: ATTRNAME = ALPHA *(nameChar), nameChar = "$" / "-" / "_" / DIGIT / ALPHA. */
    private static final Pattern ATTRNAME = Pattern.compile("[A-Za-z][A-Za-z0-9$_-]*");

    /** RFC 8141 URN: "urn:" NID ":" NSS. NID is 2-32 alphanumerics or hyphens, not starting or ending with one. */
    private static final Pattern URN =
            Pattern.compile("(?i)urn:[a-z0-9][a-z0-9-]{0,30}[a-z0-9]:\\S+");

    /** Attributes the extension sets itself; the template may not override them. Lower case. */
    private static final Set<String> RESERVED =
            Set.of("schemas", "id", "externalid", "displayname", "members", "meta");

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
        checkCaseInsensitiveDuplicates(root);
        Iterator<String> names = root.fieldNames();
        while (names.hasNext()) {
            String key = names.next();
            String lower = key.toLowerCase(Locale.ROOT);
            if (RESERVED.contains(lower)) {
                throw new TemplateException("may not set '" + key + "'; the extension sets it");
            }
            // RFC 7643 §3: attributes outside the core schema live in their extension's container.
            // All core and common Group attributes are reserved above, so only extensions remain.
            if (!isSchemaExtension(key)) {
                throw new TemplateException("top-level key '" + key + "' must be a schema extension URN "
                        + "(RFC 7643 §3: attributes outside the core Group schema belong in an extension)");
            }
            if (!URN.matcher(key).matches()) {
                throw new TemplateException("schema extension '" + key + "' is not a valid URN (urn:<nid>:<nss>)");
            }
            if (lower.equals(GROUP_SCHEMA.toLowerCase(Locale.ROOT))) {
                throw new TemplateException("may not use the core Group schema '" + key
                        + "' as an extension; the extension adds it to schemas itself");
            }
            JsonNode extension = root.get(key);
            if (!extension.isObject()) {
                throw new TemplateException("schema extension '" + key + "' must be a JSON object");
            }
            Iterator<Map.Entry<String, JsonNode>> attrs = extension.fields();
            while (attrs.hasNext()) {
                Map.Entry<String, JsonNode> a = attrs.next();
                checkAttribute(key + "." + a.getKey(), a.getKey(), a.getValue(), true);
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

    /**
     * RFC 7643 §2.1 / §2.3.8: a valid attribute name, and a value that is simple, complex
     * (sub-attributes only simple), or multi-valued (an array of simple or complex values).
     */
    private static void checkAttribute(String path, String name, JsonNode value, boolean complexAllowed)
            throws TemplateException {
        if (!ATTRNAME.matcher(name).matches()) {
            throw new TemplateException("attribute name '" + path + "' is invalid "
                    + "(RFC 7643 §2.1: a letter, then letters, digits, '$', '-' or '_')");
        }
        if (value.isObject()) {
            if (!complexAllowed) {
                throw new TemplateException("'" + path + "' nests complex attributes "
                        + "(RFC 7643 §2.3.8: sub-attributes must not be complex)");
            }
            Iterator<Map.Entry<String, JsonNode>> subs = value.fields();
            while (subs.hasNext()) {
                Map.Entry<String, JsonNode> sub = subs.next();
                checkAttribute(path + "." + sub.getKey(), sub.getKey(), sub.getValue(), false);
            }
        } else if (value.isArray()) {
            if (!complexAllowed) {
                throw new TemplateException("'" + path + "' is multi-valued inside a complex attribute "
                        + "(RFC 7643 §2.3.8: sub-attributes must not be complex)");
            }
            for (JsonNode element : value) {
                if (element.isArray()) {
                    throw new TemplateException("'" + path + "' contains a nested array; "
                            + "values of a multi-valued attribute are simple or complex");
                }
                if (element.isObject()) {
                    Iterator<Map.Entry<String, JsonNode>> subs = element.fields();
                    while (subs.hasNext()) {
                        Map.Entry<String, JsonNode> sub = subs.next();
                        checkAttribute(path + "." + sub.getKey(), sub.getKey(), sub.getValue(), false);
                    }
                }
            }
        }
    }

    /** Top-level keys starting with "urn:" (any case) are schema extensions. */
    public static boolean isSchemaExtension(String key) {
        return key.regionMatches(true, 0, "urn:", 0, 4);
    }

    /** SCIM attribute names are case-insensitive, so "email" and "EMAIL" in one object are a duplicate. */
    private static void checkCaseInsensitiveDuplicates(JsonNode node) throws TemplateException {
        if (node.isObject()) {
            Set<String> seen = new HashSet<>();
            Iterator<String> names = node.fieldNames();
            while (names.hasNext()) {
                String key = names.next();
                if (!seen.add(key.toLowerCase(Locale.ROOT))) {
                    throw new TemplateException("has duplicate attribute '" + key
                            + "' (SCIM attribute names are case-insensitive)");
                }
            }
        }
        if (node.isContainerNode()) {
            for (JsonNode child : node) checkCaseInsensitiveDuplicates(child);
        }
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
                if (value == null || value.isBlank()) {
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
