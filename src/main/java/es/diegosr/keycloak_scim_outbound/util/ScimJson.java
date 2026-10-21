package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

public final class ScimJson {
    public static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64)
                    .maxStringLength(1024 * 1024).maxNumberLength(128).build()).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    private ScimJson() { }

    public static String write(Object value) {
        try { return JSON.writeValueAsString(value); }
        catch (Exception e) { throw new IllegalArgumentException("Cannot encode SCIM JSON", e); }
    }
    public static JsonNode read(String value) {
        try {
            JsonNode result = JSON.readTree(value);
            if (result == null) throw new IllegalArgumentException("Empty JSON");
            validateKeys(result);
            return result;
        } catch (Exception e) { throw new IllegalArgumentException("Invalid SCIM JSON", e); }
    }
    // Case variants must not hide another value in SCIM's case-insensitive attributes.
    private static void validateKeys(JsonNode node) {
        if (node.isObject()) {
            java.util.Set<String> keys = new java.util.HashSet<>();
            node.fieldNames().forEachRemaining(key -> {
                if (!keys.add(key.toLowerCase(java.util.Locale.ROOT))) throw new IllegalArgumentException("Duplicate attribute");
            });
        }
        if (node.isContainerNode()) node.forEach(ScimJson::validateKeys);
    }
    public static JsonNode field(JsonNode node, String name) {
        if (node != null && node.isObject()) {
            var fields = node.fields();
            while (fields.hasNext()) {
                var field = fields.next();
                if (field.getKey().equalsIgnoreCase(name)) return field.getValue();
            }
        }
        return JSON.nullNode();
    }
    public static String string(JsonNode node, String name) {
        JsonNode value = field(node, name);
        if (value.isNull()) return null;
        if (!value.isTextual()) throw new IllegalArgumentException("Expected string attribute");
        return value.textValue();
    }
}
