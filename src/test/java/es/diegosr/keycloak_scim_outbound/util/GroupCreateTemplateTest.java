package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupCreateTemplateTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String GOOGLE = "urn:ietf:params:scim:schemas:extension:google:2.0:CloudIdentityGroup";
    private static final String EXT = "urn:example:ext";

    /** A template with one extension whose attributes are the given JSON object body. */
    private static String ext(String attributes) {
        return "{\"" + EXT + "\": " + attributes + "}";
    }

    private static void assertRejected(String template) {
        assertThrows(GroupCreateTemplate.TemplateException.class, () -> GroupCreateTemplate.parse(template), template);
    }

    @Test
    void fillsNameIdAndAttributePlaceholders() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render("""
                {"%s": {"email": "{name}@example.com", "description": "{attr:desc} ({id})",
                        "tags": ["{name}", 1]}}
                """.formatted(GOOGLE),
                "board", "kc-id", Map.of("desc", "The board")::get);

        assertEquals("board@example.com", extra.at("/" + GOOGLE + "/email").asText());
        assertEquals("The board (kc-id)", extra.at("/" + GOOGLE + "/description").asText());
        assertEquals("board", extra.at("/" + GOOGLE + "/tags/0").asText());
        assertEquals(1, extra.at("/" + GOOGLE + "/tags/1").asInt());
    }

    @Test
    void valuesAreInsertedLiterallyAndEscapedInJson() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render(ext("{\"x\": \"{name}\"}"),
                "a\"b$1\\c", "id", a -> null);

        assertEquals("a\"b$1\\c", extra.at("/" + EXT + "/x").asText());
        String body = ScimMapper.buildCreateGroup("a\"b", "id", extra);
        assertEquals("a\"b$1\\c", JSON.readTree(body).at("/" + EXT + "/x").asText());
    }

    @Test
    void missingAttributeFailsInsteadOfSendingAnEmptyValue() {
        GroupCreateTemplate.TemplateException e = assertThrows(GroupCreateTemplate.TemplateException.class,
                () -> GroupCreateTemplate.render(ext("{\"email\": \"{attr:mail}\"}"), "board", "id", a -> null));
        assertTrue(e.getMessage().contains("{attr:mail}"));
    }

    @Test
    void blankPlaceholderValuesAreTreatedAsMissing() {
        for (String blank : new String[] {"", " ", "\t\n"}) {
            assertThrows(GroupCreateTemplate.TemplateException.class,
                    () -> GroupCreateTemplate.render(ext("{\"email\": \"{attr:mail}\"}"), "board", "id",
                            Map.of("mail", blank)::get),
                    "'" + blank + "'");
        }
    }

    @Test
    void otherBracesAreLeftAlone() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render(ext("{\"x\": \"{ not a placeholder } {Name}\"}"),
                "board", "id", a -> null);
        assertEquals("{ not a placeholder } {Name}", extra.at("/" + EXT + "/x").asText());
    }

    @Test
    void rejectsMalformedTemplates() {
        for (String bad : new String[] {
                "not json",
                "[1, 2]",
                ext("\"must be an object\""),
                ext("{\"x\": \"{unknown}\"}"),
                ext("{\"x\": \"{name:arg}\"}"),
                ext("{\"x\": \"{attr:}\"}"),
        }) {
            assertRejected(bad);
        }
    }

    @Test
    void reservedAttributesAreRejectedRegardlessOfCase() {
        for (String key : new String[] {"Members", "DISPLAYNAME", "ExternalId", "Schemas", "ID", "Meta"}) {
            String template = "{\"" + key + "\": \"x\"}";
            GroupCreateTemplate.TemplateException e = assertThrows(
                    GroupCreateTemplate.TemplateException.class, () -> GroupCreateTemplate.parse(template), template);
            assertTrue(e.getMessage().contains("the extension sets it"), e.getMessage());
        }
    }

    @Test
    void coreGroupSchemaIsRejectedAsExtensionRegardlessOfCase() {
        assertRejected("{\"urn:ietf:params:scim:schemas:core:2.0:Group\": {}}");
        assertRejected("{\"URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:GROUP\": {}}");
    }

    @Test
    void uppercaseUrnKeysAreTreatedAsExtensions() throws Exception {
        assertRejected("{\"URN:example:ext\": \"must be an object\"}");
        assertDoesNotThrow(() -> GroupCreateTemplate.parse("{\"URN:example:ext\": {}}"));
    }

    @Test
    void duplicateKeysAreRejected() {
        for (String bad : new String[] {
                "{\"urn:example:ext\": {}, \"urn:example:ext\": {}}",
                ext("{\"email\": \"a\", \"email\": \"b\"}"),
                // SCIM attribute names are case-insensitive, so these are duplicates too
                "{\"urn:example:ext\": {}, \"URN:EXAMPLE:EXT\": {}}",
                ext("{\"email\": \"a\", \"Email\": \"b\"}"),
                ext("{\"c\": {\"sub\": 1, \"SUB\": 2}}"),
        }) {
            assertRejected(bad);
        }
    }

    @Test
    void trailingContentIsRejected() {
        for (String bad : new String[] {
                ext("{}") + " " + ext("{}"),
                ext("{}") + " trailing",
                ext("{}") + "}",
        }) {
            assertRejected(bad);
        }
    }

    // RFC 7643 §3: attributes outside the core schema go into their extension's container.
    @Test
    void topLevelKeysMustBeSchemaExtensions() {
        assertRejected("{\"email\": \"x\"}");
        assertRejected("{\"description\": \"x\"}");
    }

    @Test
    void extensionKeysMustBeValidUrns() {
        for (String bad : new String[] {"urn:", "urn:x", "urn:a:", "urn:-ab:x", "urn:ab-:x", "urn:a b:x", "urn:ab:x y"}) {
            assertRejected("{\"" + bad + "\": {}}");
        }
        assertDoesNotThrow(() -> GroupCreateTemplate.parse("{\"" + GOOGLE + "\": {}}"));
    }

    // RFC 7643 §2.1: ATTRNAME = ALPHA *(nameChar), nameChar = "$" / "-" / "_" / DIGIT / ALPHA
    @Test
    void attributeNamesFollowTheScimGrammar() {
        for (String bad : new String[] {"1email", "_x", "-x", "e mail", "e.mail", "e@mail", ""}) {
            assertRejected(ext("{\"" + bad + "\": \"x\"}"));
            assertRejected(ext("{\"c\": {\"" + bad + "\": \"x\"}}"));
        }
        assertDoesNotThrow(() -> GroupCreateTemplate.parse(ext("{\"a$b-c_d9\": \"x\", \"Email\": \"x\"}")));
    }

    // RFC 7643 §2.3.8: a complex attribute must not contain sub-attributes that are complex.
    @Test
    void complexAttributesAreOneLevelDeep() throws Exception {
        assertDoesNotThrow(() -> GroupCreateTemplate.parse(ext("{\"c\": {\"a\": 1, \"b\": \"x\"}}")));
        assertDoesNotThrow(() -> GroupCreateTemplate.parse(ext("{\"m\": [\"x\", {\"value\": \"y\", \"type\": \"work\"}]}")));

        assertRejected(ext("{\"c\": {\"sub\": {\"deep\": 1}}}"));
        assertRejected(ext("{\"c\": {\"sub\": [1, 2]}}"));
        assertRejected(ext("{\"m\": [{\"sub\": {\"deep\": 1}}]}"));
        assertRejected(ext("{\"m\": [[1, 2]]}"));
    }

    @Test
    void schemasStayUniqueInTheCreatePayload() throws Exception {
        ObjectNode extra = JSON.createObjectNode();
        extra.putObject("urn:ietf:params:scim:schemas:core:2.0:Group");
        extra.putObject(EXT);

        JsonNode body = JSON.readTree(ScimMapper.buildCreateGroup("board", "kc-id", extra));

        assertEquals(2, body.get("schemas").size(), body.toString());
        assertEquals("urn:ietf:params:scim:schemas:core:2.0:Group", body.at("/schemas/0").asText());
        assertEquals(EXT, body.at("/schemas/1").asText());
    }

    @Test
    void createGroupAddsExtensionSchemasAndKeepsCoreFields() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render(
                "{\"%s\": {\"email\": \"{name}@example.com\"}}".formatted(GOOGLE), "board", "kc-id", a -> null);

        JsonNode body = JSON.readTree(ScimMapper.buildCreateGroup("board", "kc-id", extra));

        assertEquals("urn:ietf:params:scim:schemas:core:2.0:Group", body.at("/schemas/0").asText());
        assertEquals(GOOGLE, body.at("/schemas/1").asText());
        assertEquals(2, body.get("schemas").size());
        assertEquals("kc-id", body.get("externalId").asText());
        assertEquals("board", body.get("displayName").asText());
        assertEquals("board@example.com", body.at("/" + GOOGLE + "/email").asText());
    }

    @Test
    void createGroupWithoutTemplateMatchesTheOriginalPayload() throws Exception {
        assertEquals(JSON.readTree(ScimMapper.buildCreateGroup("board", "kc-id")),
                JSON.readTree(ScimMapper.buildCreateGroup("board", "kc-id", null)));
    }
}
