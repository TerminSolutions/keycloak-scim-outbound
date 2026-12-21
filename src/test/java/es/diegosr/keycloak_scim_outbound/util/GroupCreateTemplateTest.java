package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupCreateTemplateTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String GOOGLE = "urn:ietf:params:scim:schemas:extension:google:2.0:CloudIdentityGroup";

    @Test
    void fillsNameIdAndAttributePlaceholders() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render("""
                {"%s": {"email": "{name}@example.com", "description": "{attr:desc} ({id})"},
                 "tags": ["{name}", 1]}
                """.formatted(GOOGLE),
                "board", "kc-id", Map.of("desc", "The board")::get);

        assertEquals("board@example.com", extra.at("/" + GOOGLE + "/email").asText());
        assertEquals("The board (kc-id)", extra.at("/" + GOOGLE + "/description").asText());
        assertEquals("board", extra.at("/tags/0").asText());
        assertEquals(1, extra.at("/tags/1").asInt());
    }

    @Test
    void valuesAreInsertedLiterallyAndEscapedInJson() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render("{\"x\": \"{name}\"}",
                "a\"b$1\\c", "id", a -> null);

        assertEquals("a\"b$1\\c", extra.get("x").asText());
        String body = ScimMapper.buildCreateGroup("a\"b", "id", extra);
        assertEquals("a\"b$1\\c", JSON.readTree(body).get("x").asText());
    }

    @Test
    void missingAttributeFailsInsteadOfSendingAnEmptyValue() {
        GroupCreateTemplate.TemplateException e = assertThrows(GroupCreateTemplate.TemplateException.class,
                () -> GroupCreateTemplate.render("{\"email\": \"{attr:mail}\"}", "board", "id", a -> null));
        assertTrue(e.getMessage().contains("{attr:mail}"));
    }

    @Test
    void otherBracesAreLeftAlone() throws Exception {
        ObjectNode extra = GroupCreateTemplate.render("{\"x\": \"{ not a placeholder } {Name}\"}",
                "board", "id", a -> null);
        assertEquals("{ not a placeholder } {Name}", extra.get("x").asText());
    }

    @Test
    void rejectsInvalidTemplates() {
        for (String bad : new String[] {
                "not json",
                "[1, 2]",
                "{\"displayName\": \"x\"}",
                "{\"schemas\": []}",
                "{\"externalId\": \"x\"}",
                "{\"urn:example:ext\": \"must be an object\"}",
                "{\"x\": \"{unknown}\"}",
                "{\"x\": \"{name:arg}\"}",
                "{\"x\": \"{attr:}\"}",
        }) {
            assertThrows(GroupCreateTemplate.TemplateException.class, () -> GroupCreateTemplate.parse(bad), bad);
        }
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
