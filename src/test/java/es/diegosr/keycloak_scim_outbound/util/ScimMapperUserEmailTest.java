package es.diegosr.keycloak_scim_outbound.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.diegosr.keycloak_scim_outbound.util.EmailSettings.Sync;
import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ScimMapperUserEmailTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static UserModel user(String email) {
        UserModel user = mock(UserModel.class);
        when(user.getId()).thenReturn("kc-id");
        when(user.getFirstName()).thenReturn("Alice");
        when(user.getLastName()).thenReturn("Example");
        when(user.getEmail()).thenReturn(email);
        when(user.isEnabled()).thenReturn(true);
        return user;
    }

    private static UserModel user() {
        return user("alice@private.example");
    }

    private static List<String> emailPaths(JsonNode patch) {
        List<String> paths = new ArrayList<>();
        for (JsonNode op : patch.get("Operations")) {
            String path = op.path("path").asText();
            if (path.startsWith("emails")) paths.add(path);
        }
        return paths;
    }

    @Test
    void defaultsReproduceThePreviousPayloads() throws Exception {
        // Literal copies of the payloads before email settings existed.
        assertEquals(JSON.readTree("""
                {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"kc-id",
                 "userName":"alice@club.example","name":{"givenName":"Alice","familyName":"Example"},
                 "emails":[{"value":"alice@private.example","type":"work","primary":true}],"active":true}
                """), JSON.readTree(ScimMapper.buildCreateUser(user(), "alice@club.example")));
        JsonNode patch = JSON.readTree(ScimMapper.buildPatchUser(user(), "kc-id"));
        assertEquals(List.of("emails[primary eq true].value"), emailPaths(patch));
        assertEquals(5, patch.get("Operations").size());
    }

    @Test
    void typeAndPrimaryShapeTheCreatedEmail() throws Exception {
        JsonNode body = JSON.readTree(ScimMapper.buildCreateUser(user(), "alice@club.example",
                new EmailSettings(Sync.CREATE, "home", false)));

        assertEquals(1, body.get("emails").size());
        assertEquals("alice@private.example", body.at("/emails/0/value").asText());
        assertEquals("home", body.at("/emails/0/type").asText());
        assertFalse(body.at("/emails/0").has("primary"), body.toString());
        assertEquals("alice@club.example", body.get("userName").asText());
    }

    @Test
    void nonCanonicalTypesArePassedThrough() throws Exception {
        JsonNode body = JSON.readTree(ScimMapper.buildCreateUser(user(), "u",
                new EmailSettings(Sync.ALWAYS, "private", false)));
        assertEquals("private", body.at("/emails/0/type").asText());
    }

    @Test
    void neverSendsNoEmailAnywhere() throws Exception {
        EmailSettings never = new EmailSettings(Sync.NEVER, "work", true);
        String create = ScimMapper.buildCreateUser(user(), "alice@club.example", never);
        String patch = ScimMapper.buildPatchUser(user(), "kc-id", never);

        assertFalse(JSON.readTree(create).has("emails"), create);
        assertFalse(create.contains("alice@private.example"), create);
        assertTrue(emailPaths(JSON.readTree(patch)).isEmpty(), patch);
        assertFalse(patch.contains("alice@private.example"), patch);
    }

    @Test
    void createOnlyLeavesUpdatesAlone() throws Exception {
        EmailSettings createOnly = new EmailSettings(Sync.CREATE, "home", false);
        for (String externalId : new String[] {"kc-id", null}) {
            JsonNode patch = JSON.readTree(ScimMapper.buildPatchUser(user(), externalId, createOnly));
            assertTrue(emailPaths(patch).isEmpty(), patch.toString());
            assertEquals(externalId == null ? 3 : 4, patch.get("Operations").size());
        }
    }

    @Test
    void alwaysPatchesTheConfiguredEmail() throws Exception {
        assertEquals(List.of("emails[type eq \"home\"].value"), emailPaths(JSON.readTree(
                ScimMapper.buildPatchUser(user(), "kc-id", new EmailSettings(Sync.ALWAYS, "home", false)))));
        assertEquals(List.of("emails[primary eq true].value"), emailPaths(JSON.readTree(
                ScimMapper.buildPatchUser(user(), "kc-id", new EmailSettings(Sync.ALWAYS, "home", true)))));
    }

    @Test
    void usersWithoutEmailSendNoEmailEntry() throws Exception {
        for (String missing : new String[] {null, ""}) {
            JsonNode body = JSON.readTree(ScimMapper.buildCreateUser(user(missing), "u", EmailSettings.DEFAULT));
            assertFalse(body.has("emails"), body.toString());
            JsonNode patch = JSON.readTree(ScimMapper.buildPatchUser(user(missing), "kc-id", EmailSettings.DEFAULT));
            assertTrue(emailPaths(patch).isEmpty(), patch.toString());
        }
    }

    @Test
    void settingsParseConfigValues() {
        assertEquals(EmailSettings.DEFAULT, EmailSettings.fromConfig(null, null, null));
        assertEquals(EmailSettings.DEFAULT, EmailSettings.fromConfig("", " ", ""));
        assertEquals(new EmailSettings(Sync.CREATE, "home", false), EmailSettings.fromConfig("create", "home", "false"));
        assertEquals(new EmailSettings(Sync.NEVER, "other", true), EmailSettings.fromConfig("never", "other", "true"));

        assertThrows(IllegalArgumentException.class, () -> EmailSettings.fromConfig("sometimes", null, null));
        assertThrows(IllegalArgumentException.class, () -> EmailSettings.fromConfig(null, "home email", null));
        assertThrows(IllegalArgumentException.class, () -> EmailSettings.fromConfig(null, "a\"b", null));
        assertThrows(IllegalArgumentException.class, () -> EmailSettings.fromConfig(null, null, "yes"));
    }
}
