package es.diegosr.keycloak_scim_outbound.util;

import es.diegosr.keycloak_scim_outbound.sync.UserSnapshot;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.junit.jupiter.api.Assertions.*;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;

class ScimMapperTest {
    @Test void commonExternalIdIsIncludedEvenIfTheResourceSchemaOmitsIt() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"userName\"}]}"));
        var created = read(ScimMapper.createUser(user, rules));
        assertEquals("source", created.get("externalId").asText());
    }
    private final UserSnapshot user = new UserSnapshot("source", "new-name", "Alice", "Example", "new@example.com", true);
    @ParameterizedTest @ValueSource(strings = {"id", "a\"b", "a\\b", "a\n\t\u0001", "\"] or value pr or value eq \"other"})
    void removalHasTwoDistinctEscapingLayers(String id) {
        var patch = read(ScimMapper.buildGroupMemberPatch("remove", id));
        assertEquals("members[value eq " + write(id) + "]", patch.get("Operations").get(0).get("path").textValue());
        assertFalse(patch.get("Operations").get(0).has("value"));
    }
    @Test void missingPrimaryEmailDoesNotUseANoTargetFilterOrReplaceWholeList() {
        var remote = read("{\"userName\":\"old-name\",\"externalId\":\"source\",\"emails\":[{\"type\":\"work\",\"value\":\"old@example.com\"},{\"type\":\"home\",\"value\":\"home@example.com\"}]}");
        String patch = ScimMapper.userPatch(user, remote, SchemaRules.manual(), true);
        assertTrue(patch.contains("userName")); assertFalse(patch.contains("primary eq true"));
        assertTrue(read(patch).get("Operations").toString().contains("emails[value eq"));
        assertFalse(patch.contains("home@example.com"));
    }
    @Test void addsWorkEmailWithoutOverwritingAnExistingPrimary() {
        var remote = read("{\"userName\":\"new-name\",\"externalId\":\"source\",\"emails\":[{\"type\":\"home\",\"value\":\"home@example.com\",\"primary\":true}]}");
        var ops = read(ScimMapper.userPatch(user, remote, SchemaRules.manual(), true)).get("Operations");
        var email = java.util.stream.StreamSupport.stream(ops.spliterator(), false).filter(op -> op.get("path").asText().equals("emails")).findFirst().orElseThrow();
        assertEquals("add", email.get("op").asText()); assertFalse(email.get("value").get(0).get("primary").booleanValue());
    }
    @Test void passboltNeverPatchesEmailsAndNeverOverwritesExistingExternalId() {
        boolean email = es.diegosr.keycloak_scim_outbound.TestSupport.settings(java.util.Map.of("profile", "passbolt", "syncEmail", "true")).syncEmail();
        String patch = ScimMapper.userPatch(user, read("{\"userName\":\"old\",\"externalId\":\"source\"}"), SchemaRules.passbolt(), email);
        assertFalse(patch.contains("emails")); assertFalse(patch.contains("externalId")); assertTrue(patch.contains("userName"));
    }
    @Test void immutableAndReadOnlySubattributesAreNotPatched() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"userName\",\"mutability\":\"immutable\"},{\"name\":\"name\",\"mutability\":\"readOnly\",\"subAttributes\":[{\"name\":\"givenName\"}]}]}"));
        assertNull(ScimMapper.userPatch(user, read("{\"userName\":\"old\",\"externalId\":\"source\",\"name\":{\"givenName\":\"Old\"}}"), rules, false));
    }
    @Test void createOmitsMissingOptionalEmailRatherThanSendingAnEmptyAddress() {
        var node = read(ScimMapper.createUser(new UserSnapshot("source", "alice", null, null, null, false), SchemaRules.manual()));
        assertFalse(node.has("emails")); assertFalse(node.get("active").asBoolean()); assertEquals("source", node.get("externalId").asText());
    }
    @Test void caseInsensitiveEmailFilterCannotUpdateTwoCaseVariantEntries() {
        var remote = read("{\"userName\":\"new-name\",\"externalId\":\"source\",\"emails\":[{\"type\":\"work\",\"value\":\"old@example.com\"},{\"type\":\"home\",\"value\":\"OLD@EXAMPLE.COM\"}]}");
        assertThrows(IllegalArgumentException.class, () -> ScimMapper.userPatch(user, remote, SchemaRules.manual(), true));
    }
    @Test void serverCanonicalUsernameCaseDoesNotProduceEndlessPatches() {
        var remote = read("{\"userName\":\"NEW-NAME\",\"externalId\":\"source\",\"name\":{\"givenName\":\"Alice\",\"familyName\":\"Example\"}}");
        assertNull(ScimMapper.userPatch(user, remote, SchemaRules.manual(), false));
    }
    @Test void emptyExternalIdIsUnassignedAndCanBeBackfilled() {
        var remote = read("{\"userName\":\"new-name\",\"externalId\":\"\",\"name\":{\"givenName\":\"Alice\",\"familyName\":\"Example\"}}");
        var patch = read(ScimMapper.userPatch(user, remote, SchemaRules.manual(), false));
        assertEquals("externalId", patch.get("Operations").get(0).get("path").textValue());
    }
    @Test void createDoesNotWriteReadOnlyEmailSubfields() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"userName\"},{\"name\":\"emails\",\"subAttributes\":[{\"name\":\"value\"},{\"name\":\"type\",\"mutability\":\"readOnly\"},{\"name\":\"primary\",\"mutability\":\"readOnly\"}]}]}"));
        var created = read(ScimMapper.createUser(user, rules));
        assertEquals(user.email(), created.get("emails").get(0).get("value").asText());
        assertFalse(created.get("emails").get(0).has("type")); assertFalse(created.get("emails").get(0).has("primary"));
    }
    @Test void addingWorkEmailPreservesReadOnlyPrimaryMetadata() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"emails\",\"subAttributes\":[{\"name\":\"value\"},{\"name\":\"type\"},{\"name\":\"primary\",\"mutability\":\"readOnly\"}]}]}"));
        var remote = read("{\"userName\":\"new-name\",\"externalId\":\"source\"}");
        var patch = read(ScimMapper.userPatch(user, remote, rules, true));
        assertFalse(patch.get("Operations").get(0).get("value").get(0).has("primary"));
    }
    @Test void immutableValueCanInitializeANewEntryButCannotChangeAnAssignedOne() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"emails\",\"subAttributes\":[{\"name\":\"value\",\"mutability\":\"immutable\"},{\"name\":\"type\"}]}]}"));
        assertNotNull(ScimMapper.userPatch(user, read("{\"externalId\":\"source\"}"), rules, true));
        assertNull(ScimMapper.userPatch(user, read("{\"externalId\":\"source\",\"emails\":[{\"type\":\"work\",\"value\":\"old@example.com\"}]}"), rules, true));
    }
    @Test void assignedImmutableComplexNameCannotGainANewSubattribute() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"name\",\"mutability\":\"immutable\",\"subAttributes\":[{\"name\":\"givenName\"},{\"name\":\"familyName\"}]}]}"));
        assertNull(ScimMapper.userPatch(user, read("{\"externalId\":\"source\",\"name\":{\"familyName\":\"Example\"}}"), rules, false));
        assertNotNull(ScimMapper.userPatch(user, read("{\"externalId\":\"source\"}"), rules, false));
    }
}
