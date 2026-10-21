package es.diegosr.keycloak_scim_outbound.util;

import org.junit.jupiter.api.Test;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.read;
import static org.junit.jupiter.api.Assertions.*;

class SchemaRulesTest {
    @Test void parentReturnedNeverMakesAllChildrenUnreadable() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"members\",\"returned\":\"never\",\"subAttributes\":[{\"name\":\"value\",\"returned\":\"always\"}]}]}"));
        assertFalse(rules.readable("members")); assertFalse(rules.readable("members.value"));
    }
    @Test void writeOnlyChildRemainsUnreadableUnderImmutableParent() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"members\",\"mutability\":\"immutable\",\"subAttributes\":[{\"name\":\"value\",\"mutability\":\"writeOnly\"}]}]}"));
        assertTrue(rules.readable("members")); assertFalse(rules.readable("members.value")); assertFalse(rules.writable("members.value", true));
    }
    @Test void requestedAttributesCanBeReadAndUnknownMetadataFailsClosed() {
        var rules = SchemaRules.from(read("{\"attributes\":[{\"name\":\"active\",\"returned\":\"request\"}]}"));
        assertTrue(rules.readable("active"));
        assertThrows(IllegalArgumentException.class, () -> SchemaRules.from(read("{\"attributes\":[{\"name\":\"active\",\"returned\":\"sometimes\"}]}")));
    }
}
