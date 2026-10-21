package es.diegosr.keycloak_scim_outbound.sync;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;
import java.util.Map;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class UserSnapshotTest {
    @Test void oversizedOrControlCharacterSourceNamesCannotReachTheWireOrRegistryName() {
        for (String name : new String[]{"x".repeat(1025), "nul\u0000name", "newline\nname"}) {
            UserModel user = mock(UserModel.class); when(user.getUsername()).thenReturn(name);
            assertThrows(IllegalArgumentException.class, () -> UserSnapshot.from(user, settings(Map.of())));
        }
    }
}
