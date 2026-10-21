package es.diegosr.keycloak_scim_outbound;

import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ScimEventListenerProviderFactoryTest {
    @Test void backgroundIsExplicitlyDisabledByDefault() {
        Config.Scope config = mock(Config.Scope.class);
        when(config.getBoolean("background-retries", false)).thenReturn(false);
        when(config.getLong("background-interval-seconds", 60L)).thenReturn(60L);
        new ScimEventListenerProviderFactory().init(config);
        verify(config).getBoolean("background-retries", false);
    }
    @Test void intervalOverflowAndOutOfRangeValuesAreRejectedBeforeMultiplication() {
        for (long seconds : new long[]{9, 3601, Long.MAX_VALUE}) {
            Config.Scope config = mock(Config.Scope.class);
            when(config.getLong("background-interval-seconds", 60L)).thenReturn(seconds);
            assertThrows(IllegalArgumentException.class, () -> new ScimEventListenerProviderFactory().init(config));
        }
    }
}
