package es.diegosr.keycloak_scim_outbound.ui;

import org.keycloak.storage.UserStorageProvider;

/**
 * We don't store users; this "UserStorageProvider" only exists so we can
 * have a UI-configurable component under "User Federation" that the
 * EventListener can read for SCIM target configuration.
 */
public class ScimTargetProvider implements UserStorageProvider {
    @Override public void close() { }
}
