package es.diegosr.keycloak_scim_outbound.ldapsync;

import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.storage.ldap.mappers.LDAPStorageMapperFactory;

import java.util.Collections;
import java.util.List;

/**
 * Registers the "LDAP Sync Notifier" mapper as a selectable mapper type under
 * Realm -> User Federation -> (your LDAP provider) -> Mappers -> Create.
 *
 * Observations are deferred until the LDAP transaction commits, independent of mapper order.
 */
public class LdapSyncNotifierMapperFactory implements LDAPStorageMapperFactory<LdapSyncNotifierMapper> {

    public static final String ID = "ldap-sync-notifier";

    @Override
    public LdapSyncNotifierMapper create(KeycloakSession session, ComponentModel model) {
        return new LdapSyncNotifierMapper(session, model);
    }

    @Override
    public String getId() {
        return ID;
    }

    public String getHelpText() {
        return "Tracks per-user membership in keycloak-scim-outbound filter groups across LDAP syncs "
                + "(manual and periodic), since Keycloak does not fire Event/AdminEvent for LDAP-driven "
                + "group membership changes. Reads final membership after commit; LDAP support is optional.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }
}
