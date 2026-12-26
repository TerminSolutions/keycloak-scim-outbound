package es.diegosr.keycloak_scim_outbound.ldapsync;

import es.diegosr.keycloak_scim_outbound.sync.ScimQueue;
import es.diegosr.keycloak_scim_outbound.sync.TargetSettings;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.*;
import org.keycloak.storage.ldap.LDAPStorageProvider;
import org.keycloak.storage.ldap.idm.model.LDAPObject;
import org.keycloak.storage.ldap.idm.query.internal.LDAPQuery;
import org.keycloak.storage.ldap.mappers.LDAPStorageMapper;
import org.keycloak.storage.user.SynchronizationResult;
import javax.naming.AuthenticationException;
import java.util.List;
import java.util.Set;

/** Optional observer. Membership/profile reads happen only after all LDAP callbacks commit. */
public class LdapSyncNotifierMapper implements LDAPStorageMapper {
    private final KeycloakSession session;
    public LdapSyncNotifierMapper(KeycloakSession session, ComponentModel model) { this.session = session; }
    @Override public void onImportUserFromLDAP(LDAPObject ldap, UserModel user, RealmModel realm, boolean create) {
        if (Boolean.TRUE.equals(session.getAttribute(ScimQueue.PROCESSING))) return;
        ScimQueue queue = new ScimQueue(session);
        for (ComponentModel target : TargetSettings.enabledTargets(realm)) {
            queue.refreshUser(realm, target, user.getId());
            if (TargetSettings.from(target).groups()) queue.directoryRefresh(realm, target);
        }
    }
    @Override public SynchronizationResult syncDataFromFederationProviderToKeycloak(RealmModel realm) {
        if (Boolean.TRUE.equals(session.getAttribute(ScimQueue.PROCESSING))) return SynchronizationResult.empty();
        ScimQueue queue = new ScimQueue(session);
        TargetSettings.enabledTargets(realm).forEach(c -> queue.directoryRefresh(realm, c));
        // This counts neither remote successes nor failures: only the separate SCIM sync does so.
        return SynchronizationResult.empty();
    }
    @Override public List<UserModel> getRoleMembers(RealmModel realm, RoleModel role, int first, int max) { return List.of(); }
    @Override public List<UserModel> getGroupMembers(RealmModel realm, GroupModel group, int first, int max) { return List.of(); }
    @Override public UserModel proxy(LDAPObject ldap, UserModel user, RealmModel realm) { return user; }
    @Override public Set<String> mandatoryAttributeNames() { return Set.of(); }
    @Override public Set<String> getUserAttributes() { return Set.of(); }
    @Override public LDAPStorageProvider getLdapProvider() { return null; }
    @Override public void beforeLDAPQuery(LDAPQuery query) { }
    @Override public boolean onAuthenticationFailure(LDAPObject ldap, UserModel user, AuthenticationException e, RealmModel realm) { return false; }
    @Override public void onRegisterUserToLDAP(LDAPObject ldap, UserModel user, RealmModel realm) { }
    @Override public SynchronizationResult syncDataFromKeycloakToFederationProvider(RealmModel realm) { return SynchronizationResult.empty(); }
    @Override public void close() { }
}
