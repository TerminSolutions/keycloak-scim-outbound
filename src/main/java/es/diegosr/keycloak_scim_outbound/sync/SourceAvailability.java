package es.diegosr.keycloak_scim_outbound.sync;

import org.keycloak.component.ComponentModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.StorageUnavailableUserModelDelegate;
import org.keycloak.models.utils.UserModelDelegate;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStorageProviderModel;

/** Transient storage failures are not authoritative user disablement or deletion. */
final class SourceAvailability {
    private SourceAvailability() { }

    static boolean unavailable(RealmModel realm, String sourceId, UserModel user) {
        UserModel current = user;
        for (int depth = 0; current != null; depth++) {
            if (current instanceof StorageUnavailableUserModelDelegate) return true;
            if (!(current instanceof UserModelDelegate delegate)) break;
            if (depth >= 32) return true;
            current = delegate.getDelegate();
        }
        String provider = StorageId.providerId(sourceId);
        if (provider == null && user != null) provider = user.getFederationLink();
        if (provider != null && !provider.isBlank()) {
            ComponentModel model = realm.getComponent(provider);
            if (model == null || !new UserStorageProviderModel(model).isEnabled()) return true;
        }
        return false;
    }
}
