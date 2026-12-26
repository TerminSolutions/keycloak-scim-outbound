package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.http.ScimClient;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.RealmModel;
import org.keycloak.storage.UserStorageProviderModel;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import static es.diegosr.keycloak_scim_outbound.ui.ScimTargetProviderFactory.*;

public record TargetSettings(String id, String endpoint, String token, String profile, String lookupMode,
        boolean adoptExisting, boolean discoverSchema, boolean syncEmail, boolean groups, boolean allowHttp,
        String filterGroup, String filterGroupId, String groupsFilter, String userNameStrategy,
        String userNameAttribute, String deprovision, String paginationMode) {
    private static final Logger LOG = Logger.getLogger(TargetSettings.class);

    public static List<ComponentModel> enabledTargets(RealmModel realm) {
        return realm.getComponentsStream().filter(c -> ID.equals(c.getProviderId()))
                .filter(c -> {
                    try {
                        if (!new UserStorageProviderModel(c).isEnabled()) return false;
                        from(c);
                        return true;
                    } catch (IllegalArgumentException ex) {
                        LOG.errorf("SCIM invalid configuration; skipping target=%s", c.getId());
                        return false;
                    }
                }).sorted(Comparator.comparing(ComponentModel::getId)).toList();
    }

    public static TargetSettings from(ComponentModel model) {
        boolean http = bool(model, "allowLoopbackHttp", false);
        String endpoint = ScimClient.validateBaseUrl(get(model, CFG_BASE_URL, ""), http).toString();
        String profile = option(model, "profile", "generic", Set.of("generic", "passbolt"));
        boolean passbolt = profile.equals("passbolt");
        boolean groups = bool(model, CFG_SYNC_GROUPS, false);
        if (passbolt && groups) throw new IllegalArgumentException("Passbolt does not support SCIM Groups");
        String strategy = option(model, CFG_UNAME_STRATEGY, "username", Set.of("username", "email", "attribute"));
        String attribute = get(model, CFG_UNAME_ATTR, "");
        if (strategy.equals("attribute") && attribute.isBlank()) throw new IllegalArgumentException("Missing userNameAttribute");
        String token = get(model, CFG_TOKEN, "");
        if (token.isBlank() || token.contains("\n") || token.contains("\r")) throw new IllegalArgumentException("Invalid SCIM token");
        return new TargetSettings(model.getId(), endpoint, token, profile,
                passbolt ? "name" : option(model, "lookupMode", "externalId", Set.of("externalId", "name")),
                bool(model, "adoptExisting", false), !passbolt && bool(model, "discoverSchema", true),
                !passbolt && bool(model, "syncEmail", false), groups, http,
                get(model, CFG_FILTER_GROUP, ""), get(model, "filterGroupId", ""),
                get(model, CFG_SYNC_GROUPS_FILTER, ""), strategy, attribute,
                option(model, CFG_DEPROVISION, "deactivate", Set.of("deactivate", "delete")),
                option(model, "paginationMode", "index", Set.of("index", "cursor")));
    }
    public ScimClient client() { return new ScimClient(endpoint, token, allowHttp, paginationMode, !profile.equals("passbolt")); }
    @Override public String toString() { return "TargetSettings[id=" + id + ", profile=" + profile + ", token=<redacted>]"; }
    public boolean groupAllowed(String name) {
        if (!groups || name == null) return false;
        if (groupsFilter.isBlank()) return true;
        for (String value : groupsFilter.split(",")) if (value.trim().equalsIgnoreCase(name)) return true;
        return false;
    }
    private static boolean bool(ComponentModel model, String key, boolean fallback) {
        String value = get(model, key, Boolean.toString(fallback));
        if (!value.equalsIgnoreCase("true") && !value.equalsIgnoreCase("false")) throw new IllegalArgumentException("Invalid " + key);
        return Boolean.parseBoolean(value);
    }
    private static String option(ComponentModel model, String key, String fallback, Set<String> allowed) {
        String value = get(model, key, fallback);
        if (!allowed.contains(value)) throw new IllegalArgumentException("Invalid " + key);
        return value;
    }
}
