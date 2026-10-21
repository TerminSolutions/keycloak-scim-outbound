package es.diegosr.keycloak_scim_outbound.ui;

import es.diegosr.keycloak_scim_outbound.sync.*;
import org.jboss.logging.Logger;
import org.keycloak.component.*;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.storage.*;
import org.keycloak.storage.user.*;
import java.util.Date;
import java.util.List;

public class ScimTargetProviderFactory implements UserStorageProviderFactory<ScimTargetProvider>, ImportSynchronization {
    private static final Logger LOG = Logger.getLogger(ScimTargetProviderFactory.class);
    public static final String ID = "keycloak-scim-outbound";
    public static final String CFG_BASE_URL = "baseUrl", CFG_TOKEN = "token", CFG_FILTER_GROUP = "filterGroup";
    public static final String CFG_UNAME_STRATEGY = "userNameStrategy", CFG_UNAME_ATTR = "userNameAttribute";
    public static final String CFG_DEPROVISION = "deprovisionAction", CFG_SYNC_GROUPS = "syncGroups", CFG_SYNC_GROUPS_FILTER = "syncGroupsFilter";

    private static final List<ProviderConfigProperty> PROPS = List.of(
            property(ProviderConfigProperty.STRING_TYPE, CFG_BASE_URL, "SCIM Base URL", "HTTPS endpoint, including any provider-specific settings ID.", null),
            property(ProviderConfigProperty.PASSWORD, CFG_TOKEN, "SCIM Token", "Bearer token. Never copied into the work queue.", null),
            option("profile", "Compatibility Profile", "Passbolt uses Users only, name lookup and immutable account email.", "generic", List.of("generic", "passbolt")),
            property(ProviderConfigProperty.STRING_TYPE, CFG_FILTER_GROUP, "Filter Group", "Optional exact group name or full /parent/group path. Saved as a stable ID.", null),
            option(CFG_UNAME_STRATEGY, "UserName Strategy", "Source of SCIM userName.", "username", List.of("username", "email", "attribute")),
            property(ProviderConfigProperty.STRING_TYPE, CFG_UNAME_ATTR, "UserName Attribute", "Required when the strategy is attribute.", null),
            option(CFG_DEPROVISION, "Deprovision Action", "Deactivate by default, or delete immediately. No delayed-delete schedule.", "deactivate", List.of("deactivate", "delete")),
            option("lookupMode", "Lookup Mode", "Use name only if the provider does not implement externalId filters. Passbolt always uses name.", "externalId", List.of("externalId", "name")),
            property(ProviderConfigProperty.BOOLEAN_TYPE, "adoptExisting", "Adopt Legacy Accounts", "Explicitly allow binding a unique matching account with no externalId. Conflicting externalIds are always rejected.", false),
            property(ProviderConfigProperty.BOOLEAN_TYPE, "discoverSchema", "Discover Attribute Mutability", "Check mapped attribute mutability/readability with /Schemas. Turn off only after verifying these characteristics. Ignored for Passbolt.", true),
            property(ProviderConfigProperty.BOOLEAN_TYPE, "syncEmail", "Update Work Email", "Optional. Preserve other remote emails and skip immutable fields. Ignored for Passbolt.", false),
            option("paginationMode", "Pagination Mode", "Index pagination by default; select cursor for cursor-only providers. Returned nextCursor is always followed.", "index", List.of("index", "cursor")),
            property(ProviderConfigProperty.BOOLEAN_TYPE, CFG_SYNC_GROUPS, "Sync Groups", "Opt-in /Groups and direct user memberships. Not available for Passbolt.", false),
            property(ProviderConfigProperty.STRING_TYPE, CFG_SYNC_GROUPS_FILTER, "Sync Groups Filter", "Comma-separated names, case-insensitive. Empty means all groups; only used when Groups is enabled.", null),
            property(ProviderConfigProperty.BOOLEAN_TYPE, "allowLoopbackHttp", "Development: Loopback HTTP", "Allow unencrypted HTTP only on localhost, 127.0.0.1 or ::1. Never enable for production.", false));

    @Override public List<ProviderConfigProperty> getConfigProperties() { return PROPS; }
    @Override public ScimTargetProvider create(KeycloakSession session, ComponentModel model) { return new ScimTargetProvider(); }
    @Override public String getId() { return ID; }
    public String getHelpText() { return "Outbound SCIM 2.0 provisioning; no user storage and no inbound SCIM endpoints."; }
    @Override public void init(org.keycloak.Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }

    @Override public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model) {
        try {
            TargetSettings settings = TargetSettings.from(model);
            String filter = settings.filterGroup();
            ComponentModel previous = model.getId() == null ? null : realm.getComponent(model.getId());
            if (filter.isBlank()) model.getConfig().remove("filterGroupId");
            else if (previous != null && filter.equals(get(previous, CFG_FILTER_GROUP, ""))
                    && !get(previous, "filterGroupId", "").isBlank()) {
                // Preserve deleted/renamed groups instead of binding a different group with a reused name.
                model.getConfig().putSingle("filterGroupId", get(previous, "filterGroupId", ""));
            } else {
                model.getConfig().putSingle("filterGroupId", ScopeResolver.resolveConfiguredGroup(session, realm, filter).getId());
            }
            if (settings.endpoint().length() > 1024) throw new IllegalArgumentException("SCIM URL is too long");
            if (settings.groups() && !settings.groupsFilter().isBlank()) {
                for (String entry : settings.groupsFilter().split(",", -1)) {
                    String name = entry.trim();
                    if (name.isEmpty() || session.groups().searchForGroupByNameStream(realm, name, true, null, null)
                            .noneMatch(g -> name.equalsIgnoreCase(g.getName()))) throw new IllegalArgumentException("Sync Groups Filter contains an unknown or empty name");
                }
            }
        } catch (IllegalArgumentException e) { throw new ComponentValidationException(e.getMessage()); }
    }
    @Override public void onUpdate(KeycloakSession session, RealmModel realm, ComponentModel old, ComponentModel model) {
        if (new UserStorageProviderModel(model).isEnabled()) {
            boolean scopeChanged = !get(old, CFG_FILTER_GROUP, "").equals(get(model, CFG_FILTER_GROUP, ""))
                    || !get(old, "filterGroupId", "").equals(get(model, "filterGroupId", ""));
            new ScimQueue(session).reconcile(realm, model, scopeChanged || !new UserStorageProviderModel(old).isEnabled());
        }
    }
    @Override public SynchronizationResult sync(KeycloakSessionFactory factory, String realm, UserStorageProviderModel model) {
        return synchronize(factory, realm, model.getId(), true);
    }
    @Override public SynchronizationResult syncSince(Date since, KeycloakSessionFactory factory, String realm, UserStorageProviderModel model) {
        return synchronize(factory, realm, model.getId(), false);
    }
    private SynchronizationResult synchronize(KeycloakSessionFactory factory, String realmId, String targetId, boolean full) {
        try {
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                session.setAttribute(ScimQueue.PROCESSING, true);
                RealmModel realm = session.realms().getRealm(realmId);
                if (realm == null) throw new IllegalStateException("Realm missing");
                session.getContext().setRealm(realm);
                ComponentModel current = realm.getComponent(targetId);
                if (current == null || !new UserStorageProviderModel(current).isEnabled()) throw new IllegalStateException("Target unavailable");
                new ScimQueue(session).reconcile(realm, current, full);
            });
            return ScimWorker.runTarget(factory, targetId, 1000);
        } catch (RuntimeException e) {
            LOG.errorf("SCIM manual sync failed: target=%s; no success is reported", targetId);
            SynchronizationResult result = new SynchronizationResult(); result.setFailed(1); return result;
        }
    }
    public static String get(ComponentModel model, String key, String fallback) {
        if (model == null || model.getConfig() == null) return fallback;
        String value = model.getConfig().getFirst(key);
        return value == null ? fallback : value;
    }
    private static ProviderConfigProperty property(String type, String name, String label, String help, Object defaultValue) {
        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setType(type); p.setName(name); p.setLabel(label); p.setHelpText(help); p.setDefaultValue(defaultValue);
        p.setSecret(ProviderConfigProperty.PASSWORD.equals(type)); return p;
    }
    private static ProviderConfigProperty option(String name, String label, String help, String value, List<String> options) {
        ProviderConfigProperty p = property(ProviderConfigProperty.LIST_TYPE, name, label, help, value); p.setOptions(options); return p;
    }
}
