package es.diegosr.keycloak_scim_outbound.ui;

import es.diegosr.keycloak_scim_outbound.ldapsync.ScimMembershipSync;
import es.diegosr.keycloak_scim_outbound.util.EmailSettings;
import es.diegosr.keycloak_scim_outbound.util.GroupCreateTemplate;

import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.storage.UserStorageProviderFactory;
import org.keycloak.storage.UserStorageProviderModel;
import org.keycloak.storage.user.ImportSynchronization;
import org.keycloak.storage.user.SynchronizationResult;

import java.util.Date;
import java.util.List;

/**
 * UI-configurable provider (shows up under: Realm -> User Federation -> Add provider).
 * This does not store users; it only holds SCIM target configuration so the event listener
 * can read it and push SCIM operations accordingly.
 *
 * Implements ImportSynchronization so that clicking "Synchronize all users" /
 * "Synchronize changed users" on this provider's page in the admin console triggers
 * an immediate sweep of pending LDAP-driven membership changes for THIS target only,
 * instead of waiting for the next 5-minute timer tick.
 */
public class ScimTargetProviderFactory implements UserStorageProviderFactory<ScimTargetProvider>, ImportSynchronization {

    private static final String LOG_TAG = "[keycloak-scim-outbound/MANUAL-SYNC]";

    /** Stable provider id shown in the "Add provider" list. Keep this in sync with the listener lookup. */
    public static final String ID = "keycloak-scim-outbound";

    /** Config keys stored in ComponentModel#getConfig(). */
    public static final String CFG_BASE_URL       = "baseUrl";
    public static final String CFG_TOKEN          = "token";
    public static final String CFG_FILTER_GROUP   = "filterGroup";       // optional

    /** How to build SCIM userName: username | email | attribute */
    public static final String CFG_UNAME_STRATEGY = "userNameStrategy";
    /** Attribute name when strategy=attribute */
    public static final String CFG_UNAME_ATTR     = "userNameAttribute";

    /** Deprovisioning behavior on delete / group removal: deactivate | delete */
    public static final String CFG_DEPROVISION    = "deprovisionAction";

    /** How the user's Keycloak email goes to the target (see EmailSettings). */
    public static final String CFG_EMAIL_SYNC     = "emailSync";      // always | create | never
    public static final String CFG_EMAIL_TYPE     = "emailType";      // work | home | other
    public static final String CFG_EMAIL_PRIMARY  = "emailPrimary";   // true | false

    /** Enable SCIM /Groups sync. Disabled by default to avoid breaking existing deployments. */
    public static final String CFG_SYNC_GROUPS        = "syncGroups";

    /**
     * Optional comma-separated list of Keycloak group names to sync (e.g. "admins,developers").
     * When blank, all groups are synced. Only meaningful when CFG_SYNC_GROUPS is true.
     */
    public static final String CFG_SYNC_GROUPS_FILTER = "syncGroupsFilter";

    /**
     * Optional JSON object merged into the body of POST /Groups (see GroupCreateTemplate).
     * Needed by targets that require extra group attributes, e.g. Google Cloud Identity's group email.
     */
    public static final String CFG_GROUP_CREATE_TEMPLATE = "groupCreateTemplate";

    /**
     * Optional name of a group attribute whose value is sent as the SCIM group displayName
     * (e.g. a human-readable name with spaces or umlauts). Without it, or when a group has no
     * value, the Keycloak group name is used.
     */
    public static final String CFG_GROUP_DISPLAY_NAME_ATTRIBUTE = "groupDisplayNameAttribute";

    private static ProviderConfigProperty list(String help, String name, List<String> options, String def, boolean required) {
        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setType(ProviderConfigProperty.LIST_TYPE);
        p.setName(name);
        p.setLabel(name);
        p.setHelpText(help);
        p.setOptions(options);
        p.setDefaultValue(def);
        p.setRequired(required);
        return p;
    }

    private static final List<ProviderConfigProperty> PROPS = List.of(
        prop(ProviderConfigProperty.STRING_TYPE,  CFG_BASE_URL,
            "SCIM Base URL (e.g. https://app.example.com/scim/v2).", true, "SCIM Base URL"),
        prop(ProviderConfigProperty.PASSWORD,     CFG_TOKEN,
            "SCIM Bearer token used to authenticate against the target.", true, "SCIM Token"),
        prop(ProviderConfigProperty.STRING_TYPE,  CFG_FILTER_GROUP,
            "Optional group filter. If set, only users in this Keycloak group will be provisioned.", false, "Filter Group (optional)"),

        list("How to build SCIM 'userName': 'username' (Keycloak username), 'email', or a custom user attribute.",
            CFG_UNAME_STRATEGY, List.of("username","email","attribute"), "username", true),

        prop(ProviderConfigProperty.STRING_TYPE,  CFG_UNAME_ATTR,
            "User attribute name to read when 'userNameStrategy=attribute' (e.g. scim_username).", false, "UserName Attribute"),

        list("Deprovisioning behavior when a user is deleted or removed from the filter group: "
            + "'deactivate' (PATCH active=false, default) or 'delete' (DELETE /Users/{id}).",
            CFG_DEPROVISION, List.of("deactivate","delete"), "deactivate", true),

        list("When the user's Keycloak email is sent: 'always' (default) on create and on every update, "
            + "'create' on create only, 'never' not at all.",
            CFG_EMAIL_SYNC, List.of("always","create","never"), "always", true),

        prop(ProviderConfigProperty.STRING_TYPE, CFG_EMAIL_TYPE,
            "SCIM type of the email. RFC 7643 suggests 'work' (default), 'home' and 'other'; "
            + "targets may accept further types.", false, "Email Type"),

        prop(ProviderConfigProperty.BOOLEAN_TYPE, CFG_EMAIL_PRIMARY,
            "Mark the email as primary (default). Updates then replace emails[primary eq true].value; "
            + "otherwise they replace emails[type eq \"<emailType>\"].value. Turn off for targets that "
            + "derive the primary email from userName.", false, "Email Primary"),

        prop(ProviderConfigProperty.BOOLEAN_TYPE, CFG_SYNC_GROUPS,
            "Enable SCIM /Groups sync. When true, group create/update/delete and membership changes "
            + "are pushed to SCIM /Groups. Disabled by default.", false, "Sync Groups"),

        prop(ProviderConfigProperty.STRING_TYPE, CFG_SYNC_GROUPS_FILTER,
            "Group names to sync, separated by commas (e.g. admins,developers). Leave empty to sync all groups. Only used when Sync Groups is enabled.",
            false, "Sync Groups Filter"),

        prop(ProviderConfigProperty.TEXT_TYPE, CFG_GROUP_CREATE_TEMPLATE,
            "Optional JSON object added to every group created in SCIM. String values may use {name}, {id} "
            + "and {attr:<group attribute>}. Top-level keys must be schema extension URNs; they are added to 'schemas'. "
            + "Example (Google): {\"urn:ietf:params:scim:schemas:extension:google:2.0:CloudIdentityGroup\":"
            + "{\"email\":\"{name}@example.com\"}}. Only used when Sync Groups is enabled.",
            false, "Group Create Template"),

        prop(ProviderConfigProperty.STRING_TYPE, CFG_GROUP_DISPLAY_NAME_ATTRIBUTE,
            "Optional group attribute whose value is sent as the SCIM displayName of a group, on create and on "
            + "rename (e.g. 'displayName' holding 'Staff Board' for group 'board'). Groups without a value use "
            + "their Keycloak name. The Group Create Template's {name} stays the Keycloak name.",
            false, "Group Display Name Attribute")
    );

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return PROPS;
    }

    @Override
    public ScimTargetProvider create(KeycloakSession session, ComponentModel model) {
        return new ScimTargetProvider(session, model);
    }

    @Override
    public String getId() {
        return ID;
    }

    /** Not all KC versions declare this in the interface; leave without @Override on purpose. */
    public String getHelpText() {
        return "Push users to an external SCIM endpoint (Passbolt, Nextcloud, ...) with optional group filtering.";
    }

    @Override public void init(org.keycloak.Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        require(model, CFG_BASE_URL, "SCIM Base URL is required");
        require(model, CFG_TOKEN,    "SCIM token is required");

        String base = get(model, CFG_BASE_URL, "");
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            throw new ComponentValidationException("SCIM Base URL must start with http:// or https://");
        }

        String strategy = get(model, CFG_UNAME_STRATEGY, "username");
        switch (strategy) {
            case "username":
            case "email":
                break;
            case "attribute":
                require(model, CFG_UNAME_ATTR, "When userNameStrategy=attribute, 'userNameAttribute' is required");
                break;
            default:
                throw new ComponentValidationException("Invalid userNameStrategy. Use 'username', 'email', or 'attribute'.");
        }

        String deprovision = get(model, CFG_DEPROVISION, "deactivate");
        if (!"deactivate".equals(deprovision) && !"delete".equals(deprovision)) {
            throw new ComponentValidationException("Invalid deprovisionAction. Use 'deactivate' or 'delete'.");
        }

        try {
            emailSettingsOrThrow(model);
        } catch (IllegalArgumentException e) {
            throw new ComponentValidationException(e.getMessage());
        }

        // Validate that every group name in syncGroupsFilter exists in the realm
        String groupsFilter = get(model, CFG_SYNC_GROUPS_FILTER, null);
        if (groupsFilter != null && !groupsFilter.isBlank()) {
            for (String raw : groupsFilter.split(",")) {
                String name = raw.trim();
                if (name.isEmpty()) continue;
                final String n = name;
                boolean found = session.groups()
                        .searchForGroupByNameStream(realm, n, true, 0, 1)
                        .anyMatch(g -> g.getName().equalsIgnoreCase(n));
                if (!found) {
                    throw new ComponentValidationException(
                            "Sync Groups Filter: group '" + n + "' does not exist in realm '" + realm.getName() + "'.");
                }
            }
        }

        String groupTemplate = get(model, CFG_GROUP_CREATE_TEMPLATE, null);
        if (groupTemplate != null && !groupTemplate.isBlank()) {
            try {
                GroupCreateTemplate.parse(groupTemplate);
            } catch (GroupCreateTemplate.TemplateException e) {
                throw new ComponentValidationException("Group Create Template " + e.getMessage());
            }
        }
    }

    /* ===== ImportSynchronization: triggered by the "Synchronize" buttons in the admin console =====
     * NOTE: Keycloak's ImportSynchronization interface takes UserStorageProviderModel (not the
     * plain ComponentModel) as the last parameter -- see org.keycloak.storage.user.ImportSynchronization
     * in keycloak-server-spi-private for the exact signature. */

    @Override
    public SynchronizationResult sync(KeycloakSessionFactory sessionFactory, String realmId, UserStorageProviderModel model) {
        info("Manual 'Synchronize all users' triggered for target=%s (componentId=%s) realm=%s",
                model.getName(), model.getId(), realmId);
        return runSweep(sessionFactory, realmId, model);
    }

    @Override
    public SynchronizationResult syncSince(Date lastSync, KeycloakSessionFactory sessionFactory, String realmId, UserStorageProviderModel model) {
        info("Manual 'Synchronize changed users' triggered for target=%s (componentId=%s) realm=%s lastSync=%s",
                model.getName(), model.getId(), realmId, lastSync);
        // We don't have an incremental changed-users query for our own attribute state,
        // so we just run the same full pending-entries sweep, scoped to this component.
        return runSweep(sessionFactory, realmId, model);
    }

    private SynchronizationResult runSweep(KeycloakSessionFactory sessionFactory, String realmId, ComponentModel model) {
        long start = System.currentTimeMillis();
        try {
            KeycloakModelUtils.runJobInTransaction(sessionFactory, session -> {
                RealmModel realm = session.realms().getRealm(realmId);
                if (realm == null) {
                    err("Realm not found for realmId=%s during manual sync of target=%s", realmId, model.getName());
                    return;
                }
                // The session created by runJobInTransaction has no realm bound to its context yet.
                // Downstream code (e.g. UserModel#setAttribute, group lookups) relies on
                // session.getContext().getRealm() being set, so bind it explicitly before use.
                session.getContext().setRealm(realm);
                ScimMembershipSync.processPendingMembershipChanges(session, realm, model.getId());
            });
            info("Manual sync for target=%s completed in %dms", model.getName(), System.currentTimeMillis() - start);
        } catch (Exception e) {
            err("Manual sync for target=%s FAILED: %s", model.getName(), e.getMessage());
            SynchronizationResult failed = new SynchronizationResult();
            failed.setFailed(1);
            return failed;
        }
        SynchronizationResult result = new SynchronizationResult();
        return result;
    }

    /* ===== Helpers ===== */

    private static ProviderConfigProperty prop(String type, String name, String help,
                                               boolean required, String label) {
        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setType(type);
        p.setName(name);
        p.setLabel(label != null ? label : name);
        p.setHelpText(help);
        p.setDefaultValue(null);
        p.setSecret(ProviderConfigProperty.PASSWORD.equals(type)); // hide token in UI
        p.setRequired(required);
        return p;
    }

    private static void require(ComponentModel model, String key, String msg)
            throws ComponentValidationException {
        String v = get(model, key, null);
        if (v == null || v.isBlank()) {
            throw new ComponentValidationException(msg);
        }
    }

    /** The target's email settings. Invalid values saved before validation existed fall back to the default. */
    public static EmailSettings emailSettings(ComponentModel m) {
        try {
            return emailSettingsOrThrow(m);
        } catch (IllegalArgumentException e) {
            return EmailSettings.DEFAULT;
        }
    }

    private static EmailSettings emailSettingsOrThrow(ComponentModel m) {
        return EmailSettings.fromConfig(get(m, CFG_EMAIL_SYNC, null), get(m, CFG_EMAIL_TYPE, null),
                get(m, CFG_EMAIL_PRIMARY, null));
    }

    public static String get(ComponentModel m, String key, String def) {
        String v = m.getConfig().getFirst(key);
        return v != null ? v : def;
    }

    /* ===== logging ===== */

    private static String now() {
        return java.time.OffsetDateTime.now().toString();
    }

    private static void info(String fmt, Object... args) {
        System.out.printf("%s %s INFO  %s%n", now(), LOG_TAG, String.format(fmt, args));
    }

    private static void err(String fmt, Object... args) {
        System.err.printf("%s %s ERROR %s%n", now(), LOG_TAG, String.format(fmt, args));
    }
}
