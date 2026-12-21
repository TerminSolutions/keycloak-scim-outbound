package es.diegosr.keycloak_scim_outbound.util;

import java.util.Locale;

/**
 * How a target receives the user's Keycloak email, from the settings emailSync, emailType and
 * emailPrimary. The defaults reproduce the plugin's previous behavior: a primary work email,
 * sent on create and replaced on every update.
 *
 * @param sync    when the email is sent
 * @param type    the SCIM email type. RFC 7643 section 4.1.2 suggests the canonical values work,
 *                home and other; targets may accept further types.
 * @param primary whether the email is marked as the user's primary email
 */
public record EmailSettings(Sync sync, String type, boolean primary) {

    /** When the email is sent. */
    public enum Sync {
        /** On create and on every update. */
        ALWAYS,
        /** On create only; updates never touch emails. */
        CREATE,
        /** Never. */
        NEVER;

        public String configValue() { return name().toLowerCase(Locale.ROOT); }
    }

    /** A type is one token: letters, digits, '-', '_' or '.'; it also appears in a PATCH filter. */
    private static final java.util.regex.Pattern TYPE = java.util.regex.Pattern.compile("[A-Za-z0-9._-]+");

    public static final EmailSettings DEFAULT = new EmailSettings(Sync.ALWAYS, "work", true);

    public EmailSettings {
        if (sync == null) throw new IllegalArgumentException("emailSync is required");
        if (type == null || !TYPE.matcher(type).matches()) {
            throw new IllegalArgumentException("Invalid emailType '" + type
                    + "'. Use one word, e.g. one of the canonical types work, home or other.");
        }
    }

    /** Parses the three config values; null or blank means the default of each. */
    public static EmailSettings fromConfig(String sync, String type, String primary) {
        Sync s = DEFAULT.sync();
        if (sync != null && !sync.isBlank()) {
            s = null;
            for (Sync candidate : Sync.values()) {
                if (candidate.configValue().equals(sync)) s = candidate;
            }
            if (s == null) {
                throw new IllegalArgumentException("Invalid emailSync '" + sync + "'. Use 'always', 'create' or 'never'.");
            }
        }
        String t = (type == null || type.isBlank()) ? DEFAULT.type() : type;
        boolean p = DEFAULT.primary();
        if (primary != null && !primary.isBlank()) {
            if (!"true".equals(primary) && !"false".equals(primary)) {
                throw new IllegalArgumentException("Invalid emailPrimary '" + primary + "'. Use 'true' or 'false'.");
            }
            p = Boolean.parseBoolean(primary);
        }
        return new EmailSettings(s, t, p);
    }

    /** Whether POST /Users carries the email. */
    public boolean onCreate() { return sync != Sync.NEVER; }

    /** Whether PATCH /Users/{id} replaces the email. */
    public boolean onUpdate() { return sync == Sync.ALWAYS; }

    /**
     * PATCH path of the email value (RFC 7644 section 3.5.2): the primary email, or else the
     * email of the configured type.
     */
    public String patchPath() {
        return primary ? "emails[primary eq true].value" : "emails[type eq \"" + type + "\"].value";
    }
}
