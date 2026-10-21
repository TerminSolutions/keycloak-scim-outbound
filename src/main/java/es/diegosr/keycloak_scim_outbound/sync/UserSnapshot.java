package es.diegosr.keycloak_scim_outbound.sync;

import org.keycloak.models.UserModel;

public record UserSnapshot(String id, String userName, String givenName, String familyName, String email, boolean active) {
    public static UserSnapshot from(UserModel user, TargetSettings settings) {
        String name = switch (settings.userNameStrategy()) {
            case "email" -> user.getEmail();
            case "attribute" -> user.getFirstAttribute(settings.userNameAttribute());
            default -> user.getUsername();
        };
        if (name == null || name.isBlank() || name.length() > 1024 || name.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Missing or invalid SCIM userName (maximum 1024 characters, no control characters)");
        }
        return new UserSnapshot(user.getId(), name, user.getFirstName(), user.getLastName(), user.getEmail(), user.isEnabled());
    }
}
