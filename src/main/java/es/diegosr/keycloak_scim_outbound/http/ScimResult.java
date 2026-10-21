package es.diegosr.keycloak_scim_outbound.http;

import com.fasterxml.jackson.databind.JsonNode;

public record ScimResult(Outcome outcome, JsonNode resource, int status, long retryAfterMillis, String reason) {
    public enum Outcome { FOUND, NOT_FOUND, AMBIGUOUS, ERROR, UNSUPPORTED_FILTER }
    public static ScimResult found(JsonNode resource) { return new ScimResult(Outcome.FOUND, resource, 200, 0, null); }
    public static ScimResult absent() { return new ScimResult(Outcome.NOT_FOUND, null, 404, 0, null); }
    public static ScimResult error(String reason) { return new ScimResult(Outcome.ERROR, null, 0, 0, reason); }
    public boolean found() { return outcome == Outcome.FOUND; }
    public String id() { return es.diegosr.keycloak_scim_outbound.util.ScimJson.string(resource, "id"); }
}
