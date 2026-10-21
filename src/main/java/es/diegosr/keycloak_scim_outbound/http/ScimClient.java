package es.diegosr.keycloak_scim_outbound.http;

import com.fasterxml.jackson.databind.JsonNode;
import es.diegosr.keycloak_scim_outbound.util.ScimJson;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Set;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;
import static es.diegosr.keycloak_scim_outbound.http.ScimResult.Outcome.*;

/** One HTTP attempt per call. Durable jobs, not POST replays, provide retries. */
public class ScimClient {
    private static final int MAX_BODY = 4 * 1024 * 1024;
    private static final int MAX_PAGES = 32;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(8);
    // Bearer headers belong to each request. Reuse transport/selector resources across jobs.
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(REQUEST_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final URI base;
    private final String token;
    private final HttpClient http;
    private final Duration timeout;
    private final String paginationMode;
    private final boolean projectAttributes;

    public ScimClient(String baseUrl, String token) { this(baseUrl, token, false); }
    public ScimClient(String baseUrl, String token, boolean allowLoopbackHttp) {
        this(baseUrl, token, allowLoopbackHttp, "index");
    }
    public ScimClient(String baseUrl, String token, boolean allowLoopbackHttp, String paginationMode) {
        this(baseUrl, token, allowLoopbackHttp, paginationMode, true);
    }
    public ScimClient(String baseUrl, String token, boolean allowLoopbackHttp, String paginationMode, boolean projectAttributes) {
        this.base = validateBaseUrl(baseUrl, allowLoopbackHttp);
        if (token == null || token.isBlank() || token.indexOf('\r') >= 0 || token.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Invalid SCIM bearer token");
        }
        this.token = token;
        if (!Set.of("index", "cursor").contains(paginationMode)) throw new IllegalArgumentException("Invalid pagination mode");
        this.paginationMode = paginationMode;
        this.projectAttributes = projectAttributes;
        this.timeout = REQUEST_TIMEOUT;
        this.http = HTTP;
    }

    public static URI validateBaseUrl(String value, boolean allowLoopbackHttp) {
        try {
            URI uri = URI.create(value);
            String host = uri.getHost();
            if (host == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                    || uri.getRawFragment() != null || uri.getPort() > 65535 || uri.getPort() == 0
                    || !uri.normalize().equals(uri) || uri.getRawPath().contains("%")) throw new IllegalArgumentException();
            boolean loopback = host.equalsIgnoreCase("localhost") || host.equals("127.0.0.1")
                    || host.equals("[::1]") || host.equals("::1");
            if (!"https".equalsIgnoreCase(uri.getScheme())
                    && !(allowLoopbackHttp && loopback && "http".equalsIgnoreCase(uri.getScheme()))) throw new IllegalArgumentException();
            String path = uri.getRawPath().replaceAll("/+$", "");
            int port = uri.getPort();
            if ((port == 443 && "https".equalsIgnoreCase(uri.getScheme()))
                    || (port == 80 && "http".equalsIgnoreCase(uri.getScheme()))) port = -1;
            return new URI(uri.getScheme().toLowerCase(Locale.ROOT), null, host.toLowerCase(Locale.ROOT), port, path, null, null);
        } catch (Exception e) {
            throw new IllegalArgumentException("SCIM URL requires HTTPS, a host, and no credentials, query or fragment. "
                    + "HTTP is allowed only on loopback with the development option enabled.");
        }
    }
    public String endpoint() { return base.toString(); }

    public ScimResult lookup(String type, String attribute, String expected) {
        return lookup(type, attribute, expected, null);
    }
    public ScimResult lookupGroupByName(String name, String source) {
        if (source == null || source.isBlank()) return ScimResult.error("invalid_lookup");
        return lookup("Groups", "displayName", name, source);
    }
    private ScimResult lookup(String type, String attribute, String expected, String groupOwner) {
        if (!Set.of("Users", "Groups").contains(type) || !Set.of("externalId", "userName", "displayName").contains(attribute)
                || expected == null || expected.isBlank()) return ScimResult.error("invalid_lookup");
        String query = "filter=" + encode(attribute + " eq " + write(expected)) + (projectAttributes ? "&attributes=" + attributes(type) : "");
        var matches = new LinkedHashMap<String, JsonNode>();
        var legacy = new LinkedHashMap<String, JsonNode>();
        Set<String> seenIds = new HashSet<>();
        Set<String> cursors = new HashSet<>();
        int start = 1;
        Integer total = null;
        String cursor = null;
        boolean cursorMode = paginationMode.equals("cursor");
        long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        for (int page = 0; page < MAX_PAGES && System.nanoTime() < deadline; page++) {
            String paging = !cursorMode ? "&startIndex=" + start + "&count=100" : "&cursor=" + encode(cursor == null ? "" : cursor) + "&count=100";
            ScimResult result = request("GET", "/" + type + "?" + query + paging, null, false);
            if (!result.found()) return result;
            try {
                JsonNode root = result.resource();
                requireSchema(root, "urn:ietf:params:scim:api:messages:2.0:ListResponse");
                Integer reported = integer(root, "totalResults");
                JsonNode resources = field(root, "Resources");
                if (resources.isNull() && reported != null && reported == 0) resources = JSON.createArrayNode();
                if (!resources.isArray()) return ScimResult.error("invalid_list");
                Integer reportedStart = integer(root, "startIndex");
                Integer size = integer(root, "itemsPerPage");
                String next = string(root, "nextCursor");
                if (reported != null && reported < 0 || size != null && size != resources.size()
                        || reportedStart != null && (reportedStart < 1 || cursor == null && reportedStart != start)) {
                    return ScimResult.error("invalid_pagination");
                }
                if (reported != null) {
                    if (total != null && !total.equals(reported)) return ScimResult.error("changing_result_set");
                    total = reported;
                }
                for (JsonNode resource : resources) {
                    String id = string(resource, "id");
                    String value = string(resource, attribute);
                    if (!attribute.equals("externalId") && (value == null || value.isBlank())) return ScimResult.error("missing_required_lookup_attribute");
                    if (!validResourceId(id) || !resource.isObject() || !seenIds.add(id)) {
                        return ScimResult.error("invalid_or_repeated_resource");
                    }
                    boolean equal = "externalId".equals(attribute) ? expected.equals(value) : expected.equalsIgnoreCase(value);
                    if (equal) {
                        if (groupOwner == null) matches.put(id, resource);
                        else {
                            String owner = string(resource, "externalId");
                            if (groupOwner.equals(owner)) matches.put(id, resource);
                            else if ((owner == null || owner.isEmpty()) && legacy.size() < 2) legacy.put(id, resource);
                        }
                    }
                }
                if (matches.size() > 1) return new ScimResult(AMBIGUOUS, null, 200, 0, "ambiguous_lookup");
                if (next != null && !next.isBlank()) {
                    if (!next.matches("[A-Za-z0-9._~-]+") || !cursors.add(next) || resources.isEmpty()) return ScimResult.error("invalid_cursor");
                    cursorMode = true;
                    cursor = next;
                    continue;
                }
                if (cursorMode || field(root, "nextCursor").isTextual()) {
                    if (total != null && seenIds.size() != total) return ScimResult.error("incomplete_list");
                    return selected(matches, legacy);
                }
                if (total == null || seenIds.size() > total) return ScimResult.error("missing_or_invalid_total");
                if (seenIds.size() == total) return selected(matches, legacy);
                if (resources.isEmpty() || reportedStart == null || size == null || size == 0) return ScimResult.error("incomplete_list");
                start += resources.size();
            } catch (IllegalArgumentException e) { return ScimResult.error("invalid_list"); }
        }
        return ScimResult.error("pagination_limit");
    }

    private static ScimResult selected(LinkedHashMap<String, JsonNode> matches, LinkedHashMap<String, JsonNode> legacy) {
        if (!matches.isEmpty()) return ScimResult.found(matches.values().iterator().next());
        if (legacy.size() > 1) return new ScimResult(AMBIGUOUS, null, 200, 0, "ambiguous_lookup");
        return legacy.isEmpty() ? ScimResult.absent() : ScimResult.found(legacy.values().iterator().next());
    }
    private static String attributes(String type) {
        return type.equals("Users") ? "schemas,id,externalId,userName,name,active,emails" : "schemas,id,externalId,displayName,members";
    }
    public ScimResult get(String type, String id) { return request("GET", path(type, id) + (projectAttributes ? "?attributes=" + attributes(type) : ""), null, true); }
    public ScimResult create(String type, String json) {
        ScimResult result = request("POST", "/" + type, json, false);
        if (!result.found()) return result;
        try {
            if (result.status() != 201) return ScimResult.error("invalid_create_status");
            String id = string(result.resource(), "id");
            if (!validResourceId(id)) return ScimResult.error("create_missing_id");
            return result;
        } catch (IllegalArgumentException e) { return ScimResult.error("invalid_create_resource"); }
    }
    public ScimResult patch(String type, String id, String json) { return request("PATCH", path(type, id), json, true); }
    public ScimResult delete(String type, String id) { return request("DELETE", path(type, id), null, true); }
    public ScimResult schema(String type) {
        String id = switch (type) {
            case "Users" -> "urn:ietf:params:scim:schemas:core:2.0:User";
            case "Groups" -> "urn:ietf:params:scim:schemas:core:2.0:Group";
            default -> throw new IllegalArgumentException();
        };
        return request("GET", "/Schemas/" + encode(id), null, false);
    }

    private ScimResult request(String method, String path, String body, boolean allow404) {
        if (Thread.currentThread().isInterrupted()) return ScimResult.error("interrupted");
        var received = new java.util.concurrent.atomic.AtomicReference<HttpResponse.ResponseInfo>();
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).timeout(timeout)
                    .header("Authorization", "Bearer " + token).header("Accept", "application/scim+json")
                    .header("User-Agent", "keycloak-scim-outbound/1.3")
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            if (body != null) request.header("Content-Type", "application/scim+json");
            HttpResponse<byte[]> response = http.send(request.build(), info -> {
                received.set(info); return new LimitedBodySubscriber();
            });
            int status = response.statusCode();
            byte[] bytes = response.body();
            if (status == 404 && allow404) return ScimResult.absent();
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (java.nio.charset.CharacterCodingException e) {
                // Error responses still carry meaningful status/backoff, even with an invalid body.
                if (status >= 200 && status < 300) return ScimResult.error("invalid_utf8");
                text = "";
            }
            JsonNode json = JSON.nullNode();
            if (!text.isBlank()) {
                try { json = read(text); }
                catch (IllegalArgumentException e) { if (status >= 200 && status < 300) return ScimResult.error("invalid_json"); }
            }
            if (status >= 200 && status < 300) {
                if (method.equals("GET") && (!json.isObject() || status != 200)) return ScimResult.error("invalid_resource");
                if (method.equals("PATCH") && status != 200 && status != 204
                        || method.equals("DELETE") && status != 204 && status != 200) return ScimResult.error("invalid_write_status");
                return new ScimResult(FOUND, json, status, 0, null);
            }
            String scimType = null;
            try { scimType = string(json, "scimType"); } catch (IllegalArgumentException ignored) { }
            var outcome = status == 400 && "invalidFilter".equals(scimType) ? UNSUPPORTED_FILTER : ERROR;
            long retry = retryAfter(response.headers().firstValue("Retry-After").orElse(null), Instant.now());
            return new ScimResult(outcome, null, status, retry, "http_" + status);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ScimResult.error("interrupted");
        } catch (Exception e) {
            HttpResponse.ResponseInfo info = received.get();
            if (info != null && info.statusCode() >= 400) {
                long retry = retryAfter(info.headers().firstValue("Retry-After").orElse(null), Instant.now());
                return new ScimResult(ERROR, null, info.statusCode(), retry, "http_" + info.statusCode());
            }
            return ScimResult.error("transport_error");
        }
    }

    public static long retryAfter(String value, Instant now) {
        if (value == null) return 0;
        String trimmed = value.trim();
        if (trimmed.matches("[0-9]+")) {
            try { return Math.multiplyExact(Long.parseLong(trimmed), 1000L); }
            catch (ArithmeticException | NumberFormatException e) { return Long.MAX_VALUE; }
        }
        try { return Math.max(0, Duration.between(now,
                    ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant()).toMillis()); }
        catch (Exception e) { return 0; }
    }
    private static Integer integer(JsonNode node, String name) {
        JsonNode value = field(node, name);
        if (value.isNull()) return null;
        if (!value.isIntegralNumber() || !value.canConvertToInt()) throw new IllegalArgumentException();
        return value.intValue();
    }
    public static void requireSchema(JsonNode node, String schema) {
        JsonNode schemas = ScimJson.field(node, "schemas");
        if (!node.isObject() || !schemas.isArray()) throw new IllegalArgumentException("Missing SCIM schema");
        for (JsonNode value : schemas) if (value.isTextual() && schema.equals(value.textValue())) return;
        throw new IllegalArgumentException("Unexpected SCIM schema");
    }
    public static boolean validResourceId(String id) {
        return id != null && !id.isBlank() && id.length() <= 512 && !id.equals(".") && !id.equals("..") && !id.contains("bulkId")
                && id.codePoints().noneMatch(Character::isISOControl);
    }
    private static String path(String type, String id) {
        if (!Set.of("Users", "Groups").contains(type) || !validResourceId(id)) throw new IllegalArgumentException();
        return "/" + type + "/" + encode(id);
    }
    private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"); }
    private static final class LimitedBodySubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        @Override public CompletionStage<byte[]> getBody() { return result; }
        @Override public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription; subscription.request(1);
        }
        @Override public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                if (buffer.remaining() > MAX_BODY - bytes.size()) {
                    subscription.cancel(); result.completeExceptionally(new IllegalArgumentException("SCIM response too large")); return;
                }
                byte[] chunk = new byte[buffer.remaining()]; buffer.get(chunk); bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable error) { result.completeExceptionally(error); }
        @Override public void onComplete() { result.complete(bytes.toByteArray()); }
    }
}
