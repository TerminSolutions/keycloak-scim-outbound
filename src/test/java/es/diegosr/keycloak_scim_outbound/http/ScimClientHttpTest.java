package es.diegosr.keycloak_scim_outbound.http;

import com.sun.net.httpserver.HttpServer;
import es.diegosr.keycloak_scim_outbound.util.ScimJson;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import static org.junit.jupiter.api.Assertions.*;
import static es.diegosr.keycloak_scim_outbound.http.ScimResult.Outcome.*;

class ScimClientHttpTest {
    private HttpServer server;
    private ScimClient client;
    private Function<String, Response> handler;
    private final AtomicInteger requests = new AtomicInteger();
    record Response(int status, String body, String retry) { Response(int status, String body) { this(status, body, null); } }
    @BeforeEach void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            Response response = handler.apply(exchange.getRequestURI().toString());
            if (response.retry != null) exchange.getResponseHeaders().set("Retry-After", response.retry);
            byte[] bytes = response.body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(response.status, bytes.length);
            exchange.getResponseBody().write(bytes); exchange.close();
        });
        server.start();
        client = new ScimClient(base(), "test-token", true);
    }
    @AfterEach void stop() { server.stop(0); }
    private String base() { return "http://127.0.0.1:" + server.getAddress().getPort(); }
    static String list(int total, Object... resources) {
        return ScimJson.write(Map.of("schemas", List.of("urn:ietf:params:scim:api:messages:2.0:ListResponse"),
                "totalResults", total, "Resources", List.of(resources)));
    }
    static Map<String, String> resource(String id, String key, String value) { return Map.of("id", id, key, value); }

    @Test void selectsTheActualMatchingResourceEvenIfServerIgnoresFilter() {
        handler = path -> new Response(200, list(2, resource("wrong", "externalId", "someone-else"), resource("right", "externalId", "source")));
        assertEquals("right", client.lookup("Users", "externalId", "source").id());
    }
    @Test void unrelatedResultsAreNotFoundNotFirstId() {
        handler = path -> new Response(200, list(1, resource("wrong", "externalId", "other")));
        assertEquals(NOT_FOUND, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void ambiguousMatchesCannotReturnAnId() {
        handler = path -> new Response(200, list(2, resource("one", "externalId", "source"), resource("two", "externalId", "source")));
        assertEquals(AMBIGUOUS, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void followsAllOffsetPagesBeforeClaimingUniqueness() {
        handler = path -> {
            boolean second = path.contains("startIndex=2");
            return new Response(200, ScimJson.write(Map.of("schemas", List.of("urn:ietf:params:scim:api:messages:2.0:ListResponse"),
                    "totalResults", 2, "startIndex", second ? 2 : 1, "itemsPerPage", 1,
                    "Resources", List.of(resource(second ? "two" : "one", "displayName", "team")))));
        };
        assertEquals(AMBIGUOUS, client.lookup("Groups", "displayName", "team").outcome());
        assertEquals(2, requests.get());
    }
    @Test void incompletePageWithoutPagingMetadataIsAnError() {
        handler = path -> new Response(200, list(2, resource("one", "displayName", "team")));
        assertEquals(ERROR, client.lookup("Groups", "displayName", "team").outcome());
    }
    @Test void followsServerMandatedCursorsWithoutTotalResults() {
        handler = path -> new Response(200, path.contains("cursor=next")
                ? "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"Resources\":[{\"id\":\"right\",\"externalId\":\"source\"}]}"
                : "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"nextCursor\":\"next\",\"Resources\":[{\"id\":\"wrong\",\"externalId\":\"other\"}]}");
        assertEquals("right", client.lookup("Users", "externalId", "source").id());
        assertEquals(2, requests.get());
    }
    @Test void explicitCursorModeAcceptsSingleFinalPageWithoutTotal() {
        client = new ScimClient(base(), "test-token", true, "cursor");
        handler = path -> {
            assertTrue(path.contains("cursor=")); assertFalse(path.contains("startIndex="));
            return new Response(200, "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"Resources\":[{\"id\":\"one\",\"externalId\":\"source\"}]}");
        };
        assertEquals("one", client.lookup("Users", "externalId", "source").id());
    }
    @Test void cyclicCursorCannotTurnIntoASuccess() {
        handler = path -> new Response(200, "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"nextCursor\":\"next\",\"Resources\":[{\"id\":\"same\",\"externalId\":\"source\"}]}");
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void missingTotalInIndexModeIsNotTrusted() {
        handler = path -> new Response(200, "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"Resources\":[{\"id\":\"one\",\"externalId\":\"source\"}]}");
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void zeroResultsMayOmitResources() {
        handler = path -> new Response(200, "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"totalResults\":0}");
        assertEquals(NOT_FOUND, client.lookup("Users", "externalId", "source").outcome());
    }
    @ParameterizedTest @ValueSource(strings = {"not-json", "[]", "{\"totalResults\":0}",
            "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"totalResults\":0,\"Resources\":[]} trailing",
            "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"totalResults\":0,\"Resources\":[],\"resources\":[{\"id\":\"hidden\"}]}"})
    void malformedListsAreErrors(String body) {
        handler = path -> new Response(200, body);
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void attributeNamesAndUserNamesAreCaseInsensitiveButExternalIdIsNot() {
        handler = path -> new Response(200, "{\"SCHEMAS\":[\"urn:ietf:params:scim:api:messages:2.0:ListResponse\"],\"TOTALRESULTS\":1,\"RESOURCES\":[{\"ID\":\"one\",\"USERNAME\":\"Alice\",\"EXTERNALID\":\"SOURCE\"}]}");
        assertEquals("one", client.lookup("Users", "userName", "alice").id());
        assertEquals(NOT_FOUND, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void filterLiteralsAreEscapedBeforeUrlEncoding() {
        String value = "a\" or userName pr or x eq \"\\\n";
        handler = path -> {
            String decoded = URLDecoder.decode(path, StandardCharsets.UTF_8);
            assertTrue(decoded.contains("filter=userName eq " + ScimJson.write(value) + "&"));
            return new Response(200, list(0));
        };
        assertEquals(NOT_FOUND, client.lookup("Users", "userName", value).outcome());
    }
    @Test void distinguishesUnsupportedFilterAndServerFailureWithoutAutomaticReplay() {
        handler = path -> new Response(400, "{\"scimType\":\"invalidFilter\"}");
        assertEquals(UNSUPPORTED_FILTER, client.lookup("Users", "externalId", "source").outcome());
        handler = path -> new Response(503, "failure");
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
        assertEquals(2, requests.get());
    }
    @Test void rateLimitReportsDelayRatherThanBlockingOrReplaying() {
        handler = path -> new Response(429, "{}", "120");
        ScimResult result = client.lookup("Users", "externalId", "source");
        assertEquals(120_000, result.retryAfterMillis()); assertEquals(1, requests.get());
    }
    @Test void parsesRetryAfterDates() {
        assertEquals(60_000, ScimClient.retryAfter("Wed, 30 Sep 2026 12:01:00 GMT", Instant.parse("2026-09-30T12:00:00Z")));
        assertEquals(0, ScimClient.retryAfter("nonsense", Instant.now()));
        assertEquals(Long.MAX_VALUE, ScimClient.retryAfter("99999999999999999999999999999", Instant.now()));
        assertEquals(Long.MAX_VALUE, ScimClient.retryAfter("9223372036854775807", Instant.now()));
        assertEquals(0, ScimClient.retryAfter("-1", Instant.now()));
    }
    @Test void successfulResponseWithMalformedUtf8IsRejected() {
        server.removeContext("/");
        server.createContext("/", exchange -> {
            byte[] bytes = { '{', '"', 'x', '"', ':', '"', (byte) 0xc3, (byte) 0x28, '"', '}' };
            exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
        });
        assertEquals("invalid_utf8", client.get("Users", "one").reason());
    }
    @Test void oversizedBodyCannotBeMistakenForAbsence() {
        handler = path -> new Response(200, " ".repeat(4 * 1024 * 1024 + 1));
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
    }
    @Test void oversizedErrorBodyStillHonorsRetryAfterHeaders() {
        handler = path -> new Response(429, " ".repeat(4 * 1024 * 1024 + 1), "120");
        ScimResult result = client.lookup("Users", "externalId", "source");
        assertEquals(ERROR, result.outcome()); assertEquals(429, result.status()); assertEquals(120_000, result.retryAfterMillis());
    }
    @Test void deeplyNestedJsonIsRejectedWithoutRecursiveStackExhaustion() {
        handler = path -> new Response(200, "[".repeat(1000) + "0" + "]".repeat(1000));
        assertEquals("invalid_json", client.get("Users", "one").reason());
    }
    @Test void redirectsAreNotFollowedWithBearerToken() {
        server.removeContext("/");
        server.createContext("/", exchange -> {
            requests.incrementAndGet(); exchange.getResponseHeaders().set("Location", base() + "/secret");
            exchange.sendResponseHeaders(302, -1); exchange.close();
        });
        assertEquals(ERROR, client.get("Users", "one").outcome()); assertEquals(1, requests.get());
    }
    @Test void wrong404ListEndpointIsAnErrorNotAbsence() {
        handler = path -> new Response(404, "{}");
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
        assertEquals(NOT_FOUND, client.get("Users", "one").outcome());
    }
    @ParameterizedTest @ValueSource(strings = {".", "..", "nul\u0000id", "newline\nid", "bulkId:reserved"})
    void resourceIdsCannotTraverseResourcePaths(String id) {
        handler = path -> new Response(200, list(1, resource(id, "externalId", "source")));
        assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome());
        assertThrows(IllegalArgumentException.class, () -> client.delete("Users", id));
        assertEquals(1, requests.get());
    }
    @Test void interruptedThreadSendsNoRequest() {
        handler = path -> new Response(200, list(0));
        Thread.currentThread().interrupt();
        try { assertEquals(ERROR, client.lookup("Users", "externalId", "source").outcome()); assertEquals(0, requests.get()); }
        finally { Thread.interrupted(); }
    }
    @ParameterizedTest @ValueSource(strings = {"http://example.com/scim", "https://user:pass@example.com/scim", "https://example.com/scim?token=x",
            "https://example.com/scim#fragment", "https:///scim", "https://example.com/a/../scim", "ftp://example.com/scim"})
    void unsafeEndpointsAreRejected(String url) { assertThrows(IllegalArgumentException.class, () -> new ScimClient(url, "token", true)); }
    @Test void loopbackHttpRequiresExplicitOptInAndHttpsIsCanonicalized() {
        assertThrows(IllegalArgumentException.class, () -> new ScimClient(base(), "token"));
        assertEquals("https://example.com/scim", new ScimClient("https://EXAMPLE.com:443/scim/", "token").endpoint());
    }
    @Test void groupNameIsNotUniqueAndForeignOwnedPeersAreNotAdopted() {
        handler = path -> new Response(200, list(1, Map.of("id", "foreign", "displayName", "team", "externalId", "other")));
        assertEquals(NOT_FOUND, client.lookupGroupByName("team", "source").outcome());
    }
    @Test void ownedGroupTakesPriorityOverAmbiguousLegacyNamesAcrossPages() {
        handler = path -> {
            boolean second = path.contains("startIndex=3");
            return new Response(200, ScimJson.write(Map.of("schemas", List.of("urn:ietf:params:scim:api:messages:2.0:ListResponse"),
                    "totalResults", 3, "startIndex", second ? 3 : 1, "itemsPerPage", second ? 1 : 2,
                    "Resources", second ? List.of(Map.of("id", "owned", "displayName", "team", "externalId", "source"))
                            : List.of(resource("legacy-one", "displayName", "team"), resource("legacy-two", "displayName", "team")))));
        };
        assertEquals("owned", client.lookupGroupByName("team", "source").id()); assertEquals(2, requests.get());
    }
    @Test void multipleUnownedGroupsOrMultipleOwnedGroupsRemainAmbiguous() {
        handler = path -> new Response(200, list(2, resource("one", "displayName", "team"), resource("two", "displayName", "team")));
        assertEquals(AMBIGUOUS, client.lookupGroupByName("team", "source").outcome());
        handler = path -> new Response(200, list(2, Map.of("id", "one", "displayName", "team", "externalId", "source"),
                Map.of("id", "two", "displayName", "team", "externalId", "source")));
        assertEquals(AMBIGUOUS, client.lookupGroupByName("team", "source").outcome());
    }
    @Test void oneUnownedGroupCanBeReturnedForExplicitAdoptionPolicy() {
        handler = path -> new Response(200, list(2, resource("legacy", "displayName", "team"),
                Map.of("id", "foreign", "displayName", "team", "externalId", "other")));
        assertEquals("legacy", client.lookupGroupByName("team", "source").id());
    }
    @Test void missingRequiredNameInLookupIsErrorNotPermissionToCreate() {
        handler = path -> new Response(200, list(1, Map.of("id", "one")));
        assertEquals(ERROR, client.lookup("Users", "userName", "alice").outcome());
        assertEquals(ERROR, client.lookupGroupByName("team", "source").outcome());
    }
    @Test void genericReadsExplicitlyRequestMappedAttributes() {
        handler = path -> {
            assertTrue(path.contains("attributes=schemas,id,externalId,userName,name,active,emails"));
            return new Response(200, path.contains("filter=") ? list(0) : "{}");
        };
        assertEquals(NOT_FOUND, client.lookup("Users", "userName", "alice").outcome()); assertTrue(client.get("Users", "one").found());
    }
    @Test void compatibilityProfileCanDisableAttributeProjection() {
        client = new ScimClient(base(), "test-token", true, "index", false);
        handler = path -> {
            assertFalse(path.contains("attributes="));
            return new Response(200, path.contains("filter=") ? list(0) : "{}");
        };
        assertEquals(NOT_FOUND, client.lookup("Users", "userName", "alice").outcome()); assertTrue(client.get("Users", "one").found());
    }
}
