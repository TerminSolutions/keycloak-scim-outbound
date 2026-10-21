package es.diegosr.keycloak_scim_outbound.state;

import es.diegosr.keycloak_scim_outbound.sync.TargetSettings;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import static es.diegosr.keycloak_scim_outbound.TestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

class ScimStoreTest {
    private EntityManagerFactory factory;
    private final TargetSettings target = settings(Map.of());
    @BeforeEach void setup() {
        factory = new Configuration().addAnnotatedClass(ScimResourceEntity.class).addAnnotatedClass(ScimTargetEntity.class)
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .setProperty("hibernate.show_sql", "false").buildSessionFactory();
        tx(store -> {
            // Target creation's component lock is exercised in the real Keycloak integration suite.
            EntityManager em = current;
            ScimTargetEntity anchor = new ScimTargetEntity(); anchor.id = "target"; em.persist(anchor);
            ScimTargetEntity other = new ScimTargetEntity(); other.id = "other"; em.persist(other);
            return null;
        });
    }
    @AfterEach void close() { factory.close(); }
    private EntityManager current;
    private <T> T tx(Function<ScimStore, T> action) {
        try (EntityManager em = factory.createEntityManager()) {
            current = em; em.getTransaction().begin();
            T result = action.apply(new ScimStore(em)); em.getTransaction().commit(); return result;
        }
    }
    private void enqueue(String state, boolean delete) {
        tx(s -> { s.enqueue("realm", target, "Users", "source", state, delete, true); return null; });
    }
    private Completion ok(Work work) { return new Completion(true, true, "remote", "alice", "[]", true, null, 0, false, false); }

    @Test void rollbackLeavesNoDurableWorkOrIdentityChange() {
        try (EntityManager em = factory.createEntityManager()) {
            em.getTransaction().begin(); new ScimStore(em).enqueue("realm", target, "Users", "source", "{}", false, true);
            em.getTransaction().rollback();
        }
        assertEquals(0L, tx(s -> s.pending("target")).longValue()); assertNull(tx(s -> s.find(target, "Users", "source")));
    }
    @Test void identityAndDeleteIntentSurviveSessionRestartAndMissingUserModel() {
        enqueue("{\"userName\":\"alice@example.com\"}", false);
        Work create = tx(s -> s.claim("target", 1000)); tx(s -> { s.complete(create, ok(create), 1001); return null; });
        enqueue(null, true);
        Work delete = tx(s -> s.claim("target", 2000));
        assertEquals("remote", delete.remoteId()); assertEquals("alice", delete.lastName());
        assertTrue(delete.deprovision()); assertEquals("{\"userName\":\"alice@example.com\"}", delete.desired());
    }
    @Test void failedDeleteRemainsPendingAndRetriesAfterBackoff() {
        enqueue("{}", true);
        Work work = tx(s -> s.claim("target", 1000));
        tx(s -> { s.complete(work, Completion.notAttempted(work, "http_503"), 1001); return null; });
        assertEquals(1L, tx(s -> s.pending("target")).longValue()); assertNull(tx(s -> s.claim("target", 2000)));
        assertNotNull(tx(s -> s.claim("target", 6001)));
    }
    @Test void newerDesiredStateIsNotClearedByAnOlderCompletion() {
        enqueue("old-profile", false); Work old = tx(s -> s.claim("target", 1000));
        enqueue("new-profile", false); tx(s -> { s.complete(old, ok(old), 1001); return null; });
        assertEquals(1L, tx(s -> s.pending("target")).longValue());
        Work next = tx(s -> s.claim("target", 6001));
        assertEquals("new-profile", next.desired()); assertEquals("remote", next.remoteId());
    }
    @Test void duplicateIntentsCoalesceButOppositeOperationsAreKept() {
        tx(s -> { s.enqueue("realm", target, "Users", "source", "profile", false, false); return null; });
        tx(s -> { s.enqueue("realm", target, "Users", "source", "profile", false, false); return null; });
        assertEquals(1, tx(s -> s.resources("target").size()).intValue());
        assertEquals(1L, tx(s -> s.find(target, "Users", "source").generation).longValue());
        enqueue(null, true); Work finalState = tx(s -> s.claim("target", 1000)); assertTrue(finalState.deprovision());
    }
    @Test void targetLeasePreventsTwoNodesProcessingTheSameTarget() {
        enqueue("{}", false); Work first = tx(s -> s.claim("target", 1000));
        assertNotNull(first); assertNull(tx(s -> s.claim("target", 1001)));
        tx(s -> { s.checkpoint(first, Checkpoint.beginCreate(), 1000); return null; });
        Work recovered = tx(s -> s.claim("target", 1000 + ScimStore.LEASE_MS));
        assertNotNull(recovered); assertTrue(recovered.uncertain()); assertFalse(recovered.canCreate());
        tx(s -> { s.complete(first, ok(first), 1000 + ScimStore.LEASE_MS + 1); return null; });
        assertEquals(1L, tx(s -> s.pending("target")).longValue());
    }
    @Test void retryAfterAppliesToNewEventsAndEveryResourceOfTheTarget() {
        enqueue("{}", true); Work first = tx(s -> s.claim("target", 1000));
        tx(s -> { s.complete(first, new Completion(false, false, null, null, null, true, "http_429", 120_000, false, false), 1001); return null; });
        enqueue("changed", false);
        tx(s -> { s.enqueue("realm", target, "Groups", "group", "{}", false, true); return null; });
        assertNull(tx(s -> s.claim("target", 2000))); assertNotNull(tx(s -> s.claim("target", 121001)));
    }
    @Test void changedEndpointCreatesIndependentBindingRatherThanReusingOldId() {
        enqueue("{}", false); Work first = tx(s -> s.claim("target", 1000));
        tx(s -> { s.complete(first, ok(first), 1001); return null; });
        TargetSettings changed = settings(Map.of("baseUrl", "https://new.example/v2"));
        tx(s -> { s.enqueue("realm", changed, "Users", "source", "{}", false, true); return null; });
        assertNull(tx(s -> s.find(changed, "Users", "source").remoteId));
        assertEquals("remote", tx(s -> s.find(target, "Users", "source").remoteId));
        assertEquals(2, tx(s -> s.resources("target").size()).intValue());
    }
    @Test void structuredIdsAndTargetsCannotCollide() {
        assertNotEquals(ScimStore.key("a:b", "https://example.com", "Users", "c"), ScimStore.key("a", "https://example.com", "Users", "b:c"));
        assertNotEquals(ScimStore.key("a", "https://example.com", "Users", "x"), ScimStore.key("a", "https://example.com", "Groups", "x"));
    }
    @Test void failureBeforeAnyCreateDoesNotPermanentlyBlockLaterCreation() {
        enqueue("{}", false); Work first = tx(s -> s.claim("target", 1000));
        tx(s -> { s.complete(first, Completion.notAttempted(first, "user_dependencies_pending"), 1001); return null; });
        Work retry = tx(s -> s.claim("target", 6001)); assertTrue(retry.canCreate());
    }
    @Test void credentialsAreNeverStoredInRegistryOrSnapshots() {
        enqueue("{}", false);
        ScimResourceEntity row = tx(s -> s.find(target, "Users", "source"));
        assertFalse(row.desired.contains(target.token()));
        assertTrue(java.util.Arrays.stream(ScimResourceEntity.class.getDeclaredFields()).noneMatch(f -> f.getName().equalsIgnoreCase("token")));
    }
    @Test void ownershipIntentSurvivesCrashBetweenMembershipPatchAndCompletion() {
        tx(s -> { s.enqueue("realm", target, "Groups", "source", "{}", false, true); return null; });
        Work work = tx(s -> s.claim("target", 1000));
        tx(s -> { s.checkpoint(work, new Checkpoint("remote", "team", "[\"member\"]"), 1001); return null; });
        Work restarted = tx(s -> s.claim("target", 1001 + ScimStore.LEASE_MS));
        assertEquals("[\"member\"]", restarted.members()); assertEquals("remote", restarted.remoteId());
    }
    @Test void merelyClaimingAnIntentDoesNotMarkAnUnknownCreate() {
        enqueue("{}", false); tx(s -> s.claim("target", 1000));
        assertTrue(tx(s -> s.claim("target", 1000 + ScimStore.LEASE_MS)).canCreate());
    }
    @Test void fullReconciliationCannotBeDowngradedWhilePending() {
        tx(s -> { s.enqueue("realm", target, "Reconcile", "scope", "{\"full\":true}", false, true); return null; });
        tx(s -> { s.enqueue("realm", target, "Reconcile", "scope", "{\"full\":false}", false, true); return null; });
        Work work = tx(s -> s.claim("target", 1000)); assertEquals("{\"full\":true}", work.desired());
        tx(s -> { s.complete(work, new Completion(true, false, null, null, null, true, null, 0, false, false), 1001); return null; });
        tx(s -> { s.enqueue("realm", target, "Reconcile", "scope", "{\"full\":false}", false, true); return null; });
        assertEquals("{\"full\":false}", tx(s -> s.claim("target", 2000)).desired());
    }
    @Test void concurrentNodesCanClaimOnlyOneLease() throws Exception {
        enqueue("{}", false);
        var pool = java.util.concurrent.Executors.newFixedThreadPool(2);
        var start = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.Callable<Work> claim = () -> {
            start.await();
            try (EntityManager em = factory.createEntityManager()) {
                em.getTransaction().begin(); Work work = new ScimStore(em).claim("target", 1000);
                em.getTransaction().commit(); return work;
            }
        };
        try {
            var first = pool.submit(claim); var second = pool.submit(claim); start.countDown();
            Work a = first.get(10, java.util.concurrent.TimeUnit.SECONDS), b = second.get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertTrue((a == null) != (b == null));
        } finally { pool.shutdownNow(); }
    }
    @Test void supersededIntentCannotStartANewPost() {
        enqueue("{}", false); Work first = tx(s -> s.claim("target", 1000)); enqueue(null, true);
        assertThrows(IllegalStateException.class, () -> tx(s -> { s.checkpoint(first, Checkpoint.beginCreate(), 1001); return null; }));
        assertFalse(tx(s -> s.find(target, "Users", "source")).uncertain);
    }
    @Test void intendedNameSurvivesUnknownPostAndNewerSourceName() {
        enqueue("{\"userName\":\"old-name\"}", false); Work first = tx(s -> s.claim("target", 1000));
        tx(s -> { s.checkpoint(first, Checkpoint.beginCreate("old-name"), 1001); return null; });
        enqueue("{\"userName\":\"new-name\"}", false);
        tx(s -> { s.complete(first, Completion.error("transport_error"), 1002); return null; });
        Work retry = tx(s -> s.claim("target", 6002));
        assertTrue(retry.uncertain()); assertFalse(retry.canCreate()); assertEquals("old-name", retry.lastName());
        assertEquals("{\"userName\":\"new-name\"}", retry.desired());
    }
}
