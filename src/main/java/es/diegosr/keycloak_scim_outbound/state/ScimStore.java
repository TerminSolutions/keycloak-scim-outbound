package es.diegosr.keycloak_scim_outbound.state;

import es.diegosr.keycloak_scim_outbound.sync.TargetSettings;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.jpa.entities.ComponentEntity;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Call every method within a Keycloak transaction. HTTP never holds these database locks. */
public class ScimStore {
    public static final long LEASE_MS = 15 * 60_000L;
    private final EntityManager em;
    public ScimStore(KeycloakSession session) { this(session.getProvider(JpaConnectionProvider.class).getEntityManager()); }
    public ScimStore(EntityManager em) { this.em = em; }

    private ScimTargetEntity lock(String target) {
        ScimTargetEntity state = em.find(ScimTargetEntity.class, target, LockModeType.PESSIMISTIC_WRITE);
        if (state == null) {
            // Serialize first-use insertion using the existing Keycloak component row.
            if (em.find(ComponentEntity.class, target, LockModeType.PESSIMISTIC_WRITE) == null) throw new IllegalStateException("Missing target");
            state = em.find(ScimTargetEntity.class, target, LockModeType.PESSIMISTIC_WRITE);
            if (state == null) {
                state = new ScimTargetEntity(); state.id = target; em.persist(state); em.flush();
            }
        }
        return state;
    }
    public ScimResourceEntity find(TargetSettings settings, String type, String source) {
        return em.find(ScimResourceEntity.class, key(settings.id(), settings.endpoint(), type, source));
    }
    public List<ScimResourceEntity> resources(String target) {
        return em.createQuery("select r from ScimResourceEntity r where r.targetId = :target", ScimResourceEntity.class)
                .setParameter("target", target).getResultList();
    }
    public void enqueue(String realm, TargetSettings target, String type, String source, String desired, boolean delete, boolean force) {
        if (source == null || source.isBlank() || source.length() > 512) throw new IllegalArgumentException("Invalid source ID");
        lock(target.id());
        ScimResourceEntity row = find(target, type, source);
        if (row == null) {
            row = new ScimResourceEntity(); row.id = key(target.id(), target.endpoint(), type, source);
            row.targetId = target.id(); row.realmId = realm; row.endpoint = target.endpoint(); row.type = type; row.sourceId = source;
            em.persist(row);
        }
        String next = desired == null ? row.desired : desired;
        if (type.equals("Reconcile") && row.pending && row.desired != null
                && es.diegosr.keycloak_scim_outbound.util.ScimJson.field(
                        es.diegosr.keycloak_scim_outbound.util.ScimJson.read(row.desired), "full").asBoolean(false)) {
            // A later LDAP/event refresh must not downgrade a queued initial full sync.
            next = row.desired;
        }
        if (!force && Objects.equals(row.desired, next) && row.deprovision == delete && (row.pending || row.generation > 0)) return;
        row.desired = next; row.deprovision = delete; row.pending = true; row.generation++;
        // A changed desired state must not bypass an outstanding provider Retry-After.
        row.nextAttempt = 0; row.lastError = null;
    }

    public Work claim(String target, long now) {
        ScimTargetEntity state = lock(target);
        if (state.leaseUntil > now || state.retryNotBefore > now) return null;
        List<ScimResourceEntity> candidates = em.createQuery("select r from ScimResourceEntity r where r.targetId = :target "
                        + "and r.pending = true and r.nextAttempt <= :now order by r.type desc, r.nextAttempt, r.id", ScimResourceEntity.class)
                .setParameter("target", target).setParameter("now", now).setMaxResults(1).getResultList();
        if (candidates.isEmpty()) return null;
        ScimResourceEntity row = candidates.get(0);
        boolean canCreate = !row.uncertain;
        state.leaseOwner = UUID.randomUUID().toString(); state.leaseUntil = now + LEASE_MS;
        return new Work(row.id, row.targetId, row.realmId, row.endpoint, row.type, row.sourceId, row.remoteId,
                row.lastName, row.desired, row.members, row.deprovision, row.generation, row.attempts,
                !canCreate, canCreate, state.leaseOwner);
    }

    public void complete(Work work, Completion result, long now) {
        ScimTargetEntity target = lock(work.targetId());
        if (!Objects.equals(target.leaseOwner, work.leaseOwner())) return;
        ScimResourceEntity row = em.find(ScimResourceEntity.class, work.id());
        if (row == null) return;
        if (result.bindingKnown()) { row.remoteId = result.remoteId(); row.lastName = result.name(); }
        if (result.members() != null) row.members = result.members();
        if (result.clearUncertain()) row.uncertain = false;
        if (result.done() && row.generation == work.generation()) {
            row.pending = false; row.attempts = 0; row.lastError = null;
        } else {
            row.attempts = Math.min(row.attempts + 1, 30);
            long delay = Math.max(result.retryAfter(), Math.min(3_600_000L, 5_000L << Math.min(row.attempts - 1, 9)));
            row.nextAttempt = saturatingAdd(now, delay);
            row.lastError = result.reason();
        }
        if (result.retryAfter() > 0) target.retryNotBefore = saturatingAdd(now, result.retryAfter());
        target.leaseOwner = null; target.leaseUntil = 0;
    }
    public void checkpoint(Work work, Checkpoint binding, long now) {
        ScimTargetEntity target = lock(work.targetId());
        if (!Objects.equals(target.leaseOwner, work.leaseOwner())) throw new IllegalStateException("SCIM lease lost");
        ScimResourceEntity row = em.find(ScimResourceEntity.class, work.id());
        if (row == null) throw new IllegalStateException("Missing SCIM state");
        if (binding.createAttempt()) {
            if (row.uncertain || row.generation != work.generation()) throw new IllegalStateException("Uncertain or superseded SCIM create");
            row.uncertain = true;
            if (binding.name() != null && binding.name().length() <= 1024
                    && binding.name().codePoints().noneMatch(Character::isISOControl)) row.lastName = binding.name();
        } else {
            if (binding.remoteId() == null) throw new IllegalStateException("Missing SCIM binding");
            row.remoteId = binding.remoteId(); row.lastName = binding.name(); row.uncertain = false;
            if (binding.members() != null) row.members = binding.members();
        }
        target.leaseUntil = now + LEASE_MS;
    }
    public long pending(String target) {
        return em.createQuery("select count(r) from ScimResourceEntity r where r.targetId=:target and r.pending=true", Long.class)
                .setParameter("target", target).getSingleResult();
    }
    public boolean ready(String target, long now) {
        ScimTargetEntity state = em.find(ScimTargetEntity.class, target);
        if (state == null || state.leaseUntil > now || state.retryNotBefore > now) return false;
        return !em.createQuery("select r.id from ScimResourceEntity r where r.targetId=:target and r.pending=true and r.nextAttempt<=:now", String.class)
                .setParameter("target", target).setParameter("now", now).setMaxResults(1).getResultList().isEmpty();
    }
    private static long saturatingAdd(long now, long delay) { return delay > Long.MAX_VALUE - now ? Long.MAX_VALUE : now + delay; }
    public static String key(String target, String endpoint, String type, String source) {
        try {
            byte[] bytes = es.diegosr.keycloak_scim_outbound.util.ScimJson.write(List.of(target, endpoint, type, source)).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    public record Work(String id, String targetId, String realmId, String endpoint, String type, String sourceId,
                       String remoteId, String lastName, String desired, String members, boolean deprovision,
                       long generation, int attempts, boolean uncertain, boolean canCreate, String leaseOwner) { }
    public record Checkpoint(String remoteId, String name, String members, boolean createAttempt) {
        public Checkpoint(String id, String name, String members) { this(id, name, members, false); }
        public static Checkpoint beginCreate() { return new Checkpoint(null, null, null, true); }
        public static Checkpoint beginCreate(String name) { return new Checkpoint(null, name, null, true); }
    }
    public record Completion(boolean done, boolean bindingKnown, String remoteId, String name, String members,
                             boolean clearUncertain, String reason, long retryAfter, boolean created, boolean removed) {
        public static Completion error(String reason) { return new Completion(false, false, null, null, null, false, reason, 0, false, false); }
        public static Completion notAttempted(Work work, String reason) {
            return new Completion(false, false, null, null, null, !work.uncertain(), reason, 0, false, false);
        }
    }
}
