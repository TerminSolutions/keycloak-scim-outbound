package es.diegosr.keycloak_scim_outbound.sync;

import es.diegosr.keycloak_scim_outbound.ScimEventListenerProviderFactory;
import es.diegosr.keycloak_scim_outbound.state.ScimStore;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import es.diegosr.keycloak_scim_outbound.ui.ScimTargetProviderFactory;
import org.jboss.logging.Logger;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.storage.user.SynchronizationResult;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ScimWorker {
    private static final Logger LOG = Logger.getLogger(ScimWorker.class);
    private final KeycloakSessionFactory factory;
    private final ExecutorService executor;
    private final AtomicBoolean running = new AtomicBoolean();
    private final AtomicBoolean requested = new AtomicBoolean();
    private volatile boolean closed;
    public ScimWorker(KeycloakSessionFactory factory, ExecutorService executor) { this.factory = factory; this.executor = executor; }
    public static void schedule(KeycloakSessionFactory factory) {
        var provider = factory.getProviderFactory(EventListenerProvider.class, ScimTargetProviderFactory.ID);
        if (provider instanceof ScimEventListenerProviderFactory events) events.wake();
    }
    public void wake() {
        if (closed) return;
        requested.set(true);
        if (!running.compareAndSet(false, true)) return;
        try {
            executor.execute(() -> {
                try {
                    do { requested.set(false); runAll(); } while (requested.get() && !closed);
                } catch (RuntimeException e) { LOG.error("SCIM worker failed; committed intents remain pending"); }
                finally { running.set(false); if (requested.get() && !closed) wake(); }
            });
        } catch (RuntimeException e) { running.set(false); LOG.error("SCIM executor unavailable; work remains pending"); }
    }
    public void close() { closed = true; }
    private void runAll() {
        List<String> targets = KeycloakModelUtils.runJobInTransactionWithResult(factory, session ->
                session.realms().getRealmsStream().flatMap(realm -> realm.getComponentsStream())
                        .filter(c -> ScimTargetProviderFactory.ID.equals(c.getProviderId()))
                        .filter(c -> new org.keycloak.storage.UserStorageProviderModel(c).isEnabled()).map(c -> c.getId()).toList());
        for (String target : targets) {
            if (closed || Thread.currentThread().isInterrupted()) return;
            runTarget(factory, target, 100);
            if (KeycloakModelUtils.runJobInTransactionWithResult(factory,
                    session -> new ScimStore(session).ready(target, System.currentTimeMillis()))) requested.set(true);
        }
    }
    public static SynchronizationResult runTarget(KeycloakSessionFactory factory, String target, int limit) {
        SynchronizationResult counts = new SynchronizationResult();
        long deadline = System.nanoTime() + java.time.Duration.ofMinutes(2).toNanos();
        for (int n = 0; n < limit && System.nanoTime() < deadline && !Thread.currentThread().isInterrupted(); n++) {
            Work work = KeycloakModelUtils.runJobInTransactionWithResult(factory, session -> new ScimStore(session).claim(target, System.currentTimeMillis()));
            if (work == null) break;
            Completion result;
            try {
                result = KeycloakModelUtils.runJobInTransactionWithResult(factory, session -> ScimProcessor.process(session, work));
            } catch (RuntimeException e) { result = Completion.error("processing_failed"); }
            Completion completion = result;
            KeycloakModelUtils.runJobInTransaction(factory, session -> new ScimStore(session).complete(work, completion, System.currentTimeMillis()));
            if (!completion.done()) {
                LOG.warnf("SCIM work pending: target=%s resource=%s reason=%s", target, work.type(), completion.reason());
            } else if (!work.type().equals("Reconcile")) {
                if (completion.removed()) counts.increaseRemoved();
                else if (completion.created()) counts.increaseAdded();
                else counts.increaseUpdated();
            }
        }
        long pending = KeycloakModelUtils.runJobInTransactionWithResult(factory, session -> new ScimStore(session).pending(target));
        counts.setFailed((int) Math.min(Integer.MAX_VALUE, pending));
        return counts;
    }
}
