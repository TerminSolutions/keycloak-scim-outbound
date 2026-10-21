package es.diegosr.keycloak_scim_outbound;

import es.diegosr.keycloak_scim_outbound.sync.ScimWorker;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.*;
import org.keycloak.executors.ExecutorsProvider;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.timer.TimerProvider;

public class ScimEventListenerProviderFactory implements EventListenerProviderFactory {
    private static final Logger LOG = Logger.getLogger(ScimEventListenerProviderFactory.class);
    private static final String TASK = "scim-outbound-retry";
    private boolean backgroundEnabled;
    private long interval;
    private ScimWorker worker;
    private KeycloakSessionFactory factory;
    @Override public EventListenerProvider create(KeycloakSession session) { return new ScimEventListenerProvider(session); }
    @Override public void init(Config.Scope config) {
        backgroundEnabled = config.getBoolean("background-retries", false);
        long seconds = config.getLong("background-interval-seconds", 60L);
        if (seconds < 10 || seconds > 3600) throw new IllegalArgumentException("SCIM background interval must be 10..3600 seconds");
        interval = seconds * 1000L;
    }
    @Override public void postInit(KeycloakSessionFactory factory) {
        this.factory = factory;
        worker = KeycloakModelUtils.runJobInTransactionWithResult(factory, session -> {
            ExecutorsProvider executors = session.getProvider(ExecutorsProvider.class);
            if (executors == null) throw new IllegalStateException("Keycloak ExecutorsProvider is required");
            return new ScimWorker(factory, executors.getExecutor("scim-outbound"));
        });
        if (backgroundEnabled) {
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                TimerProvider timer = session.getProvider(TimerProvider.class);
                if (timer == null) throw new IllegalStateException("Keycloak TimerProvider is required for SCIM background retries");
                timer.schedule(worker::wake, interval, TASK);
            });
            LOG.infof("SCIM background retries enabled, interval=%dms", interval);
            worker.wake();
        }
    }
    public void wake() { if (worker != null) worker.wake(); }
    @Override public void close() {
        if (worker != null) worker.close();
        if (backgroundEnabled && factory != null) {
            try { KeycloakModelUtils.runJobInTransaction(factory, session -> session.getProvider(TimerProvider.class).cancelTask(TASK)); }
            catch (RuntimeException ignored) { LOG.debug("SCIM timer already stopped"); }
        }
    }
    @Override public String getId() { return "keycloak-scim-outbound"; }
}
