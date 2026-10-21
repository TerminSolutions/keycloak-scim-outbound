package es.diegosr.keycloak_scim_outbound.state;

import org.keycloak.Config;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import java.util.List;

public class ScimEntityProviderFactory implements JpaEntityProviderFactory {
    public static final String ID = "scim-outbound-state";
    @Override public JpaEntityProvider create(KeycloakSession session) {
        return new JpaEntityProvider() {
            @Override public List<Class<?>> getEntities() { return List.of(ScimTargetEntity.class, ScimResourceEntity.class); }
            @Override public String getChangelogLocation() { return "META-INF/scim-outbound-changelog.xml"; }
            @Override public String getFactoryId() { return ID; }
            @Override public void close() { }
        };
    }
    @Override public String getId() { return ID; }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
