package es.diegosr.keycloak_scim_outbound;

import es.diegosr.keycloak_scim_outbound.sync.TargetSettings;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.Work;
import org.keycloak.component.ComponentModel;
import org.keycloak.common.util.MultivaluedHashMap;
import java.util.Map;

public final class TestSupport {
    public static ComponentModel component(String id, Map<String, String> values) {
        ComponentModel model = new ComponentModel();
        model.setId(id); model.setName(id); model.setProviderId("keycloak-scim-outbound");
        var config = new MultivaluedHashMap<String, String>();
        config.putSingle("baseUrl", "https://scim.example/v2"); config.putSingle("token", "test-token");
        config.putSingle("discoverSchema", "false");
        values.forEach(config::putSingle); model.setConfig(config); return model;
    }
    public static TargetSettings settings(Map<String, String> values) { return TargetSettings.from(component("target", values)); }
    public static Work work(String type, boolean delete, String remote, boolean uncertain) {
        return new Work("work", "target", "realm", "https://scim.example/v2", type, "source", remote,
                remote == null ? null : "alice", null, "[]", delete, 1, 0, uncertain, !uncertain, "lease");
    }
    private TestSupport() { }
}
