package es.diegosr.keycloak_scim_outbound.sync;

import com.fasterxml.jackson.databind.JsonNode;
import es.diegosr.keycloak_scim_outbound.http.*;
import es.diegosr.keycloak_scim_outbound.state.ScimStore.*;
import es.diegosr.keycloak_scim_outbound.util.*;
import java.util.LinkedHashSet;
import java.util.Set;
import static es.diegosr.keycloak_scim_outbound.util.ScimJson.*;
import static es.diegosr.keycloak_scim_outbound.http.ScimResult.Outcome.*;

/** Provider-facing logic, independent of Keycloak transactions and storage. */
public class ScimProvisioner {
    private final TargetSettings target;
    private final ScimClient client;
    private final java.util.function.Consumer<Checkpoint> checkpoint;
    ScimProvisioner(TargetSettings target, ScimClient client) { this(target, client, binding -> { }); }
    public ScimProvisioner(TargetSettings target, ScimClient client, java.util.function.Consumer<Checkpoint> checkpoint) {
        this.target = target; this.client = client; this.checkpoint = checkpoint;
    }

    public ScimResult resolve(Work work, String name) {
        if (!target.endpoint().equals(work.endpoint())) return ScimResult.error("endpoint_changed");
        if (work.remoteId() != null) {
            ScimResult result = checkedGet(work.type(), work.remoteId(), work.sourceId());
            if (result.found()) {
                if (!work.remoteId().equals(result.id())) return ScimResult.error("unexpected_resource_id");
                return owned(result, work.sourceId(), true, work.type());
            }
            if (result.outcome() != NOT_FOUND || work.deprovision()) return result;
        }
        if (target.lookupMode().equals("externalId")) {
            ScimResult result = client.lookup(work.type(), "externalId", work.sourceId());
            if (result.found()) return unboundMatch(result, work);
            if (result.outcome() != NOT_FOUND && result.outcome() != UNSUPPORTED_FILTER) return result;
        }
        String fallback = work.lastName() != null ? work.lastName() : name;
        if (fallback == null || fallback.isBlank()) {
            return target.lookupMode().equals("externalId") ? ScimResult.absent() : ScimResult.error("missing_legacy_identity");
        }
        ScimResult result = work.type().equals("Groups") ? client.lookupGroupByName(fallback, work.sourceId())
                : client.lookup("Users", "userName", fallback);
        return result.found() ? unboundMatch(result, work) : result;
    }

    private ScimResult unboundMatch(ScimResult result, Work work) {
        ScimResult match = owned(result, work.sourceId(), false, work.type());
        // A name match may bootstrap an in-scope account, never authorize a removal.
        if (match.found() && work.deprovision()
                && !work.sourceId().equals(string(match.resource(), "externalId"))) {
            return ScimResult.error("unverified_deprovision_identity");
        }
        return match;
    }

    private ScimResult owned(ScimResult result, String expected, boolean bound, String type) {
        try {
            ScimClient.requireSchema(result.resource(), type.equals("Users") ? ScimMapper.USER : ScimMapper.GROUP);
            String external = string(result.resource(), "externalId");
            String id = result.id();
            if (!ScimClient.validResourceId(id)) return ScimResult.error("invalid_resource_id");
            if (external != null && !external.isEmpty() && !expected.equals(external)) return ScimResult.error("foreign_external_id");
            if ((external == null || external.isEmpty()) && !bound && !target.adoptExisting()) return ScimResult.error("legacy_adoption_disabled");
            return result;
        } catch (IllegalArgumentException e) { return ScimResult.error("invalid_resource"); }
    }

    public Completion provision(Work work, UserSnapshot user, String groupName, Set<String> desiredMembers) {
        boolean attemptedCreate = false;
        boolean created = false;
        String id = work.remoteId(), name = work.lastName(), members = work.members();
        try {
            if (!target.endpoint().equals(work.endpoint())) return Completion.notAttempted(work, "endpoint_changed");
            String desiredName = work.type().equals("Users") ? (user == null ? null : user.userName()) : groupName;
            ScimResult resolved = resolve(work, desiredName);
            if (resolved.outcome() == NOT_FOUND && work.deprovision()) {
                if (work.uncertain()) return Completion.error("create_outcome_unknown");
                return new Completion(true, true, null, name, "[]", true, null, 0, false, true);
            }
            if (!resolved.found() && resolved.outcome() != NOT_FOUND) return failure(resolved, work, id, name, members, false, false);
            if (work.deprovision()) {
                id = resolved.id(); name = remoteName(resolved.resource(), work.type());
                checkpoint.accept(new Checkpoint(id, name, members));
                ScimResult result;
                if (work.type().equals("Groups") || target.deprovision().equals("delete")) {
                    result = client.delete(work.type(), id);
                    if (result.outcome() == NOT_FOUND) return new Completion(true, true, null, name, "[]", true, null, 0, false, true);
                    if (result.found()) {
                        result = checkedGet(work.type(), id, work.sourceId());
                        if (result.outcome() == NOT_FOUND) return new Completion(true, true, null, name, "[]", true, null, 0, false, true);
                        if (result.found()) result = ScimResult.error("deletion_not_applied");
                    }
                } else {
                    JsonNode active = field(resolved.resource(), "active");
                    if (active.isBoolean() && !active.booleanValue()) return new Completion(true, true, id, name, members, true, null, 0, false, true);
                    SchemaRules rules = rules(work.type());
                    if (!rules.readable("active")) return failure(ScimResult.error("active_not_readable"), work, id, name, members, false, true);
                    if (!rules.writable("active", !active.isNull())) return failure(ScimResult.error("active_not_writable"), work, id, name, members, false, true);
                    result = client.patch("Users", id, ScimMapper.activePatch(false));
                    if (result.outcome() == NOT_FOUND) return new Completion(true, true, null, name, members, true, null, 0, false, true);
                    if (result.found()) {
                        result = checkedGet("Users", id, work.sourceId());
                        if (result.outcome() == NOT_FOUND) return new Completion(true, true, null, name, members, true, null, 0, false, true);
                        if (result.found() && field(result.resource(), "active").isBoolean() && !field(result.resource(), "active").booleanValue()) {
                            return new Completion(true, true, id, name, members, true, null, 0, false, true);
                        }
                        if (result.found()) result = ScimResult.error("deactivation_not_applied");
                    }
                }
                return failure(result, work, id, name, members, false, true);
            }

            SchemaRules rules = rules(work.type());
            JsonNode remote;
            if (resolved.outcome() == NOT_FOUND) {
                if (!work.canCreate()) return Completion.error("create_outcome_unknown");
                if (desiredName == null || desiredName.isBlank()) return Completion.notAttempted(work, "missing_desired_name");
                if (target.profile().equals("passbolt") && (user.email() == null || user.email().isBlank())) {
                    return failure(ScimResult.error("passbolt_requires_email"), work, id, name, members, false, false);
                }
                String body = work.type().equals("Users") ? ScimMapper.createUser(user, rules) : ScimMapper.createGroup(groupName, work.sourceId(), rules);
                checkpoint.accept(Checkpoint.beginCreate(desiredName));
                attemptedCreate = true;
                ScimResult result = client.create(work.type(), body);
                if (!result.found()) return failure(result, work, id, name, members, true, false);
                result = owned(result, work.sourceId(), true, work.type());
                if (!result.found()) return failure(result, work, id, name, members, true, false);
                id = result.id(); name = remoteName(result.resource(), work.type()); created = true;
                checkpoint.accept(new Checkpoint(id, name, members));
                // 201 with an id is a durable binding, even if the verification GET fails.
                resolved = checkedGet(work.type(), id, work.sourceId());
                if (!resolved.found()) return failure(resolved, work, id, name, members, true, true);
                resolved = owned(resolved, work.sourceId(), true, work.type());
                if (!resolved.found()) return failure(resolved, work, id, name, members, true, true);
                remote = resolved.resource();
            } else { remote = resolved.resource(); id = resolved.id(); name = remoteName(remote, work.type()); }
            checkpoint.accept(new Checkpoint(id, name, members));

            if (work.type().equals("Users")) {
                // Keep disabling independent from optional profile/email operations (PATCH is atomic).
                JsonNode active = field(remote, "active");
                if (!active.isBoolean() || active.booleanValue() != user.active()) {
                    if (!rules.readable("active")) return failure(ScimResult.error("active_not_readable"), work, id, name, members, attemptedCreate, true);
                    if (!rules.writable("active", !active.isNull())) return failure(ScimResult.error("active_not_writable"), work, id, name, members, attemptedCreate, true);
                    ScimResult result = client.patch("Users", id, ScimMapper.activePatch(user.active()));
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    result = checkedGet("Users", id, work.sourceId());
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    remote = result.resource();
                    if (!field(remote, "active").isBoolean() || field(remote, "active").booleanValue() != user.active()) {
                        return failure(ScimResult.error("active_not_applied"), work, id, name, members, attemptedCreate, true);
                    }
                }
                String patch = ScimMapper.userPatch(user, remote, rules, target.syncEmail());
                if (patch != null) {
                    ScimResult result = client.patch("Users", id, patch);
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    result = checkedGet("Users", id, work.sourceId());
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    remote = result.resource();
                    if (ScimMapper.userPatch(user, remote, rules, target.syncEmail()) != null) {
                        return failure(ScimResult.error("profile_not_applied"), work, id, name, members, attemptedCreate, true);
                    }
                }
                name = remoteName(remote, work.type());
            } else {
                if (!groupName.equals(string(remote, "displayName")) && rules.writable("displayName", true)) {
                    ScimResult result = client.patch("Groups", id, ScimMapper.buildPatchGroupDisplayName(groupName));
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    result = checkedGet("Groups", id, work.sourceId());
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    remote = result.resource();
                    if (!groupName.equals(string(remote, "displayName"))) return failure(ScimResult.error("rename_not_applied"), work, id, name, members, attemptedCreate, true);
                }
                name = remoteName(remote, "Groups");
                String external = string(remote, "externalId");
                if ((external == null || external.isEmpty()) && rules.writable("externalId", false)) {
                    ScimResult result = client.patch("Groups", id, ScimMapper.one("add", "externalId", work.sourceId()));
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    result = checkedGet("Groups", id, work.sourceId());
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                    remote = result.resource();
                    if (!work.sourceId().equals(string(remote, "externalId"))) {
                        return failure(ScimResult.error("external_id_not_applied"), work, id, name, members, attemptedCreate, true);
                    }
                }
                if (!rules.readable("members") || !rules.readable("members.value")) {
                    return failure(ScimResult.error("members_not_readable"), work, id, name, members, attemptedCreate, true);
                }
                Set<String> actual = memberIds(field(remote, "members"));
                Set<String> managed = memberIdsFromState(work.members());
                // A fresh GET confirms removals from interrupted or bounded batches.
                // Do not spend the next batch's write budget on those same IDs again.
                managed.retainAll(actual);
                members = write(managed);
                Set<String> remove = new LinkedHashSet<>(managed); remove.removeAll(desiredMembers);
                Set<String> add = new LinkedHashSet<>(desiredMembers); add.removeAll(actual);
                if ((!remove.isEmpty() || !add.isEmpty()) && !rules.writable("members", true)) {
                    return failure(ScimResult.error("members_not_writable"), work, id, name, members, attemptedCreate, true);
                }
                if (!add.isEmpty() && !rules.writable("members.value", false)) {
                    return failure(ScimResult.error("member_id_not_writable"), work, id, name, members, attemptedCreate, true);
                }
                int writes = 0;
                long deadline = System.nanoTime() + java.time.Duration.ofSeconds(60).toNanos();
                for (String member : remove) {
                    if (writes++ >= 100 || System.nanoTime() > deadline) return progress(id, name, managed);
                    ScimResult result = client.patch("Groups", id, ScimMapper.buildGroupMemberPatch("remove", member));
                    if (!result.found()) return failure(result, work, id, name, members, attemptedCreate, true);
                }
                for (String member : add) {
                    if (writes++ >= 100 || System.nanoTime() > deadline) return progress(id, name, managed);
                    // Retain uncertain writes across a crash, but never claim the unsent tail.
                    boolean newIntent = managed.add(member);
                    members = write(managed);
                    checkpoint.accept(new Checkpoint(id, name, members));
                    ScimResult result = client.patch("Groups", id, ScimMapper.buildGroupMemberPatch("add", member));
                    if (!result.found()) {
                        if (newIntent && result.status() >= 400 && result.status() < 500 && result.status() != 408) {
                            managed.remove(member);
                            members = write(managed);
                            checkpoint.accept(new Checkpoint(id, name, members));
                        }
                        return failure(result, work, id, name, members, attemptedCreate, true);
                    }
                }
                if (!remove.isEmpty() || !add.isEmpty()) {
                    ScimResult verification = checkedGet("Groups", id, work.sourceId());
                    if (!verification.found()) return failure(verification, work, id, name, members, attemptedCreate, true);
                    Set<String> confirmed = memberIds(field(verification.resource(), "members"));
                    if (!confirmed.containsAll(add) || remove.stream().anyMatch(confirmed::contains)) {
                        return failure(ScimResult.error("membership_not_applied"), work, id, name, members, attemptedCreate, true);
                    }
                }
                managed.removeAll(remove);
                // Existing untracked memberships belong to somebody else: do not adopt/remove them silently.
                members = write(managed);
            }
            return new Completion(true, true, id, name, members, true, null, 0, created, false);
        } catch (SchemaException e) {
            return failure(e.result, work, id, name, members, attemptedCreate, id != null);
        } catch (IllegalArgumentException e) {
            return failure(ScimResult.error("invalid_mapping_or_resource"), work, id, name, members, attemptedCreate, id != null);
        }
    }
    private ScimResult checkedGet(String type, String id, String source) {
        ScimResult result = client.get(type, id);
        if (!result.found()) return result;
        try {
            if (!id.equals(result.id())) return ScimResult.error("unexpected_resource_id");
            return owned(result, source, true, type);
        } catch (IllegalArgumentException e) { return ScimResult.error("invalid_resource_id"); }
    }

    private SchemaRules rules(String type) {
        if (target.profile().equals("passbolt")) return SchemaRules.passbolt();
        if (!target.discoverSchema()) return SchemaRules.manual();
        ScimResult result = client.schema(type);
        if (!result.found()) throw new SchemaException(result);
        // Schema discovery representations may omit the schemas tag (RFC 7643 examples).
        if (!field(result.resource(), "schemas").isNull()) ScimClient.requireSchema(result.resource(), "urn:ietf:params:scim:schemas:core:2.0:Schema");
        String expected = type.equals("Users") ? ScimMapper.USER : ScimMapper.GROUP;
        if (!expected.equals(string(result.resource(), "id"))) throw new IllegalArgumentException("Unexpected schema");
        return SchemaRules.from(result.resource());
    }
    private static String remoteName(JsonNode node, String type) {
        String name = string(node, type.equals("Users") ? "userName" : "displayName");
        // A provider's unusual name must not prevent the independently owned ID from being journaled.
        return name != null && name.length() <= 1024 && name.codePoints().noneMatch(Character::isISOControl) ? name : null;
    }
    private static Completion failure(ScimResult result, Work work, String id, String name, String members, boolean post, boolean binding) {
        boolean definitive = post && result.status() >= 400 && result.status() < 500 && result.status() != 409 && result.status() != 408;
        boolean clear = binding || definitive || !post && !work.uncertain();
        String reason = result.reason() == null ? "remote_resource_missing" : result.reason();
        return new Completion(false, binding, id, name, members, clear, reason, result.retryAfterMillis(), false, false);
    }
    private static Completion progress(String id, String name, Set<String> members) {
        return new Completion(false, true, id, name, write(members), true, "membership_batch_pending", 0, false, false);
    }
    private static Set<String> memberIds(JsonNode members) {
        Set<String> ids = new LinkedHashSet<>();
        if (members.isNull()) return ids;
        if (!members.isArray()) throw new IllegalArgumentException("Invalid members");
        for (JsonNode member : members) {
            String id = string(member, "value");
            if (id == null || id.isBlank() || !ids.add(id)) throw new IllegalArgumentException("Invalid member");
        }
        return ids;
    }
    private static Set<String> memberIdsFromState(String state) {
        Set<String> result = new LinkedHashSet<>();
        JsonNode members = read(state == null ? "[]" : state);
        if (!members.isArray()) throw new IllegalArgumentException("Invalid state");
        for (JsonNode member : members) {
            if (!member.isTextual()) throw new IllegalArgumentException("Invalid state");
            result.add(member.textValue());
        }
        return result;
    }
    private static class SchemaException extends RuntimeException {
        final ScimResult result;
        SchemaException(ScimResult result) { this.result = result; }
    }
}
