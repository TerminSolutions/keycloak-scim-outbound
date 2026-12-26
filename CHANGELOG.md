# Changelog

## 2.0.0

Changes since 1.2.0. See the [migration guide](README.md#upgrading-from-earlier-releases) before upgrading.

### Breaking changes

- Targets Keycloak 26.8.4. Replace the old provider on every node and rebuild. Liquibase creates two persistent tables in the Keycloak database. Realm exports alone do not back up this state.
- Provisioning is asynchronous after commit. Failed or ambiguous operations remain pending. Schedule retries or run manual sync and monitor failures.
- HTTPS is required except for explicitly permitted loopback tests. Select the Passbolt profile explicitly and re-save filter groups.
- Name-only adoption is opt-in. Deprovisioning requires an established binding or matching externalId. Existing remote memberships are not automatically owned.

### Provisioning and verification

- Persistent identity bindings, retries, recovery after uncertain creates, scoped/full reconciliation and verification of remote writes.
- Schema-aware SCIM mapping, bounded pagination, stricter JSON, filter escaping and separate activation updates.
- Incremental group changes checkpointed per attempted addition. Large removal batches resume without recounting confirmed removals.
- Optional LDAP observer with deferred directory reconciliation. Invalid target settings no longer block events for valid targets.
- Added automated Maven and integration checks, a 1.2.0 upgrade fixture and Dependabot configuration.
