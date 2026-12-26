# Provisioning Architecture

## Boundaries

This is an outbound SCIM client, not a SCIM server or LDAP implementation. User Federation supplies target configuration; realm events and the optional LDAP observer supply notifications. Wire operations are filtered GET, resource GET, POST, PATCH and DELETE for core Users and optional Groups. Optional SCIM capabilities do not imply universal service compatibility.

The optional SCIM Security Event Token profile in [RFC 9967](https://www.rfc-editor.org/rfc/rfc9967.html) is not implemented; this plugin provisions resources rather than consuming remote security-event streams.

## Transaction And Worker Flow

1. A source event records a coalesced desired-state intent in the same transaction as the source change. LDAP records refreshes without early profile/group reads. Multiple target locks are acquired in stable component-ID order.
2. An after-completion hook wakes a managed executor only after commit. Rollback leaves no intent or remote write.
3. A short database transaction claims a target lease and reads a due job. No HTTP holds this database row lock.
4. A separate transaction reads fresh source state. Deletion uses the independent registry, not a deleted UserModel/GroupModel. Processor-side LDAP imports are suppressed from recursively enqueueing work.
5. Independent checkpoint transactions commit remote IDs/member ownership, or mark an imminent POST uncertain, before subsequent network calls. Failure to checkpoint stops the write.
6. Completion persists binding/progress, but only clears pending when its generation matches. Older results cannot erase new events. Errors retain work with backoff; bounded batches resume later.

Database leases coordinate nodes; in-memory flags only coalesce local wakeups. Leases expire after 15 minutes and checkpoints renew them. Lost leases reject checkpoints; stale completion cannot overwrite a successor. Crash recovery may wait for lease expiry. This is not exactly-once execution: remote administrators, network failures and long JVM pauses remain part of the operational model.

## Persistent State

`SCIM_OUTBOUND_TARGET` stores lease and target-wide Retry-After. `SCIM_OUTBOUND_RESOURCE` stores realm/target, canonical endpoint, type, source/remote IDs, last remote name, desired snapshot, managed memberships, generation, retry counters and controlled error reason. Keys hash a structured tuple, not delimiter-joined input.

No user/group foreign key exists, so source removal preserves identity/deletion intent. A cascading component link discards state on component/realm removal without remote cleanup. Tokens stay in component configuration. Snapshots contain personal data: protect retention, administrator/database access and backups accordingly. Realm-only export/import is not a state backup.

Liquibase installs tables during startup. No automatic reverse migration is supplied: use the rehearsed database/plugin backup procedure for rollback. All nodes must run the same plugin version. PostgreSQL migration is integration-tested; other databases require independent migration checks. Custom JPA entities use an unsupported Keycloak SPI.

## Identity And Lookup

Legacy adoption applies only to provisioning. On scope exit or deletion, a name-only result without a durable binding or the expected externalId stays pending. Review the identity and source scope; do not enable adoption as a way to delete it. Invalid target settings are isolated before event fan-out. Database failures still abort the transaction.

- Established remote IDs are read directly; schema, exact ID and compatible externalId are checked before writes and on verification reads.
- Generic initial lookup uses Keycloak ID as externalId, then name only on confirmed absence or explicit invalidFilter. Passbolt starts with name because its externalId filter is unsupported.
- Results are validated locally. All pages are exhausted before accepting uniqueness. Duplicate IDs, changing/incomplete totals, malformed JSON/UTF-8 and cursor loops are errors, not absence.
- ExternalId is case-exact; core userName/displayName and attribute names follow SCIM case-insensitive semantics. Foreign nonempty externalIds are never adopted, including on deletion.
- Legacy resources without externalId require opt-in adoption unless already bound or returned by our POST. Rename uses ID; immutable/read-only fields are not overwritten.
- Group displayName is not unique: fallback searches all pages for the matching source externalId, ignoring foreign-owned same-name groups. Only in the absence of an owned match may one unique unowned legacy group be considered for opt-in adoption. Two such legacy groups remain ambiguous.
- Common externalId defaults to readWrite even when absent from the resource schema attribute list, as specified by [RFC 7643 section 3.1](https://www.rfc-editor.org/rfc/rfc7643#section-3.1). Explicit restrictive provider metadata is retained as a compatibility safeguard rather than attempting a forbidden write.
- Generic GETs project mapped attributes explicitly, including returned=request fields. returned=never/writeOnly metadata is respected and inherited by child attributes. Passbolt omits projection for its restricted contract. Schema discovery accepts definitions without a schemas tag while checking the exact schema ID and attribute definitions.

HTTP uses certificate validation, HTTPS by default, no redirects, 8-second request timeout and a 4 MiB response cap. Lookup has 32-page/60-second limits (an in-flight request can extend the loop budget by its timeout). Cursor mode is configurable; returned cursors are followed. JSON rejects duplicate keys and trailing content, limits nesting to 64 levels, strings to 1 MiB and numbers to 128 characters. Resource IDs have a 512-character limit and cannot be dot segments or contain control characters. Source userNames have a 1024-character limit without controls; unusual provider names are omitted from the auxiliary name column rather than preventing an independent ID checkpoint. Filter literals are JSON-escaped before URL or outer PATCH encoding. Remote error bodies are never logged; received error headers still preserve Retry-After even if a body exceeds the limit.

## Uncertain Creates

Before POST, the registry commits an uncertain marker and intended userName/displayName. The saved name survives newer source changes and supports recovery on providers without externalId filters. Valid 201 with an owned remote ID checkpoints the binding before verification GET. Definitive rejection can clear uncertainty; transport errors, HTTP 408/409/5xx and malformed successful responses cannot authorize blind replay. Retry searches for an owned resource and resolves uncertainty without another POST when found.

`create_outcome_unknown` can also follow a crash between checkpoint and request. This conservative false positive is preferable to duplicates. Operator recovery:

1. Identify the exact protected target/endpoint/type/source row and pending error.
2. Inspect authoritative provider inventory and request history, including pages/recent renames. A failed filter does not establish absence.
3. If the correct resource exists, restore discoverable identity and retry. Never attach foreign externalId or broaden adoption without checking ownership.
4. Only if provider evidence proves no create was accepted and none can appear later, stop dispatch on all nodes, back up the database, and reset `CREATE_UNCERTAIN=false`, `NEXT_ATTEMPT=0` for **that exact** target/endpoint/type/source row. Resume dispatch and sync. Never reset uncertainty globally, evade it by changing endpoints, or clear a live lease.

There is deliberately no automatic/unauthenticated reset endpoint. Inconclusive evidence means leave pending and investigate.

## Lifecycle And Membership

Disable uses a separate active PATCH before optional profile changes, so profile/email errors do not prevent it. Source removal/scope exit uses configured deactivate/delete. Already absent resources finish only on confirmed absence. DELETE is followed by GET to verify absence; a favorable status alone cannot erase a still-existing account or its binding. Active/profile/member writes are also verified; ignored writes stay pending. Attribute and subattribute mutability is respected, including initialization versus changing assigned immutable values. An assigned immutable complex name cannot gain new subfields. Immutable fields are intentionally preserved, not presented as target email migrations.

Groups wait for all enabled in-scope user bindings before membership changes. The worker journals each addition immediately before its PATCH, never the unsent tail. A definitive client rejection releases new intent; an unknown outcome is retained for recovery. A fresh complete read releases confirmed removals before counting the next batch. These checks cannot identify an external administrator making the same change during an uncertain write. Old releases did not persist ownership, so safe automatic reconstruction is impossible.

Membership verification requires a complete readable members list, not a hidden attribute or a vendor-paginated subset. Vendor extensions for multivalued-attribute pagination are unsupported. Unreadable schema metadata leaves work pending without discarding tracked ownership. An already inactive user can complete deprovisioning without unnecessary schema discovery.

Group batches have at most 100 writes and a 60-second loop budget; preceding reads and an in-flight timeout can extend this. Source directory latency/long JVM pauses require staging/cluster checks. Concurrent source updates are eventually reconciled, not atomic with the target. Conditional ETag concurrency control against remote administrators is not implemented; use clearly owned provisioning scope.

## Sync And LDAP

Full sync enumerates initial users/selected groups, empty groups and registry history. Scoped/changed sync visits scope/history/pending work. Enumeration failures roll back intents and never prune from partial desired lists. Stable Filter Group IDs prevent same-name rebinding. Scoped refreshes cannot downgrade a queued full sync.

Keycloak 26.8.4 syncs mappers before importing users in their own transactions. The observer defers the directory sweep by three seconds and extends that deadline on group-enabled imports. A one-shot wake after commit does not require the periodic retry timer. Per-user refreshes remain independent. This reduces competing imports, not a distributed lock: long pauses, a restart or concurrent manual work may require retries. Read-only users receive no legacy attributes. Old marker parsing is strict and migration-only.

LDAP observer and retry timer are independently optional. The timer only drains work. Keycloak must expose current directory state through its configured mode/cache/deletion policy. Invisible LDAP changes cannot be guessed. Callback/unit tests back these boundaries; real mapper-mode and cluster validation remains an acceptance gate.

StorageUnavailableUserModelDelegate (including nested delegates), disabled/missing external storage and locally retained imports that resolve to null are not authoritative source disable/delete states. Such jobs remain pending. Before pruning tracked memberships, the processor also revalidates formerly managed users omitted from enumeration. Ordinary read-only or genuinely disabled users retain their normal lifecycle semantics. Silent partial results without any observable failure still require provider-specific acceptance testing.

The retry option is `background-retries`. Avoid the earlier draft name `background-enabled`: Keycloak's SPI property classifier treats names ending in `-enabled` as build-time options, rejecting changed values on optimized startup. The integration harness builds the provider registry, then supplies retries only at `start --optimized`.

## Sources

- [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643)
- [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)
- [RFC 9865](https://www.rfc-editor.org/rfc/rfc9865.html)
- [Keycloak development guide](https://www.keycloak.org/docs/latest/server_development/index.html)
- [Keycloak 26.8.4 LDAP ordering](https://github.com/keycloak/keycloak/blob/26.8.4/federation/ldap/src/main/java/org/keycloak/storage/ldap/LDAPStorageProviderFactory.java)
