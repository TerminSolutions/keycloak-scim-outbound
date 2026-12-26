# Keycloak SCIM Outbound

Keycloak extension for outbound SCIM 2.0 user provisioning, with optional Groups and LDAP/AD integration. Configuration lives in **User Federation**, but this provider does not store/authenticate Keycloak users and does not expose inbound SCIM endpoints.

Version **2.0.0** targets **Keycloak 26.8.4**. This major update changes provisioning, storage and migration requirements. Read the [changelog](CHANGELOG.md), [upgrade instructions](#upgrading-from-earlier-releases) and [verification record](docs/verification.md) before replacing an older provider. SCIM defines optional capabilities; provider compatibility must be validated separately.

## Installation

Build/test with JDK 21 and Maven 3.9.11 or newer. Class files target Java 17; this does not establish server JVM compatibility. Use a patched JVM supported by your Keycloak release. Integration uses the official Keycloak 26.8.4 image and PostgreSQL 18.7.

All server dependencies are `provided`, aligned through Keycloak's dependency management. Do not bundle a newer, unrelated Jackson/Hibernate version into the provider: Keycloak shares its class loader with extensions. The JAR manifest records `Implementation-Version`, `Keycloak-Version` and `Scim-Protocol-Version`; a renamed JAR filename alone does not identify its contents.

1. Back up the Keycloak database and existing provider/configuration before upgrading.
2. Build with `mvn clean package`.
3. Install `target/keycloak-scim-outbound-2.0.0.jar` in `/opt/keycloak/providers/`. Remove the previous version; do not load two versions together.
4. Rebuild with `/opt/keycloak/bin/kc.sh build` and restart normally.
5. In each relevant realm, add **keycloak-scim-outbound** to **Realm settings > Events > Event listeners** and save. Configuring a target alone does not enable the realm listener. Enable admin events for administrative provisioning workflows; representations are not required.
6. Add a **User Federation > keycloak-scim-outbound** target, save configuration, and run **Synchronize all users** for initial provisioning.

This version uses a custom JPA entity provider. Keycloak applies its Liquibase migration on startup, adding `SCIM_OUTBOUND_TARGET` and `SCIM_OUTBOUND_RESOURCE` to the existing database. Bindings and pending operations survive deletion of local users/groups and server restarts. The tables contain identity/profile data but **no bearer tokens**; protect and back up them with the Keycloak database. Custom JPA entities use an unsupported Keycloak SPI: test migration and binary compatibility for every upgrade. See [architecture](docs/architecture.md) and [verification](docs/verification.md).

## Target Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| SCIM Base URL | Required | HTTPS resource base, including any provider-specific settings ID. No credentials, query or fragment. |
| SCIM Token | Required | Bearer token with provisioning permissions. Stored in component configuration, not in the queue. |
| Compatibility Profile | `generic` | `generic` uses schema discovery. `passbolt` selects the behavior below. |
| Filter Group | Empty | Direct members of one Keycloak group form the user scope. Empty means all users. Use an exact unique name or full `/parent/group` path. |
| UserName Strategy | `username` | `username`, `email`, or `attribute`. Source names have a 1024-character limit and cannot contain control characters. This maps SCIM userName, not a password or a target-specific login policy. |
| UserName Attribute | Empty | Required for `attribute`. Missing per-user values leave provisioning pending rather than creating unnamed accounts. |
| Deprovision Action | `deactivate` | On user deletion/scope exit: PATCH `active=false`, or immediate DELETE when set to `delete`. No delayed-delete schedule. |
| Lookup Mode | `externalId` | Initial externalId lookup, then name only on confirmed absence or explicit `invalidFilter`. Select `name` for providers without externalId filters. |
| Adopt Legacy Accounts | `false` | Allow binding a unique name match without externalId. Conflicting externalIds are always rejected. Review ownership before opting in. |
| Discover Attribute Mutability | `true` | Read `/Schemas/{schemaId}` for mapped attribute mutability/readability. Disable only after checking these characteristics. |
| Update Work Email | `false` | Update a uniquely selected work email; preserve other emails/primary flags. Skip immutable/read-only fields. |
| Pagination Mode | `index` | `index` or `cursor`. Select cursor for cursor-only providers; returned nextCursor is always followed. |
| Sync Groups | `false` | Optional Groups creation/rename/deletion and direct user memberships. Requires target support. |
| Sync Groups Filter | Empty | Comma-separated names, case-insensitive; empty means all groups. Validated on save. Independent from Filter Group. |
| Development: Loopback HTTP | `false` | Allow HTTP only on localhost/127.0.0.1/::1 for isolated tests. Production requires HTTPS with valid certificates. |

Saving Filter Group also saves its stable Keycloak ID. A rename keeps the scope; deleting/recreating a same-name group does not rebind it. To explicitly replace a same-name selection, disable the target first, clear/save the filter, select/save the intended group, then re-enable it. Do not leave an enabled target with a temporarily empty filter: that means all users. Child-group membership is not automatically membership in the parent scope.

Generic targets must implement filtered GETs, GET by ID, POST returning `201` and a resource with `id`, and PATCH for updates. DELETE is required for hard deletion and Groups deletion. The plugin does not substitute PUT, Bulk or vendor-specific APIs for missing capabilities. Schema discovery checks mapped attribute mutability, not every service capability. Check `/ServiceProviderConfig`, `/ResourceTypes` and provider documentation before enabling optional features.

Mapped profile fields are userName, given/family name, active and optional work email. Unset optional source fields are omitted; they do not request clearing existing remote values. Common externalId is assigned from the Keycloak ID, including when it is omitted from the resource schema's attribute list.

## Events, Sync And Retries

- Successful REGISTER, UPDATE_PROFILE, UPDATE_EMAIL, DELETE_ACCOUNT and admin user create/update/delete events queue user changes. Group/membership admin events queue scope/group changes.
- Passwords, credentials, login events and arbitrary custom attributes are **not synchronized**. The custom userName attribute is the only custom mapping.
- The Keycloak source transaction records intent; a managed worker dispatches after commit and reads fresh state. Rollback dispatches nothing.
- **Synchronize all users** seeds existing users and selected groups, including empty groups, and revisits registered/deleted resources. **Synchronize changed users** reconciles current scope, registered resources and pending work; it is not a timestamp-based LDAP delta query.
- Write/enumeration failures remain pending. HTTP 403/429/503, ambiguous matches, malformed responses and missing capabilities are not successful absence. Retry-After applies to the whole target, including new events.
- Sync counts describe completed resource jobs, not individual membership PATCHes. Pending jobs count as failed. Concurrent work, backoff and bounded batches can require a later sync.

Background retries are **opt-in and disabled by default**. Source events dispatch immediately after commit. To retry pending work automatically, including after restart:

```bash
kc.sh start \
  --spi-events-listener--keycloak-scim-outbound--background-retries=true \
  --spi-events-listener--keycloak-scim-outbound--background-interval-seconds=60
```

Interval: 10..3600 seconds. Without this option, trigger manual sync (or another source event) to drain pending work. This timer does not poll LDAP or perform full source sync. Configure LDAP's own schedule separately.

Use `background-retries`, not the older draft name `background-enabled`: Keycloak classifies SPI options ending in `-enabled` as build-time settings and can reject them on optimized startup.

Remote calls cannot be atomic with the source transaction. If a provider accepts a POST but loses its response, the plugin journals the attempt and intended name, reconciles by identity and **does not blindly repeat an uncertain create**. The saved name allows recovery even if the source name changes before the retry. If the resource cannot be found, `create_outcome_unknown` remains pending for operator investigation. See [recovery](docs/architecture.md#uncertain-creates). There is no exactly-once delivery guarantee.

## Passbolt

Select **passbolt** and copy the exact endpoint from Passbolt's SCIM settings, typically `https://passbolt.example/scim/v2/<settings_id>`. The settings ID is part of the URL. SCIM must be available/enabled in your edition and installation.

This profile uses userName lookup and durable remote IDs, does not use the unsupported externalId filter, disables schema discovery for updates, and rejects Sync Groups. Creation requires an email. Passbolt account email is immutable: changing Keycloak email with the email userName strategy can update the SCIM userName alias, but **does not change the existing Passbolt account email**. Update Work Email is ignored in this profile.

Passbolt can restrict administrator suspension/deletion or other operations. HTTP 403 stays pending; the plugin cannot bypass that policy. Deactivation/deletion cannot guarantee revocation of downloaded secrets or offline access. No automatic delayed deletion is implemented. Test your actual release/settings before production.

References: [SCIM setup](https://www.passbolt.com/docs/admin/user-provisioning/scim/), [identity providers](https://www.passbolt.com/docs/admin/user-provisioning/scim/identity-providers/), [troubleshooting](https://www.passbolt.com/docs/admin/user-provisioning/scim/troubleshooting/).

## Groups

Groups are optional and represented as flat SCIM groups. Keycloak subgroups can be provisioned separately; nested SCIM Group members and hierarchy are not synchronized. Target permissions are not granted automatically.

SCIM displayName is not unique. Same-name groups with different externalIds are separate resources; lookup prioritizes the matching source ID and never adopts a foreign-owned peer. Ambiguous legacy groups without externalId stay pending. A target that requires unique group names may reject such creation; the plugin does not invent alternate names.

Only enabled, in-scope users are included. Missing required user bindings defer reconciliation rather than applying an incomplete member list. Full sync seeds existing/empty groups. Rename/deletion uses durable IDs, independent of deleted GroupModels.

Membership operations are incremental: only additions managed by this plugin are tracked and removed when no longer desired. Ownership intent is journaled before PATCH so a restart cannot lose a successful addition. Unrelated target members are preserved and preexisting untracked memberships are **not silently adopted**. Review old installations' memberships separately: prior code did not persist ownership, so it cannot safely be reconstructed. Disabling Sync Groups freezes changes without deleting remote groups. Removing a previously managed group from Sync Groups Filter deletes that managed remote group when reconciled.

Group reconciliation requires a complete, readable members list. Attributes marked returned=never or writeOnly are not usable for membership verification. Vendor-specific pagination of a single resource's members is not implemented. Generic reads explicitly request mapped attributes, including returned=request fields; the Passbolt profile omits this projection for compatibility.

## Optional LDAP / Active Directory Integration

Keycloak remains responsible for LDAP connectivity, authentication, imports, group mapping and sync scheduling. SCIM is outbound HTTP; the optional mapper bridges LDAP-driven changes into that flow. No LDAP server is required for normal Keycloak users/groups.

Add **ldap-sync-notifier** under **User Federation > your LDAP provider > Mappers** when directory changes do not emit normal admin events. Keep the built-in group mapper configured to expose relevant memberships. The notifier records refresh intents without writing custom attributes to LDAP users or reading unfinished mappings. The worker reads profile/membership after commit instead of relying on visual mapper-list order. With Sync Groups enabled, committed imports queue another group revisit.

Manual/scheduled Keycloak LDAP sync and observed user imports can trigger SCIM work. The retry timer does not discover new directory changes. Only state Keycloak exposes can be mirrored: an import-once group mapper or an LDAP sync that leaves missing users locally cannot supply later changes automatically. Validate mapper mode, caching, read-only behavior and directory deletion policy in staging. Observed profile imports also refresh mapped fields, subject to target mutability.

Keycloak's storage-unavailable delegates and disabled/missing federation providers leave affected work pending; temporary directory failure is not an authoritative user disable/delete. Former tracked members are revalidated before pruning, even if an outage omits them from the current list. A locally retained import that fails validation is not treated as a confirmed deletion. These checks cannot detect an upstream provider that silently returns incomplete yet apparently healthy data; validate actual LDAP modes/cache/failure behavior before deployment.

## Upgrading From Earlier Releases

**From 1.0.0-SNAPSHOT:** inventory remote IDs and verify account ownership before adopting by name. Keep the original username strategy until bindings are established. Never enable adoption to resolve an unexpected deletion. A name match alone cannot authorize a removal, even with adoption enabled. Investigate `unverified_deprovision_identity` and review orphaned accounts manually.

**From 1.2.x:** check that remote externalIds match their Keycloak sources. Do not assume existing group memberships were managed by the plugin. After upgrading, verify first sync against an inventory of users, groups and members before enabling scheduled syncs.

These steps apply to both the original 1.0.0-SNAPSHOT and 1.2.x releases. The inspected original JAR creates users without externalId and has no durable registry, Groups support or LDAP notifier. Its existing remote accounts therefore need an ownership review and explicit legacy adoption; installing the new JAR alone does not establish those bindings. Rehearse this transition before enabling automatic retries or running full sync in production.

1. Back up and rehearse migration. Stop old nodes before installing on all nodes; mixed old/new dispatch implementations are unsupported.
2. Review and save **every target** with the correct profile. Old configuration defaults to generic; Passbolt must explicitly select passbolt. Migrate production HTTP endpoints to HTTPS.
3. Re-save Filter Group to bind its ID; ambiguous names need exact paths. Until saved, legacy configurations use name resolution. Verify the selected group before full sync.
4. Opt into legacy adoption only after ownership/uniqueness review. Full sync while local users still exist establishes durable bindings and backfills externalId where supported. Turn adoption off afterward. Matching externalIds do not need adoption. With adoption disabled, legacy accounts stay pending rather than being silently claimed or duplicated.
5. Review preexisting group members, immutable fields and optional email behavior. A nominal `200` alone is no longer considered proof of an applied write.
6. Configure retries or manual operations, then validate create/update/disable/scope-exit/delete/restart against the real service.

Invalid target configuration is logged by component ID and skipped during event processing. Correct it and run a full sync to catch up. For rollback, stop all nodes, restore the matching pre-upgrade database backup, server configuration and old provider, rebuild and restart. Reconcile any remote changes separately: restoring Keycloak does not undo SCIM writes.

Keep a target's identity/endpoint stable. Changed endpoints have separate bindings and never receive old remote IDs. Prefer a new target for migration with explicit old-service cleanup. Deleting a component cascades its local registry/queue but **does not deprovision remote accounts**. Realm JSON exports do not carry these tables: use database backup/restore for state-preserving recovery. Strict legacy LDAP marker parsing remains migration-only; new code does not write these attributes or guess malformed values.

## Logging And Verification

Logs use `es.diegosr.keycloak_scim_outbound` and controlled reasons with target IDs/resource types. Tokens, profile payloads and remote error bodies are not logged. Avoid production HTTP wire logging.

```bash
mvn clean package
```

Optional isolated Docker integration from PowerShell:

```powershell
pwsh -NoProfile -File src/test/integration/verify-keycloak.ps1
```

It runs disposable Keycloak/PostgreSQL/mock-SCIM containers with generated credentials and cleanup. Generic/Passbolt endpoints are synthetic, **not a live Passbolt server**. See the [verification record](docs/verification.md) for remaining deployment gates.

To additionally build and test a real OpenLDAP fixture:

```powershell
pwsh -NoProfile -File src/test/integration/verify-keycloak.ps1 -WithLdap
```

This exercises read-only imported users, profile updates, LDAP-driven group scope/memberships and combined directory/SCIM outage recovery. The LDAP fixture is optional, has no published port and uses generated credentials. Its plaintext LDAP connection is confined to the disposable test network; it is not a production TLS example. These tests do not validate every LDAP/AD mapper/cache mode. Both commands remove their test containers, data and generated credentials after completion; cached images remain available for later runs.

For a separate upgrade rehearsal, supply a trusted JAR built from 1.2.0 (baseline commit `6514623`). This launches both providers sequentially against the same disposable database; never point the fixture at production. Use `-Subnet` with an unused private CIDR if Docker has exhausted its automatic pool.

```powershell
pwsh -NoProfile -File src/test/integration/verify-keycloak.ps1 -SkipBuild -UpgradeFromJar /path/to/keycloak-scim-outbound-1.2.0.jar -Subnet 10.245.95.16/28
```

Protocol references: [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643), [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644), [RFC 9865](https://www.rfc-editor.org/rfc/rfc9865.html).

## License And Author

Distributed under [LICENSE](LICENSE). Maintained by **Termindiego25**, [www.diegosr.es](https://www.diegosr.es).
