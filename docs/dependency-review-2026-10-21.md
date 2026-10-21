# Dependency And Compatibility Review

Date: 2026-10-21. Branch: `termindiego25`. Development snapshot for branch testing; no stable release or production deployment.

## Repository And Artifact Identity

At review time, GitHub `origin/master` is `6514623fa4a143dcdf8d9b8af9e7bf581c7b3fc2`, with project version 1.2.0 and Keycloak dependencies 26.3.5. The hardening branch termindiego25 is 1.3.0-SNAPSHOT. Its dependencies and validation harness have now been updated; publishing that development branch does not update master or any installed provider.

The owner supplied a temporary copy of the installed provider. Embedded Maven metadata confirms 1.0.0-SNAPSHOT, compiled against Keycloak 26.3.5 with Java release 17. SHA-256: `b0df1458da5587c431bb06c6229e8d8134c6e1340eca7d24f7510b2a1f0d47cf`. This is artifact inspection, not a connection to the running production server. The requested temporary copy was removed after inspection.

The original archive contains only plugin classes/resources, with no embedded old Keycloak or Jackson libraries. Bytecode inspection shows username lookup, creation without externalId, inline event-driven HTTP and no Groups, LDAP notifier or durable registry. Compiling against 26.3.5 is not itself proof of a binary failure on 26.8.1; independently targeting Java 17 is also valid on Java 21. However, the original implementation does not have the subsequent identity, parsing, transaction and recovery protections.

New builds include Implementation-Version, Keycloak-Version and Scim-Protocol-Version in META-INF/MANIFEST.MF, in addition to Maven metadata. SCIM 2.0, project 1.3.0-SNAPSHOT and Keycloak 26.8.1 are three different version identifiers.

The original users lack externalId. The new default intentionally refuses name-only legacy adoption. Before a full production sync, review ownership/unique names and explicitly enable adoption to establish durable remote bindings and backfill externalId where supported, then disable adoption again. The suite tests those adoption semantics, but a live original-JAR-to-new-JAR upgrade with the production database/provider has not been performed. See the README upgrade procedure.

## Versions

Stable release metadata was checked in the publishers' repositories on the review date. Milestones, release candidates and Maven 4 beta plugins were not selected.

| Component | Before | Current choice | Scope |
| --- | --- | --- | --- |
| Keycloak server APIs | 26.3.5 | 26.8.1 | Provided; same version as tested server |
| Jackson databind/core | 2.18.2 / transitive mix | 2.21.7 | Provided; Keycloak-managed, annotations 2.21 |
| Hibernate ORM | Keycloak 26.3.5-managed | 7.4.9.Final | Provided; Keycloak-managed |
| Liquibase | Keycloak 26.3.5-managed | 4.33.0 | Provided; Keycloak-managed |
| H2 | 2.3.232 | 2.5.252 | Tests only, not the server's H2 override |
| JUnit Jupiter | 5.11.0 | 6.1.3 | Tests only |
| Mockito | 5.12.0 | 5.24.0 | Tests only; explicit Java agent |
| Maven compiler | 3.14.1 | 3.16.0 | Build plugin |
| Maven Surefire | 3.3.1 | 3.6.0 | Build plugin |
| Maven clean/resources/JAR/dependency | Implicit / shade 3.6.1 | 3.5.0 / 3.5.0 / 3.5.1 / 3.11.0 | Pinned stable build plugins |
| Maven validation toolchain | Host 3.9.11 | 3.10.0 | Disposable build container |
| Build JDK | Host Oracle 21.0.8 | Temurin 25.0.4.1 also tested | No global JDK replacement |
| PostgreSQL integration fixture | 17.11 bookworm | 18.6 trixie | Test service only |
| Node SCIM fixture | 22.23.2 alpine3.23 | 26.12.1 alpine3.24 | Test service only; Node Current, not LTS |
| OpenLDAP integration fixture | None (callback/unit models only) | 2.6.15-r0 on Alpine 3.24 | Optional disposable real directory |

The redundant shade step was removed: every runtime library comes from Keycloak. Its parent dependency-management POM aligns Jackson and other shared libraries; independently selecting the globally newest major release could break the single shared class loader. No server dependency or test library should be embedded in the plugin JAR.

Maven 3.10.0/JDK 25 tests run with `maven:3.10.0-eclipse-temurin-25-alpine`. The ordinary host toolchain was also exercised; the host's installed Java/Maven/Windows/Docker versions were not globally upgraded. The official Keycloak container controls its own JVM/base OS, independently of the host build JDK. A Java 17 class-file target is intentional and is not itself a Java 21 runtime mismatch.

## Compatibility Fixes Found During Review

1. **Optimized startup configuration:** the draft background-enabled option is classified by Keycloak as a build-time SPI option. Passing it only at optimized startup produced exit code 2. The replacement background-retries option is not reserved. The harness now uses an explicit Keycloak build followed by start --optimized, instead of relying on start-dev reaugmentation.
2. **Directory outage semantics:** Keycloak may return StorageUnavailableUserModelDelegate with enabled=false, or null validation for a retained import. Neither proves a genuine user disable/delete. Affected jobs now stay pending; omitted former group members are revalidated before pruning. Disabled/missing federation components also defer processing. Normal local users, ordinary read-only users and authoritative deletion keep their existing behavior.
3. **Artifact identification:** the harness checks the JAR's declared project/Keycloak versions before starting the server. This prevents testing a renamed or stale build by filename alone.
4. **Test lifecycle:** Mockito uses an explicit test agent compatible with modern JDKs. PostgreSQL data is ephemeral and test cleanup also removes container-owned anonymous volumes. Startup checks fail promptly if the server exits.

## SCIM Scope

The base specifications remain RFC 7643 and RFC 7644, updated by RFC 9865 (cursor pagination) and RFC 9967 (SCIM Security Event Tokens). Cursor lookup is implemented. The optional SET profile is not implemented and is not needed to turn this outbound provisioning client into a SCIM server.

Existing regressions cover escaped literals, strict parsing, ownership, pagination, PATCH mutability, active/deletion verification, durable identity and uncertain-create recovery. This review does not establish universal SCIM certification. Optional Bulk, nested target groups, password sync, arbitrary extensions and vendor-specific member pagination remain outside the documented contract. Username preparation/uniqueness enforcement belongs to the service provider under RFC 7644 section 5; provider-specific canonicalization still needs interoperability testing.

Current Passbolt documentation still describes Users provisioning, immutable account email and administrator restrictions. The Passbolt profile retains name lookup, immutable-email behavior and Groups disabled. There was no live Passbolt instance in this review.

Additional local integration now includes a real OpenLDAP 2.6.15 directory: Keycloak imports users with READ_ONLY edit mode and NO_CACHE, maps groupOfNames memberships with its built-in READ_ONLY group mapper, and uses the optional notifier. Profile/group changes and combined SCIM/directory outage recovery pass. This is not validation of Active Directory, non-imported users, every cache mode or the production directory; see verification.md for exact scope and reproduction.

## Security Scan Boundary

Official upstream images were scanned with Docker Scout, filtering critical/high findings. These are raw image advisories, not demonstrated exploits in this plugin. The provider is a JAR, not an operating-system distribution; Node/PostgreSQL images here are disposable test infrastructure and are not shipped inside it.

The current image findings and final validation results are recorded in verification.md. Using a latest tag does not mean zero CVEs. Vendor backports, affected code paths, VEX and fix availability require triage; do not silently suppress findings or rebase Keycloak's shared libraries just to produce a zero counter. For example, Scout reports glibc CVE-2026-0861 as HIGH while Red Hat's own assessment rates its practical impact Low and notes that no vulnerable application is known. Neither statement alone proves this deployment safe.

Before production, confirm that the running deployment matches the inspected artifact/image digest, rehearse the database upgrade/rollback, validate real LDAP/AD and Passbolt configuration, review image advisories and test cluster failover where applicable. No claim of 100% future Keycloak compatibility or legal certification follows from a clean build. JPA, LDAP mapper and other internal/private SPIs remain subject to upstream change.

## Primary Sources

- [Keycloak current downloads](https://www.keycloak.org/downloads)
- [Keycloak 26.8.1 source and dependency management](https://github.com/keycloak/keycloak/tree/26.8.1)
- [Keycloak supported configurations](https://www.keycloak.org/server/supported-configurations)
- [Keycloak upgrading guide](https://www.keycloak.org/docs/latest/upgrading/index.html)
- [Provider configuration and shared class loader](https://www.keycloak.org/server/configuration-provider)
- [Custom JPA SPI warning](https://www.keycloak.org/docs/latest/server_development/index.html#_add_custom_jpa_entities)
- [Maven Central published metadata](https://repo.maven.apache.org/maven2/)
- [Node release index](https://nodejs.org/dist/index.json)
- [PostgreSQL stable releases](https://www.postgresql.org/docs/release/)
- [SCIM core schema](https://datatracker.ietf.org/doc/rfc7643/), [protocol](https://datatracker.ietf.org/doc/rfc7644/), [cursor pagination](https://www.rfc-editor.org/rfc/rfc9865.html), [SET profile](https://www.rfc-editor.org/rfc/rfc9967.html)
- [Passbolt SCIM requirements](https://www.passbolt.com/docs/admin/user-provisioning/scim/identity-providers/)
- [Red Hat assessment of CVE-2026-0861](https://access.redhat.com/security/cve/CVE-2026-0861)
