# Verification: 2.0.0

Local validation on 2026-12-26. Provider sources: `bad6b8b`. This is a branch build, not a published release or a production deployment.

## Artifact

- Clean build: Maven 3.9.11, JDK 21.0.8, `mvn -B clean verify`. 177 tests passed with no skips, errors or failures.
- `keycloak-scim-outbound-2.0.0.jar` SHA-256: `373c59f0144901693b896595ae0a374f2d0222645e604a8330cb6ec5638aca66`. This identifies the tested file, not every future rebuild.
- Manifest: provider 2.0.0, SCIM 2.0, Keycloak 26.8.4, Java class target 17. The archive includes the four service registrations and Liquibase migration, not the server libraries or test classes.
- Keycloak dependency management supplies shared libraries. Maven Central review: Keycloak 26.8.4, H2 2.6.260, Mockito 5.25.0, JUnit 6.1.3, Surefire 3.7.0. H2, Mockito and JUnit are test dependencies. See [Keycloak release notes](https://github.com/keycloak/keycloak/releases/tag/26.8.4).

## Test environments

Docker on x86-64, disposable local credentials, networks, database and synthetic SCIM services. See [instructions](../README.md) to repeat the integration checks.

| Image | Manifest digest | High / critical findings |
| --- | --- | --- |
| quay.io/keycloak/keycloak:26.8.4 | `sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` | 15 / 1 |
| postgres:18.7-trixie | `sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579` | 39 / 6 |
| node:26.15.1-alpine3.25 | `sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33` | 23 / 0 |

These are Docker Scout SARIF rule counts for high and critical advisories on these specific images, not findings in the plugin JAR or a determination of exploitability. Keycloak findings are RPMs (acl, attr, glibc, pcre2, sqlite and zlib), including critical SQLite CVE-2026-51302. Scout reported no fixed versions for those RPMs. PostgreSQL findings include Go and Debian packages. Node findings concern npm's tar and promzard. Node and the local OpenLDAP 2.6.15 fixture on Alpine 3.25 are test tools, not shipped with the provider. No separate scan of the LDAP fixture is claimed. Reassess the actual runtime images and vendor advisories before deployment.

## Verification scope

- Upgrade: built `1.2.0` from `6514623` (27 tests), provisioned a user, stopped the old provider, started 2.0.0 on the same Keycloak 26.8.4/PostgreSQL database, re-saved the legacy target and performed a full sync. The original component, source and remote IDs survived, no second POST was issued, and the subsequent deactivation succeeded. This tests a plugin upgrade, not a simultaneous Keycloak database version upgrade.
- Regression coverage: name-only deprovisioning with adoption enabled, blocked group deletion, invalid destination isolation, LDAP scheduling, rejected writes and resumable 101-member batches.
- Local integration covers optimized start/restart, interrupted POST recovery, user renames, scope changes, direct memberships, same-name groups, adoption, removal and LDAP/SCIM outages. The generic and Passbolt profiles use a synthetic server.

## Deployment checks still required

1. Rehearse database and configuration backup/restore with the installed provider, including remote membership inventory. The original 1.0.0-SNAPSHOT was inspected previously, not upgraded in this run.
2. Verify actual Passbolt edition, endpoint, permissions, administrator restrictions, TLS and email semantics. No real Passbolt test was run.
3. Validate production LDAP/AD mapper modes, directory availability, cache, load, cluster failover and long-running imports. The grace interval reduces races but cannot guarantee that every import has finished.
4. Verify the deployed architecture, JVM, database and image advisories. Private Keycloak SPIs require retesting on upgrades.

Historical evidence: [previous validation](verification-2026-10-21.md) and [original JAR and dependency review](dependency-review-2026-10-21.md).
