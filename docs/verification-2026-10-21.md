# Historical verification: 1.3.0-SNAPSHOT

For version 2.0.0 see the [current verification record](verification.md).

Development branch: `termindiego25`. Version: `1.3.0-SNAPSHOT`. Date: 2026-10-21. Development snapshot for branch testing, not a stable release. This supersedes the 2026-10-01 local validation baseline (159 tests, Keycloak 26.3.5).

## Final Results

- Clean Maven package: 168 tests, zero failures/errors/skips, using Maven 3.10.0 and Temurin 25.0.4.1 in a disposable build container.
- Repeated Maven package on host Maven 3.9.11/Oracle JDK 21.0.8: 168 tests, zero failures/errors/skips. This produced the latest local archive identified below; no production Java classes changed in the additional integration work.
- Disposable Keycloak 26.8.1/PostgreSQL 18.6 integration: PASS, including explicit optimized build/start and restart against the final packaged artifact.
- Additional real OpenLDAP 2.6.15 integration: PASS for READ_ONLY imported users, profile/group changes and combined SCIM/directory outage recovery.
- Packaged JAR: plugin classes and SPI/migration resources only; no test harness, test classes, credentials or bundled runtime dependencies.
- Whitespace checks: passed. Temporary integration containers, network and generated credential files: removed.
- Source baseline: `6514623fa4a143dcdf8d9b8af9e7bf581c7b3fc2`. Development changes belong to termindiego25 only, not a merge into master.

Verified local artifact: `target/keycloak-scim-outbound-1.3.0-SNAPSHOT.jar`.
SHA-256: `c21d7151c8a6f3541aa9db67d0c3633e9ef888ea98b67dc5b8c22991d1c2a237`.
Rebuilding may change this archive hash; the record identifies this exact local build, not a published release.

The earlier JDK 25 clean-build archive had SHA-256 `1e48921aee75f951883e8dc681fa90a42b2b25c72def2ab8c412dd2c91e9e279` and also passed the baseline integration. The latest JDK 21 package was exercised again with and without the optional directory fixture.

The manifest identifies Implementation-Version 1.3.0-SNAPSHOT, Keycloak-Version 26.8.1 and Scim-Protocol-Version 2.0. Java release 17 is the class-file target, not the installed server JVM. The provided copy of the original installed 1.0.0-SNAPSHOT JAR was inspected separately: embedded metadata confirms Keycloak 26.3.5/Java 17, and its SHA-256 is `b0df1458da5587c431bb06c6229e8d8134c6e1340eca7d24f7510b2a1f0d47cf`. It contains no bundled Keycloak libraries, LDAP notifier, Groups or durable registry. The temporary copy was removed as requested; production was not accessed or changed.

## Audit Fixes

| Finding | Implemented correction |
| --- | --- |
| Failed lookup treated as successful absence | Typed outcomes, retained pending intent, verified writes/deprovisioning. |
| Deleted source loses remote identity | Durable endpoint-specific registry and transactional outbox independent of source models. |
| Name fallback adopts another identity | ExternalId ownership checks, opt-in legacy adoption, ID-based updates. |
| Partial/ambiguous paginated lookup | Complete bounded index/cursor traversal and local matching; owned same-name Groups are distinct. |
| Filter/PATCH literal injection | Structured JSON and separate filter/URL/outer-JSON escaping. |
| Incorrect profile/email/mutability behavior | Schema-aware mapping, parent/subattribute checks, userName diffs, separate active writes and Passbolt policy. |
| Unprotected transport/source transaction side effects | HTTPS default, no redirects, after-commit dispatch and pre-write durable checkpoints. |
| Timer/LDAP/parser/logging issues | Opt-in retries, target leases/backoff, deferred read-only LDAP observation, strict legacy parsing and minimized logs. |
| Keycloak optimized-start option classification | Runtime retry flag is background-retries; no reserved -enabled suffix. Verified with build and start --optimized. |
| Directory outage misread as disable/delete | Guard unavailable delegates and federation components, retain failed imported-user validation and revalidate omitted former members before pruning. |
| Shared-library version drift | Import Keycloak dependency management, keep server libraries provided, remove redundant shading and verify artifact manifest before integration. |

## Local Checks

The suite covers strict JSON/list parsing, escaped filters/PATCH paths, complete index/cursor lookup, ambiguity, foreign ownership, HTTPS/redirect policy, UTF-8/body limits, provider errors, Retry-After, schema mutability/readability, parent restrictions, requested attribute projection, email behavior, Passbolt-specific policy, verified deactivation/rename, uncertain POST recovery after source rename and durable bindings.

Database tests cover rollback, session restart, missing models, coalesced generations, endpoint isolation, leases/concurrent claims, backoff, ownership retention and pre-write journaling. Listener/LDAP tests cover transactional enqueueing, read-only delegates, no unfinished mapping reads, recursion suppression, optional background settings and strict legacy state. Obsolete inline/debounce tests are replaced by lifecycle regression tests.

Nine additional regressions cover nested/unavailable delegates, bounded cyclic delegates, ordinary disabled/read-only local users, missing/disabled federation components, imported federation links, no deactivation on unavailable users, no membership pruning on unavailable current/former members and failed validation of a locally retained import. These exercise source-availability semantics, not an actual LDAP server.

```bash
mvn clean package
```

## Disposable Integration

```powershell
pwsh -NoProfile -File src/test/integration/verify-keycloak.ps1
```

Runs the exact POM-version JAR on real Keycloak 26.8.1/PostgreSQL 18.6, an isolated network and synthetic SCIM endpoints. It validates the JAR manifest before starting containers, builds the provider into Keycloak and starts with --optimized. Generated credentials are mounted as files. The harness cleans its containers/network/test files and ephemeral database volumes and never uses production services. HTTP/relaxed hostname settings belong only to this isolated fixture, not the production deployment instructions.

The test admin client renews its token according to expires_in before further authenticated requests. An extended run initially exposed a fixture HTTP 401 caused by token expiry; renewal was fixed and the complete extended run passed afterward, without increasing Keycloak's token lifetime or disabling authentication.

Images pulled for the final run:

| Image | Repository digest |
| --- | --- |
| quay.io/keycloak/keycloak:26.8.1 | sha256:79c623a22abacf3fe6c00a5fb30f5b7843d717b234033b80995891c06116d244 |
| postgres:18.6-trixie | sha256:edb0c08dc33befd0262ab3b5cf1c4f3f8cfd8b09e88c05b45adee29d6761ddb6 |
| node:26.12.1-alpine3.24 | sha256:9bd229b644e391df00fb989efa732335aefc6170a05d8c163c5c8ca9870da401 |

The Keycloak image reports Red Hat OpenJDK 21.0.12.1+1-LTS and RHEL 9.8 (Plow). Maven validation additionally used maven:3.10.0-eclipse-temurin-25-alpine; host Java/Maven/Windows/Docker installations were not globally upgraded. Node is test-only Current, not the LTS line.

Verified flows:

- Startup Liquibase migration and first-use target-state insertion under optimized Keycloak. Retry configuration is passed at startup only, proving it is not rejected as a changed build-time option.
- Realm listener/admin events without representations.
- Passbolt-style create and bound userName rename without immutable-email overwrite or duplicates.
- A POST accepted remotely but answered with HTTP 503, followed by a source rename: the journaled original name recovers the resource without replaying creation.
- HTTP 503 on source deletion, retained intent, restart and later deactivate without UserModel.
- Filter Group entry/exit and stable scope after rename.
- Scope reentry reactivates the existing binding; deleting Filter Group deactivates former members, and reusing the originally configured group name cannot silently rebind scope.
- Full sync of an existing empty group, group rename retaining ID, owned-member removal and deleted empty group cleanup.
- Configurable hard user deletion.
- Widening a group-filtered target to all users also provisions preexisting users without target history.
- Refused legacy adoption does not create duplicates; explicitly reviewed adoption backfills identity while retaining the remote ID.
- Unrelated target-managed group members survive removal of the plugin-owned member.
- Same-name child groups under different parents retain separate remote IDs and ownership.
- Core schema definitions without a schemas tag or a repeated common externalId descriptor support creation, backfill and immutable member values.

The Passbolt fixture is a restricted Users-only contract model, not an actual Passbolt deployment. Synthetic compatibility tests are not live provider evidence.

## Additional Real LDAP Integration

```powershell
pwsh -NoProfile -File src/test/integration/verify-keycloak.ps1 -WithLdap
```

The script first runs the ordinary integration flows without an LDAP provider configured, then creates a separate test realm with real OpenLDAP. It builds src/test/integration/ldap/Dockerfile from Alpine 3.24 and installs openldap, openldap-back-mdb and openldap-clients; the tested packages were 2.6.15-r0. Local fixture image ID: `sha256:612d5b348f856d7ac797baa581e41aba326fefb6d487af829d63558d9cfef66b`. The image is test-only, not part of the plugin or a production directory recommendation. Package updates can change the image on later builds.

Configuration exercised: users under ou=people, entryUUID identities, importEnabled=true, editMode=READ_ONLY, cachePolicy=NO_CACHE, built-in group-ldap-mapper with groupOfNames/DN membership and READ_ONLY mode, and ldap-sync-notifier. The notifier is named to sort before the built-in group mapper, so the test does not rely on placing it last in the visual mapper list. Only one directory user belongs to the configured Filter Group; a second imported user remains outside scope.

Verified flows:

- Actual LDAP imports provision the in-scope SCIM user and its managed group membership, without provisioning the out-of-scope user.
- An LDAP givenName modification propagates while the user remains in scope.
- Changing only the LDAP group's member attribute deactivates/reactivates the user on scope exit/reentry, removes/restores the owned SCIM membership and retains remote user/group IDs.
- A real committed LDAP profile change during a simulated SCIM 503 remains pending.
- Stopping OpenLDAP and clearing Keycloak's user cache does not allow that pending work to deactivate users or prune group membership when SCIM becomes available again. The test waits for a retry of that specific unavailable user. Manual sync reports pending/failed work; no SCIM writes are made from unavailable source data.
- Restarting OpenLDAP and synchronizing again applies the pending profile change, preserving membership and the single bound remote user. Every pending intent for that target, including reconciliation/group work, must drain before the test passes.

The directory has no host-published port. Its admin password is generated per run, mounted as a file and passed to ldapmodify through -y, not a command-line password argument. Plain LDAP is used only on the isolated disposable Docker network. Containers, directory/database data and generated credentials are removed in the same cleanup boundary as the baseline suite; the small fixture image/build cache is retained. No production LDAP credentials or services are used.

This closes the former absence of a real-directory smoke test, not the production acceptance gate for Active Directory, non-imported federation, other group/cache modes, LDAP TLS/trust configuration or directory deletion policy.

During initial LDAP import, concurrent background group enumeration also attempted a local import and produced a transient Keycloak USER_ENTITY uniqueness conflict. The affected transaction rolled back, work remained pending and subsequent retries completed; the final run required zero pending intents. This is evidence of recovery in this small fixture, not a load/concurrent-import benchmark or a claim that no warning/error is ever logged. Connection exceptions during the deliberately stopped-directory phase are expected.

## Image Advisory Review

Docker Scout 1.26.0 scanned the public upstream images, filtering HIGH/CRITICAL findings. These are raw package advisory matches, not confirmed exploitable paths in this plugin. The images are not bundled in its JAR, and the tested Keycloak image is not necessarily the image deployed in TerminIAM.

| Image | Critical | High | Reported package scope |
| --- | --- | --- | --- |
| Keycloak | 1 | 11 | Six OS packages; no Java HIGH/CRITICAL findings in this filtered report |
| Node fixture | 0 | 5 | Four OS/npm packages; test infrastructure only |
| PostgreSQL fixture | 4 | 33 | libxml2, zlib and Go stdlib embedded in gosu; test infrastructure only |

Raw local reports are target/keycloak-cves.sarif.json, target/node-cves.sarif.json and target/postgres-cves.sarif.json. They are generated review outputs, excluded from the plugin and not a production scan. To refresh, pull the intended image and run:

```bash
docker scout cves --only-severity critical,high --format sarif --output target/keycloak-cves.sarif.json --exit-code local://quay.io/keycloak/keycloak:26.8.1
```

The scan's nonzero exit status denotes findings. Some fixture advisories list fixed package versions, while the Keycloak report lists no fixed version for its matches. This requires vendor/backport/VEX and reachability triage, not a blanket assertion that no patch exists or every match is exploitable. For example, [Red Hat rates CVE-2026-0861 Low](https://access.redhat.com/security/cve/CVE-2026-0861) despite Scout's HIGH label. Conversely, the critical CVE-2026-51302 match has not been dismissed or validated as applicable. No broad vulnerability-free claim is made; deployment acceptance remains open until relevant findings are assessed against the actual runtime image.

## Before Production

These are deployment acceptance gates, not unit-test claims:

1. Actual Passbolt release/edition/settings: admin restrictions, email behavior, TLS and permissions.
2. Actual LDAP/AD mapper mode, caching, TLS/trust and deletion policy. The optional real OpenLDAP suite validates READ_ONLY imports/NO_CACHE and group-only/profile changes, not Active Directory, non-imported users or every mapper/cache mode.
3. Database backup and migration from 1.0.0-SNAPSHOT/1.2.x, legacy adoption/member review, uncertain-create recovery and rollback. The original JAR creates accounts without externalId, so review and opt-in adoption are required to establish those bindings. Adoption behavior is tested, not a live original-JAR-to-new-JAR production upgrade. Other databases need their own migration validation.
4. Representative multi-node Keycloak failover and long-running directory/provider latency. Concurrent database claims are tested, but that is not a live cluster test.
5. Every other SCIM provider's capabilities, schema, filter/pagination and lifecycle. Unsupported capabilities fail closed; not every optional SCIM feature is implemented.
6. A supported, patched Keycloak/runtime deployment and triage of the image advisories above against the actual deployed image. Passing tests cannot prove the absence of all vulnerabilities or future compatibility with private SPIs.

The verification harness does not publish or deploy. Publication of termindiego25 is branch-only and does not imply a stable release, a merge into master or production acceptance. The deployment gates above still apply.
