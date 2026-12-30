# Store conformance tests

Use the kit to run Revetsec’s JUnit contract tests against a store that your application supplies. Use Java 17+ and the same core and kit version on the test classpath or module path. The kit constructs the transactions a running engine would pass to a store.

If you are building from source, install the matching core and kit from the core repository root:

```sh
mvn -Dmaven.javadoc.skip=true -Dmaven.test.skip=true install
mvn -f store-conformance/pom.xml install
```

Add the kit and its matching JUnit Jupiter 6.1.3 engine to your test dependencies. If your build manages JUnit versions centrally, align them with `org.junit:junit-bom:6.1.3`. The packaged consumer uses Maven Surefire 3.7.0.

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec-store-conformance</artifactId>
  <version>1.3.0</version>
  <scope>test</scope>
</dependency>
<dependency>
  <groupId>org.junit.jupiter</groupId>
  <artifactId>junit-jupiter-engine</artifactId>
  <version>6.1.3</version>
  <scope>test</scope>
</dependency>
```

Subclass the suite for your store in a test class ending in `Tests`. The kit supplies the assertions and concurrent calls. Your class supplies a fresh empty test store for each call. Keep storage, quotas, recovery generations and clocks isolated from any live service.

Fixture overrides take `@NonNull Integer` for entry limits and `@NonNull Boolean` for authority health.

| Suite | Fixture hooks | Checks |
| --- | --- | --- |
| [WebAuthnStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/WebAuthnStoreConformanceTests.java) | Create a store in `NAMESPACE` for `RP_ID`, vary capacity, advance authority time past a deadline | Concurrent inserts and same-version replacements, expiring ceremony replacement versus deletion, read-only predicates, expiry, capacity and barrier receipts |
| [TotpStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/TotpStoreConformanceTests.java) | Create a store in `NAMESPACE` at `FIRST_EPOCH`, vary capacity, provision `SECOND_EPOCH` | Exact stored versions and sealed bytes, concurrent inserts and same-version replacements, epoch fencing, capacity, atomic conflicts and barrier receipts |
| [OAuthStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/OAuthStoreConformanceTests.java) | Start at `NOW` in `NAMESPACE`, vary capacity, control authority health and time, rotate clock and recovery generations | Atomic multi-record puts and removals, receipt times at inclusive and exclusive bounds, concurrent writers, capacity and emergency fencing |
| [PendingAuthorizationStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/PendingAuthorizationStoreConformanceTests.java) | Create an empty store with a specified capacity, read its clock and advance it to an exact expiry | Browser and state isolation, duplicate saves, exact expiry, capacity refusal without eviction, and single use under concurrent callbacks |

For WebAuthn and TOTP, choose the base suite for the portable transaction checks in the table. To exercise clock health and recovery fencing as well, extend [WebAuthnControlledStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/WebAuthnControlledStoreConformanceTests.java) or [TotpControlledStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/TotpControlledStoreConformanceTests.java). Each controlled suite inherits all base checks and requires four fixture controls. Set the authority to an exact UTC instant, toggle its UTC availability, and rotate one generation at a time while preserving the records and the other generation. For TOTP, keep the address epoch fixed during the generation checks. Connect the hooks to the authority the backend actually observes.

The controlled checks exercise both edges of a time window, reads and timed writes during an outage, and writes prepared before a generation change. Report which suite passed. Durable stores also need backend-specific tests for restart, restore, acknowledgement loss, and contention across independent database connections.

To try the compiled consumers against the installed kit, run `mvn -f store-conformance/consumer/pom.xml clean test`. The [passkey consumer](consumer/src/test/java/example/stores/PasskeyStoreTests.java) uses the in-memory WebAuthn store. The issuer consumer uses a test-only controllable backend.

For a named test module, declare `requires com.revetsec.conformance.store;` and open the package containing your concrete test classes to JUnit. For example, the [consumer module](consumer/src/module-test/java/module-info.java) declares `opens example.stores to org.junit.platform.commons;` so Jupiter can instantiate its package-private fixtures. Run the same consumer suites on the module path with the CI command below.

```sh
sh store-conformance/consumer/test-module-path.sh
```

## Test delegated renewal and proof replay

Extend `DelegatedRefreshStoreConformanceTests` or `DpopReplayCacheConformanceTests` with independent views of the same isolated backend. For a fixture that controls time and faults, use the corresponding `DelegatedRefreshControlledStoreConformanceTests` or `DpopControlledReplayCacheConformanceTests`. The controlled hooks belong in tests. Never expose a reset or fault switch through the application store.

See [the memory and file pilots](../examples/delegated-refresh/README.md). Test the actual account transaction and closure queue in addition to the portable contract. A restart must preserve live proof reservations until their retention deadline.

## Run the PostgreSQL store suites

The PostgreSQL consumers run the [controlled WebAuthn contracts](consumer/src/postgresql/java/example/pending/PostgresqlWebAuthnContractTests.java) and [pending authorization contracts](consumer/src/postgresql/java/example/pending/PostgresqlPendingContractTests.java) against the example stores on a disposable primary. Each test creates its own schema and removes it on completion. The database role needs permission to create schemas. Set the JDBC URL, username and password for your test database in the environment:

```sh
export REVETSEC_STORE_TEST_DB_URL=jdbc:postgresql://127.0.0.1:5432/storekit_test
export REVETSEC_STORE_TEST_DB_USER=storekit_user
# Set REVETSEC_STORE_TEST_DB_PASSWORD to the test role's password.
mvn -f store-conformance/consumer/pom.xml -Ppostgresql clean test
```

The PostgreSQL fixtures advance each store’s test clock to check exact expiry boundaries. The WebAuthn fixture also changes UTC availability and rotates the persisted clock and recovery generations in separate tests. The pending store suite checks that concurrent saves of the same key preserve the winning record.

For the two-process restore exercise, run [the existing WebAuthn PostgreSQL fixture](../examples/postgresql-pending-store/README.md#optional-authoritative-webauthn-store) against the same core JAR. It lets two JVMs compete for one write, waits for a live permit before restore, restores consumed ceremony data and checks that an independent recovery marker keeps the restored state closed. That exercise uses one primary and a local recovery marker. Cross-host failover, power-loss durability and independent UTC require deployment-specific testing.

## Prepare a kit release

The kit shares the core release tag and version. Set the literal release version in the kit and consumer POMs and the dependency example above. Set the kit’s SCM tag to the matching core tag. Build and install the matching core first, then install the kit and run the packaged consumer tests, including the PostgreSQL profile.

Set `JAVA_HOME` to Corretto 17 and `REVETSEC_JAVADOC_HOME` to the Corretto 26 JDK used by CI. From the core repository root, check the unsigned release build.

```sh
mvn -f store-conformance/pom.xml -Prelease -Dgpg.skip=true clean verify
```

This produces the main, sources and Javadoc JARs and the CycloneDX SBOM. The kit’s compile dependency graph includes Revetsec core and JUnit Jupiter API. Both stay on the downstream test classpath when the kit has test scope.

The project owner includes both signed kits in the same local ZIP as core. Follow the [release runbook](../RELEASING.md) to prepare, verify and publish one deployment.

The consumer runs both replay suites against a test file on the class path and module path. One test starts a separate writer JVM and reads its live mark after exit. The test uses a single writer and a controlled clock. It gives no evidence about simultaneous processes, power loss or production database behavior.

For the controlled delegated suite expose `cleanupStore()` over the same isolated backend. Exercise family creation, monotonic revisions, expiry, account suspension, concurrent admissions, receipt loss and exclusive cleanup claims. Both consumer launch modes run the delegated contracts against the memory and file pilots. The [pilot tests](../examples/delegated-refresh) include deliberately faulty stores. The kit checks individual predicates. It cannot establish that every check and the write happen atomically. Exercise that guarantee with concurrency tests against your actual backend.
