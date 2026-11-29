# Store conformance tests

Use the kit to run Revetsec’s JUnit contract tests against a store that your application supplies. Use Java 17+ and the same core and kit version on the test classpath or module path. The kit constructs the transactions a running engine would pass to a store.

If you are building from source, install the matching core and kit from the core repository root:

```sh
mvn -Dmaven.javadoc.skip=true -Dmaven.test.skip=true install
mvn -f store-conformance/pom.xml install
```

Add the kit and its matching JUnit Jupiter 6.1.3 engine to your test dependencies. If your build manages JUnit versions centrally, align them with `org.junit:junit-bom:6.1.3`. The packaged consumer uses Maven Surefire 3.6.0.

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec-store-conformance</artifactId>
  <version>1.1.0-SNAPSHOT</version>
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

Fixture overrides take `@NonNull Integer` for entry limits and `@NonNull Boolean` for the issuer store's health flag. If your tests extend an earlier 1.1.0 snapshot that used `int` or `boolean` here, update the overrides and recompile.

| Suite | Fixture hooks | Checks |
| --- | --- | --- |
| [WebAuthnStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/WebAuthnStoreConformanceTests.java) | Create a store in `NAMESPACE` for `RP_ID`, vary capacity, advance authority time past a deadline | Concurrent inserts, conflicts on written and read-only keys, expiry, time floors, capacity and barrier receipts |
| [TotpStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/TotpStoreConformanceTests.java) | Create a store in `NAMESPACE` at `FIRST_EPOCH`, vary capacity, provision `SECOND_EPOCH` | Exact stored versions and sealed bytes, concurrent writes, epoch fencing, capacity, atomic conflicts and barrier receipts |
| [OAuthStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/OAuthStoreConformanceTests.java) | Start at `NOW` in `NAMESPACE`, vary capacity, control authority health and time, rotate clock and recovery generations | Atomic multi-record puts and removals, receipt times at inclusive and exclusive bounds, concurrent writers, capacity and emergency fencing |
| [PendingAuthorizationStoreConformanceTests](../src/test/java/com/revetsec/conformance/store/PendingAuthorizationStoreConformanceTests.java) | Create an empty store with a specified capacity, read its clock and advance it to an exact expiry | Browser and state isolation, duplicate saves, exact expiry, capacity refusal without eviction, and single use under concurrent callbacks |

To try the four compiled consumers against the installed kit, run `mvn -f store-conformance/consumer/pom.xml clean test`. The [passkey consumer](consumer/src/test/java/example/stores/PasskeyStoreTests.java) uses the in-memory WebAuthn store. The issuer consumer uses a test-only controllable backend.

For a named test module, declare `requires com.revetsec.conformance.store;` and open the package containing your concrete test classes to JUnit. For example, the [consumer module](consumer/src/module-test/java/module-info.java) declares `opens example.stores to org.junit.platform.commons;` so Jupiter can instantiate its package-private fixtures. Run the same four consumer suites on the module path with the CI command below.

```sh
sh store-conformance/consumer/test-module-path.sh
```

## Run the PostgreSQL store suites

The PostgreSQL consumers run the [WebAuthn contracts](consumer/src/postgresql/java/example/pending/PostgresqlWebAuthnContractTests.java) and [pending authorization contracts](consumer/src/postgresql/java/example/pending/PostgresqlPendingContractTests.java) against the example stores on a disposable primary. Each test creates its own schema and removes it on completion. The database role needs permission to create schemas. Set the JDBC URL, username and password for your test database in the environment:

```sh
export REVETSEC_STORE_TEST_DB_URL=jdbc:postgresql://127.0.0.1:5432/storekit_test
export REVETSEC_STORE_TEST_DB_USER=storekit_user
# Set REVETSEC_STORE_TEST_DB_PASSWORD to the test role's password.
mvn -f store-conformance/consumer/pom.xml -Ppostgresql clean test
```

This profile runs 41 tests across six consumer classes. The PostgreSQL suites run the WebAuthn and pending authorization recipes in fresh schemas. They advance each store’s test clock to check exact expiry boundaries. The pending store suite checks that concurrent saves of the same key preserve the winning record.

For the two-process restore exercise, run [the existing WebAuthn PostgreSQL fixture](../examples/postgresql-pending-store/README.md#optional-authoritative-webauthn-store) against the same core JAR. It lets two JVMs compete for one write, waits for a live permit before restore, restores consumed ceremony data and checks that an independent recovery marker keeps the restored state closed. That exercise uses one primary and a local recovery marker. Cross-host failover, power-loss durability and independent UTC require deployment-specific testing.

## Prepare a kit release

The kit shares the core release tag and version. Set the literal release version in the kit and consumer POMs and the dependency example above. Set the kit’s SCM tag to the matching core tag. Build and install the matching core first, then install the kit and run the packaged consumer tests, including the PostgreSQL profile.

Set `JAVA_HOME` to Corretto 17 and `REVETSEC_JAVADOC_HOME` to the pinned Corretto 26. From the core repository root, check the unsigned JAR build offline after caching plugins and dependencies.

```sh
mvn -o -f store-conformance/pom.xml -Prelease -Dgpg.skip=true -Dcentral.skipUpload=true clean verify
```

This produces the main, sources and Javadoc JARs. Maven skips the CycloneDX goal in offline mode. Repeat the command without `-o` for a complete unsigned rehearsal that also generates the CycloneDX 1.6 JSON SBOM in `store-conformance/target/`. The kit’s compile dependency graph includes Revetsec core and JUnit Jupiter API. Both stay on the downstream test classpath when the kit has test scope.

On the release host, use the signing setup in [Releasing Revetsec](../RELEASING.md). For a literal release version, `mvn -f store-conformance/pom.xml -Prelease clean deploy` builds a signed local bundle at `store-conformance/target/central-publishing/central-bundle.zip`. Upload is disabled by default. The core tag workflow produces a separate hosted evidence archive for `revetsec-store-conformance` from the same commit.

For each kit release, compare two signed kit bundles, verify the hosted payloads and attestations against the approved bundle, and verify the exact Central publication. Run `verify-central-consumers.py --component revetsec-store-conformance` with the selected version and kit Central receipt. The Maven and Gradle consumers must resolve the matching core, JUnit Jupiter API and its transitive dependencies. Archive the kit’s bundles and receipts in its own entry in the five-artifact release record. The [release instructions](../RELEASING.md) give the commands, evidence paths and publication order.
