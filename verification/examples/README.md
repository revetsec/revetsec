# Optional example verification

The public examples build with Maven and run with Java; see
[examples/README.md](../../examples/README.md#build-with-maven).
These Python coordinators are optional CI audits, not consumer build launchers:

| Tool | Additional checks |
| --- | --- |
| [verify_packaged_examples.py](verify_packaged_examples.py) | Exact core, test kit, store kit and adapter source pins, published framework JAR/POM coordinates, complete adapter tests, unchanged pinned upstream tests, packaged runtime dependencies and attributed nullability |
| [verify_self_issued.py](verify_self_issued.py) | Frozen authored core/adapter inventories, private Maven repository, redacted capture and annotation-free standalone runtime |
| [verify_rsa_oidc.py](verify_rsa_oidc.py) | Frozen authored core inventory, private TLS fixture, independent JCA provider capture and attributed nullability |

Each tool accepts `--help`. Supply a new absolute `--work` directory and explicit
Maven/JDK/source paths. The packaged verifier takes `--core-source`,
`--adapter-source` plus the Maven Central `--framework-jar` and
`--framework-pom`, which must carry the coordinates in
[examples/pins.json](../../examples/pins.json). The verifier records the selected core checkout’s HEAD,
requires its version to match the examples POM, and checks library and test kit inputs against that commit.
CI also supplies the exact run commit using `--core-revision`. The authored-source verifiers
accept `--core-source` (and `--adapter-source`/`--framework-jar` for self-issued).
Optional `--repository-tail` is read-only; `--offline` needs cached dependencies.
Retain inventories, commands and redacted results with the tested artifacts.
Never upload generated private TLS material, keys, tokens or browser state.

The [adapter input guard](adapter_compatibility.py) checks the exact pinned POM,
production and test trees before and after the build. The current published adapter
runs its full 197-test upstream suite without source replacements. The former
shared-clock fixture overlay is retired; the [manifest](../../examples/compatibility/soklet-shared-clock/manifest.json)
records the current revision and required count. Dirty inputs, source drift or
missing/failing/skipped tests fail closed.

## Explicit nullability

The `NullabilityAudit.java` checker attributes actual Java types through javac
and checks every source-declared method, constructor and record-component
reference, including private, nested, generic, wildcard and array positions.
Each must carry exactly one JSpecify `NonNull` or `Nullable` meaning.
Primitive/void positions are exempt. NullMarked defaults and same-named shadow
annotations do not substitute for explicit JSpecify.

The checker runs after the actual build with its resolved test classpath and
Java 21 attribution for Soklet applications, or Java 17 for core-only recipes.
Missing annotations and attribution errors fail with JSON evidence. CI runs the
Soklet examples on JDK 21/27 and core-only RSA recipes on JDK 17/27. This checker
is verification tooling and does not enter application JARs.

## Mixed bearer and DPoP carriers

After compiling core and the three sibling adapters against the candidate on JDK 21, run `python3 verification/examples/verify_credential_carriers.py`. Set `MAVEN_REPO` for a nondefault Maven repository. Temporary package-local test bridges use the same field readers as each adapter. This checks the example classifier with a Soklet request and two Servlet request doubles. The native adapter and container suites cover the corresponding transport behavior.

The standalone check builds barebones OIDC, playground, self-issued, account lifecycle, delegated refresh, authentication step-up, passkeys and both backend identity examples. It installs the examples parent and the two upstream example JARs only in the verifier's private Maven repository. Each consumer's runtime class path must match the selected JAR names and content digests.

For a real Servlet check, use the JDK 21 build of the same three adapters, a core test run with Surefire XML and both Tomcat archives named by the Servlet projects' `verification/saml-container/runtime.json`. Run `python3 verification/examples/verify_servlet_carriers.py /path/to/archives`. It checks the pinned SHA-512 hashes before unpacking into temporary directories, starts both loopback listeners in turn and drives the online issuer. See also the [MCP client and TLS checks](../../interop/mcp/README.md).
