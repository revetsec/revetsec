# Soklet passkey browser demo

**Use matching versions:** build this example with the Revetsec version that it came with. After a successful call, finish your own session change before you send the response. If a result says that a change may or may not have been stored, do not retry automatically and do not guess from a later read; [what each failure means](../../docs/failure-effects.md) says what to do. A receipt from initializing or resealing a store only says what was written. It does not mean that the server may accept requests. Running the example on one computer does not show how several servers with separate clocks, or data kept from an earlier version, behave.

This unpublished, disposable Soklet application exercises Revetsec's WebAuthn relying-party API: enrollment, automatic passkeys after a password sign-in, a security key as second factor, discoverable sign-in, account-pinned reauthentication, listing and server-side removal. The app owns one demo account, its password (the demo access key) and password reset, the enrollment decision, browser sessions, CSRF, the TLS edge and local storage. Revetsec owns ceremony options, response parsing, cryptographic verification and atomic credential transitions.

The default state is **single-process and volatile**. Each launch creates a fresh account handle, namespace, sealing key, session store and bounded InMemoryWebAuthnStore (1,024 entries and 8 MiB of sealed records). The store now uses admitted time and WAR2 records. Reads, listing and no-effect refusals do not reclaim expired ceremonies or write floors; a later successful mutating commit reclaims expired ceremonies, so unexpired ceremonies and permanent records are what hold this explicit demonstration capacity. Permanent account, credential and revoked-ID records are never evicted. The store owns its volatile UTC/elapsed projection, separate from the worker clock; this is not qualified shared time. At browser-session capacity, the oldest anonymous session is replaced while authenticated sessions are preserved. Restarting loses all server-side passkeys and sessions; a credential still visible on a device cannot sign in to the new account. Do not use this launcher for an established account or a multi-node service. The PostgreSQL/Pyranid example shows the application-owned durable store; an established service also needs its external recovery admission barrier and managed sealing keys. This demo's fresh-process permit cannot authorize recovery after a restore.

`PasskeyApp` also has an injection constructor for an application-owned stable account handle, configured `WebAuthnRelyingParty` and application recovery gate. The app and relying party must receive the same reentrant gate instance so one permit spans verification and the subsequent browser-session change. The application supplies the store, namespace and sealing key through the relying party. It must bind that relying party to the same trusted RP ID and origin as the app and coordinate account disablement with the core account fence. This constructor keeps browser sessions in process memory: a new JVM can sign in using a persisted passkey, but an existing session does not roam between nodes or survive restart. The PostgreSQL fixture exercises this constructor across fresh JVMs, a real Chrome browser with two Soklet restarts and a primary outage, and a restore boundary. Its local file marker is test-only; production admission needs a durable cross-host recovery control stored outside the restorable database and a way to close every node after an uncertain write. This constructor offers no security key as second factor, no automatic passkey and no password reset. The example keeps that account state in memory, and a restart would forget that the account requires a second factor. Store it durably with the account before you offer these features.

Registration begin now stores only its expiring ceremony and, if needed, the shared namespace
clock root. The first committed credential completion establishes the permanent account fence
and index atomically. Abandoning a new handle creates no permanent per-account row. Retained
ceremonies still consume this demo's finite capacity; no read or refusal cleans them up. Disabled
fences and existing permanent rows are retained. See the [tentative enrollment and rollout
contract](../../docs/shared-clock-stores.md#webauthn-tentative-enrollment-and-permanent-account-state).

## Build with Maven

Install matching core and Soklet dependencies using the
[parent instructions](../README.md#build-with-maven), then run from the core
repository root:

~~~sh
mvn -B -ntp -f examples/passkeys-soklet/pom.xml verify
~~~

Maven runs route and loopback socket checks and packages an executable JAR with
core and Soklet in `target/lib`. Provided annotations and JUnit stay out of the
runtime. Build and launch need no Python.

## Run on localhost

Create a private access key, which is also the password of the demo account, and start the application without an RP ID
or origin:

~~~sh
mvn -f examples/tools/pom.xml package
java -jar examples/tools/target/example-tools-1.0.0.jar /absolute/private/access-key
REVETSEC_PASSKEY_ACCESS_KEY_FILE=/absolute/private/access-key \
  java -jar examples/passkeys-soklet/target/passkeys-soklet-1.0.0.jar
~~~

Open http://localhost:8093/, not 127.0.0.1. The application then uses
`WebAuthnRelyingParty.withLocalhostForDevelopment()`, which accepts plain HTTP at the exact host `localhost` only. The
demo's session cookie is `Secure`: Chrome and Firefox send it to `http://localhost`, but Safari does not. Use the HTTPS
setup below for Safari.

## Password, second factor and automatic passkey

After the password, the application checks every other factor of the account before it signs the user in:

- **Security key.** "Add a security key as second factor" registers a key with `WebAuthnRegistrationMode.SECURITY_KEY`.
  From then on the password alone does not sign in. The key never signs in alone.
- **Message to the owner.** The application tells the account owner about every new passkey and security key, outside the
  browser session. The demo prints these messages to standard output as `Mail to the account owner: ...`; a real
  application sends them.
- **Automatic passkey.** After a password sign-in with all factors, the page offers the browser one silent registration
  with `WebAuthnRegistrationMode.PASSKEY_UPGRADE`. The server allows it once per sign-in, within one minute. The browser
  may save a passkey without a prompt, so the message to the owner may be the only sign of it.
- **First sign-in with such a passkey.** When `isUserVerificationEstablished()` returns `false`, the page asks for the
  password too. Until then the browser session keeps the text of `toSealedSignIn` and a new binding. It opens for ten
  minutes and only with that binding, so an application with a shared session store can finish the sign-in on another
  node. After the password check the application calls `establishUserVerificationResult`, which also refuses a passkey
  that was removed meanwhile. Later sign-ins with the passkey need nothing else.
- **Password reset.** The reset code goes to the account owner's mail. Changing the password ends all other sessions and
  shows the list of passkeys. Until the owner has removed unknown ones and finished that review, no passkey signs in
  alone. Without this step, somebody who knew the old password could keep access through a passkey that they had created.

The demo lets the password alone add the first security key. Somebody who knows the password can therefore add their own
key, and the owner is then locked out: a password reset still asks for that key. A real application needs a stronger
approval before an account turns on its first second factor, such as a code sent to the owner, or another recovery path,
such as recovery codes or support staff who check the owner's identity.

A virtual authenticator does not complete the silent registration, so try it with a password manager that supports it.

## Prepare one exact HTTPS origin

Choose a lower-case DNS RP ID whose local name resolves to 127.0.0.1 in the browser and which you control for this test. The commands below use passkeys.example.test as a placeholder. WebAuthn requires the browser to load the exact HTTPS origin; plain HTTP, numeric IP origins and a different subdomain are refused. Only the RP ID `localhost` accepts plain HTTP.

~~~sh
python3 examples/passkeys-soklet/prepare_tls.py \
  --work /absolute/new/private-passkey-tls \
  --openssl /absolute/path/to/openssl \
  --rp-id passkeys.example.test \
  --https-port 9443 --http-port 8093
~~~

This optional Python test helper requires an OpenSSL binary with `verify -verify_hostname` support. It generates a two-day private CA, an exact DNS-SAN leaf certificate, checks matching and foreign hostnames, and writes a Caddyfile binding the HTTPS listener to loopback. It changes no trust store. Configure the browser's local DNS and trust for this disposable CA yourself, then run your pinned Caddy binary with /absolute/new/private-passkey-tls/Caddyfile. Remove the private CA, leaf keys, browser trust and test profile after use. The generated edge rejects comma-materialized sensitive header duplicates before forwarding. Keep the edge and app on the same host or private network; the backend is plain HTTP on 127.0.0.1:8093.

## Test the routes without a browser

The Maven tests answer each request with the virtual passkey device of the [test kit](../../testkit/README.md), so every
registration, sign-in and second factor goes through the real relying party. They cover passkeys that are saved without a
prompt, security keys, password reset, removal and the one-use approval of a sensitive action. Use
[PasskeyAdoptionTests](src/test/java/example/passkeys/PasskeyAdoptionTests.java) as a model for your own application.
[Install core and the test kit first](../README.md#build-with-maven), then run from the core repository root:

~~~sh
mvn -f examples/pom.xml -pl passkeys-soklet -am verify
~~~

## Run the isolated browser check

Node's test runner checks the page script and the browser runner without a browser or server:

~~~sh
node --test examples/passkeys-soklet/browser_app.test.mjs examples/passkeys-soklet/browser_check.test.mjs
~~~

`browser_check.mjs` exercises the actual page in Chrome with a CTAP2 virtual authenticator. It starts the built Soklet app, serves the exact DNS origin from a private Node HTTPS edge, maps that DNS name to loopback only in a disposable Chrome profile, and pins the test leaf's public key for Chrome without changing system trust. It checks browser registration, a deliberately bogus signed assertion rejected by Revetsec, discoverable sign-in, account-pinned reauthentication, one-use step-up, listing, server-side removal and rejection after removal. With the JAR and a virtual authenticator it then checks a security key as second factor, the password reset and the passkey review. Node uses built-in modules only.

~~~sh
node examples/passkeys-soklet/browser_check.mjs \
  --jar examples/passkeys-soklet/target/passkeys-soklet-1.0.0.jar \
  --tls-dir /absolute/new/private-passkey-tls \
  --java /absolute/jdk21-or-newer/bin/java \
  --chrome '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
~~~

Replace `--tls-dir` with `--localhost` to run the same virtual check at `http://localhost` without a certificate.

The HTTPS check uses `leaf.crt` and `leaf.key` from `prepare_tls.py`; it does not run the generated Caddyfile. It removes its own temporary access key and Chrome profile. Remove the separate TLS directory after testing. A virtual authenticator proves browser/API integration, not a physical security key, PIN prompt, trusted browser profile or distributed deployment.

## Check a physical FIDO2 security key

The [current browser/extension policy](../../docs/webauthn-browser-compatibility.md) describes the
accepted output shapes and the remaining gaps. Send native `toJSON()` output unchanged. A virtual
run or JSON API feature check does not qualify another browser/provider, conditional autofill or
physical/synced credential flow. In particular, Safari and browsers on iPhone and iPad do not report
whether a passkey is discoverable, while a virtual authenticator does.

Use `--physical-key` with a connected key that supports discoverable credentials and PIN or biometric user verification. This mode opens visible Chrome and selects the demo's **Use a physical security key** checkbox before each ceremony, without enabling Chrome's virtual WebAuthn environment. The checkbox requests cross-platform enrollment and a security-key browser hint so the test passkey is saved on the key rather than the Mac. At each prompt, select the physical security key, enter its PIN directly in the browser if requested, and touch it. The runner supplies only the disposable application's enrollment approval; it never reads or records the key's PIN. For a manual run, select the checkbox yourself before enrollment; leave it unchecked to use ordinary platform or synced passkeys. These browser choices do not establish hardware trust.

~~~sh
node examples/passkeys-soklet/browser_check.mjs \
  --jar examples/passkeys-soklet/target/passkeys-soklet-1.0.0.jar \
  --tls-dir /absolute/new/private-passkey-tls \
  --java /absolute/jdk21-or-newer/bin/java \
  --chrome '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
  --physical-key \
  --key-model 'Yubico Security Key C NFC' \
  --key-firmware 'unknown' \
  --key-transport usb \
  --report-file /absolute/new/private-physical-key-report.json
~~~

The runner checks registration, discoverable sign-in, account-pinned reauthentication, a one-use sensitive action and its replay denial, listing/removal, and a signed assertion rejected by the server after removal. Each physical ceremony has a five-minute limit. A cancelled browser prompt cannot satisfy the post-removal check: the removed credential must reach the server's completion endpoint and be rejected there. Bogus-signature injection remains a separate virtual-only check.

The optional report records redacted outcomes and operator-supplied device metadata. Confirm that the same physical key was selected for every ceremony, record its actual firmware and transport, and retain the report with the source/build evidence before treating the run as physical-key qualification. Unknown metadata remains unknown. This isolated test maps the exact DNS name to loopback and accepts only the generated leaf's public-key pin within its disposable Chrome profile; it does not change system trust or qualify a production TLS deployment. Successful server-side removal does not delete the test credential from the security key; remove that test entry separately with the key's credential-management tool if desired. Never reset a key to clean up this test.

## Durable browser check and manual launch

The PostgreSQL fixture can run the same Chrome flow against `DurablePasskeyPlayground`, a test-only launcher with one stable account handle, sealed PostgreSQL credential state and an external local marker. Pass its pinned Soklet JAR and absolute `--browser-node`, `--browser-chrome` and `--browser-openssl` paths to `run_webauthn.py`. It keeps Chrome's virtual authenticator alive while stopping and restarting the Soklet JVM after registration and again after removal. The browser starts with a new anonymous app session after each restart; its persisted credential signs in after the first restart and is rejected after the second. Between those steps, the fixture stops PostgreSQL after reauthentication: the account page and sensitive action return 503, and the unused step-up approval can be consumed exactly once after the same primary returns. The fixture owns and removes its PostgreSQL volume, Chrome profile, local TLS files and keys. See the PostgreSQL example README for the runner arguments and limits.

Build the demo-key utility with `mvn -f examples/tools/pom.xml package` if you selected a single example rather than the full reactor. Create a private POSIX access-key file containing one fresh 43-character base64url value (optionally followed by a newline), mode 0600. This key is the password of the fixed demo account and its approval for changes to passkeys. It is never a WebAuthn credential or a Revetsec secret:

~~~sh
java -jar examples/tools/target/example-tools-1.0.0.jar /absolute/private/access-key
~~~

Start the application with the exact same RP ID and origin as the TLS edge:

~~~sh
REVETSEC_PASSKEY_RP_ID=passkeys.example.test \
REVETSEC_PASSKEY_ORIGIN=https://passkeys.example.test:9443 \
REVETSEC_PASSKEY_HTTP_PORT=8093 \
REVETSEC_PASSKEY_ACCESS_KEY_FILE=/absolute/private/access-key \
  java -jar examples/passkeys-soklet/target/passkeys-soklet-1.0.0.jar
~~~

Set both variables or neither: with one of them missing the application does not start. Open https://passkeys.example.test:9443/ in the trusted browser. Sign in with the private demo key as the password. Enter it again in the management approval field before registering or removing a passkey; the page clears the field as it sends each request. Sign out, sign in with the passkey, reauthenticate for the one-use sensitive action, list the credential and remove it after a fresh management approval. A removed credential may remain in the browser or security key, but the server will reject it on a later sign-in. The browser uses parseCreationOptionsFromJSON, parseRequestOptionsFromJSON and PublicKeyCredential.toJSON(); cancellation is only a browser UI outcome.

Every POST route checks the configured Host and the [browser request-origin policy](../../docs/browser-request-origin-policy.md), which accepts the configured Origin, or same-origin Fetch Metadata when the browser sends no concrete Origin, a server-held session cookie and an independent CSRF header. Credential removals and registration starts, except the one automatic passkey right after a password sign-in, additionally require the current password as the demo management key on that request, including after passkey sign-in; a captured authenticated session alone cannot change the account's passkeys. Passkey sign-in and password sign-in rotate the session cookie, CSRF token and browser binding. The cookie is __Host-, Secure, HttpOnly and SameSite=Strict. A successful account-pinned reauthentication permits one sensitive action for one minute. The app holds its recovery permit through each route handler, including session-only actions and session rotation after a Revetsec proof. An uncertain WebAuthn write or a known committed transition whose output cannot be admitted closes this disposable instance's route admission until a fresh restart. The latter is the payload-free `ReconciliationRequired` result; the app returns the same generic 503 without proof, cookies, redirect or retry hint. A later matching row is not permission to replay or reconstruct a lost proof. The app never turns caller-supplied credential IDs or handles into an authenticated account without a successful Revetsec result.

When Revetsec refuses a passkey operation, the app writes the operation and the fixed `WebAuthnRejectionReason` to standard error, for example `Passkey sign-in rejected: ORIGIN_NOT_ALLOWED`, and gives the browser the same generic 400 answer for every reason. Keep that split: a reason such as `CREDENTIAL_REMOVED` or `ACCOUNT_DISABLED` would tell a visitor that a credential or an account exists.

Anonymous page floods can still churn in-progress anonymous sessions. A deployed application needs admission and rate limits at the trusted edge, plus a session store sized for its traffic.

Use the example to explore registration, sign-in, reauthentication and credential
removal. For deployment, configure trusted HTTPS, authoritative credential
storage and recovery admission across all application instances.

The demo also shows the intended credential-metadata split. It lists authoritative credential IDs through Revetsec,
but keeps AAGUID and backup display fields in an application-owned row populated after registration and refreshed
after successful authentication. Those rows are volatile in this disposable example. A deployed application stores
them durably with its own credential labels and timestamps. AAGUID is display-only under none attestation and never
participates in admission or authorization.

## Optional passkey updates

Use a disposable account, profile and RP. A provider can permanently remove credentials omitted from a
[WebAuthn signal](https://www.w3.org/TR/webauthn-3/#sctn-signal-methods). This demonstration stays off
until you select the checkbox on a signed-in page. Use the review button for the accepted set or the
details button for the registration profile. Removing a credential in this mode also requests an update.
Missing browser methods, exceptions and rejected promises leave the server result alone.

Only the single-process account can make the completeness check here. A second authenticated read
must agree with the first on the browser session, account generation, RP, exact registration handle,
list revision and all IDs, including those without display metadata. A local change or a message from
another tab cancels pending work. The app skips updates without cross-tab invalidation and skips empty
accepted lists. If the complete-list method is missing it can report one deletion confirmed in this
session. Never infer a deletion from a failed sign-in, password reset or account suspension.

A change just after the final check can still race the browser. A request does not prove what a
provider stored. The HTTPS virtual check exercises feature absence, registers two disposable credentials,
removes one, counts complete-list calls on supporting Chrome and signs in with the remaining credential.
This check never sends signals to a physical key or the injected multi-process store.

## Review credentials on a device

Sign in to the in-memory example using disposable credentials. Register at least two and opt in to credential signals in the signed-in view. Review the list, update the account details, then remove one passkey and try the other. A browser can decline or ignore a signal.

Only send a complete, nonempty accepted list for the current account after consistent reads. Skip unavailable APIs and stale results. When reporting a confirmed single removal, send only its ID if a complete list cannot be established and the removal is still current. No signal grants access or changes the server's authoritative record. Keep the page private and decline reconciliation for multi-process stores without a consistent snapshot.
