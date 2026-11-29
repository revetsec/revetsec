# PostgreSQL back-channel logout

This Java 17 example ends local sessions after the OpenID Provider sends a verified Back-Channel Logout event. It remembers the event in the same PostgreSQL transaction that closes the sessions. If the provider retries a subject-wide logout after the user signs in again, the new session survives.

## Connect login and logout

Apply [logout-schema.sql](src/main/resources/logout-schema.sql) to a new application-owned schema. Applications that adopted an earlier draft of this example need to migrate their existing sessions and replay receipts when switching both routes. Pending logins from that draft lack a generation and must restart. Use a pool with finite connection, lock and query timeouts. Create one session handler for the registration and exact provider issuer used by the login and logout routes.

```java
var sessions = new PostgresqlLogoutSessions(dataSource, "employee-portal", configuredIssuer);
```

1. Before starting authorization, call `long generation = sessions.beginLogin()`. Save that value in protected, expiring application state bound to this individual login, its browser and its registration. Concurrent logins in one browser each need their own value. If the read fails, stop before redirecting.
2. Complete the ordinary OIDC authorization flow with the configured client. Recover the saved generation for that same completed transaction. Start a new login if the generation is missing. Generate a fresh local session ID, then call `sessions.admitSession(localSessionId, generation, authentication)` with the verified `OidcAuthentication`. Issue a session cookie only on `true`, and check the authoritative session row on subsequent requests. A `false` result requires a new login attempt.
3. On the configured provider logout route, use the same handler. Servlet uses the call below. Soklet accepts the same callback in `SokletOAuth.backChannelLogoutResponseFor`.

```java
ServletOAuth.writeBackChannelLogoutResponse(client, request, response, sessions::endMatching);
```

## Transaction ordering

Each registration and issuer pair has a permanent generation counter, initially zero. Admission and logout take a PostgreSQL row lock for that pair. The first delivery of a verified token records its selectors, advances the generation and deletes every matching session in one commit. Empty matches also advance the counter. Every supplied selector must match. PostgreSQL compares the UTF-8 bytes and its hash indexes also accommodate long provider session IDs.

If admission commits first, logout sees the new row and deletes it. If logout commits first, admission checks the matching deliveries since the login began. A login that began before that logout is refused for the affected selectors. Unrelated logins still complete. A login that starts after the logout commit sees the new generation and can proceed immediately, even if an older callback is still running. Ordering follows local delivery and login start, so it also works when the provider's token timestamps have only second precision.

A unique receipt binds the registration, issuer and SHA-256 digest of the verified token ID. Retries acknowledge the original transaction and preserve later sessions. If a statement fails, the generation update, receipt and session deletion roll back together. A retry after a lost commit acknowledgement consults the receipt.

The example retains the scope row and delivery receipts indefinitely. Keep the scope generation across restarts. A retention job may remove a receipt only once both the logout token's acceptance window (including clock skew and rollback policy) and every older pending or in-progress callback that could match it have ended. If sessions live in another table, perform the same admission and logout checks around that authoritative table. Persist any required refresh-token revocation work in the logout transaction.

## Run the PostgreSQL tests

Set `REVETSEC_STORE_TEST_DB_URL`, `REVETSEC_STORE_TEST_DB_USER`, and `REVETSEC_STORE_TEST_DB_PASSWORD` for a disposable PostgreSQL database. The test role needs permission to create and drop its own schema. From the core checkout, install the matching core artifact and run the example.

```sh
mvn -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f examples/postgresql-backchannel-logout/pom.xml verify
```

The tests complete an OIDC code exchange, admit the verified login, and deliver signed logout tokens. Additional cases cover overlapping callbacks and logout, fresh sign-ins, exact selectors, separate registrations and issuers, long provider session IDs, duplicates, empty matches and transaction rollback. CI runs them on PostgreSQL 18.4.
