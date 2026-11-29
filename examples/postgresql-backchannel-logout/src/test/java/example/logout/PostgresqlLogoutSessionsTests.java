/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package example.logout;

import com.revetsec.BrowserBinding;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonObject;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.sun.net.httpserver.HttpServer;
import com.revetsec.oidc.OidcProviderMetadata;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@EnabledIfEnvironmentVariable(named = "REVETSEC_STORE_TEST_DB_URL", matches = ".+")
final class PostgresqlLogoutSessionsTests {
    private static final @NonNull String ISSUER = "https://issuer.example";
    private static final @NonNull Instant NOW = Instant.parse("2026-10-01T12:00:00Z");
    private final @NonNull PGSimpleDataSource database = new PGSimpleDataSource();
    private final @NonNull String schema = "logout_" + UUID.randomUUID().toString().replace("-", "");
    private @Nullable KeyPair key;
    private @Nullable OidcClient client;
    private @Nullable Jwks keys;

    @BeforeAll void initialize() throws Exception {
        database.setURL(System.getenv("REVETSEC_STORE_TEST_DB_URL"));
        database.setUser(System.getenv("REVETSEC_STORE_TEST_DB_USER"));
        database.setPassword(System.getenv("REVETSEC_STORE_TEST_DB_PASSWORD"));
        execute("CREATE SCHEMA " + schema);
        database.setCurrentSchema(schema);
        try (var input = requireNonNull(getClass().getResourceAsStream("/logout-schema.sql"))) {
            execute(new String(input.readAllBytes(), StandardCharsets.UTF_8));
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key = generator.generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) key.getPublic();
        String jwks = "{\"keys\":[{\"kid\":\"local\",\"kty\":\"RSA\",\"n\":\"" + unsigned(publicKey.getModulus())
                + "\",\"e\":\"" + unsigned(publicKey.getPublicExponent()) + "\"}]}";
        var parsed = assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(jwks));
        keys = parsed.getJwks();
        client = OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(ISSUER)
                .authorizationEndpoint(URI.create(ISSUER + "/auth")).tokenEndpoint(URI.create(ISSUER + "/token"))
                .jwksUri(URI.create(ISSUER + "/keys")).build()).clientId("client")
                .redirectUri(URI.create("https://rp.example/callback"))
                .jwksSource(StaticJwksSource.fromJwks(parsed.getJwks())).clock(Clock.fixed(NOW, ZoneOffset.UTC)).build();
    }

    @AfterAll void cleanUp() throws SQLException { execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE"); }

    @Test void malformedRegistrationCannotShareAnotherRegistrationsNamespace() {
        // String.getBytes(UTF_8) otherwise maps an unpaired surrogate to the same byte as '?'.
        assertDoesNotThrow(() -> new PostgresqlLogoutSessions(database, "client?", ISSUER));
        assertThrows(IllegalArgumentException.class, () -> new PostgresqlLogoutSessions(database, "client\uD800", ISSUER));
    }

    @Test void aRetriedSubjectLogoutPreservesTheNextLogin() throws Exception {
        var receiver = new PostgresqlLogoutSessions(database, "client", ISSUER);
        UUID old = login("client", ISSUER, "alex", "first");
        UUID anotherClient = login("other-client", ISSUER, "alex", "first");
        UUID anotherIssuer = login("client", "https://other.example", "alex", "first");
        var event = verified("retry", "alex", null);
        assertTrue(receiver.endMatching(event));
        assertFalse(active(old));
        UUID next = login("client", ISSUER, "alex", "next");
        assertTrue(receiver.endMatching(event));
        assertTrue(active(next));
        assertTrue(active(anotherClient));
        assertTrue(active(anotherIssuer));
    }

    @Test void bothSelectorsMustMatchAndAnEmptyFirstDeliveryIsRemembered() throws Exception {
        var receiver = new PostgresqlLogoutSessions(database, "client", ISSUER);
        UUID sameSubject = login("client", ISSUER, "jo", "other-sid");
        UUID sameSid = login("client", ISSUER, "other-sub", "jo-sid");
        var event = verified("empty", "jo", "jo-sid");
        assertTrue(receiver.endMatching(event));
        UUID later = login("client", ISSUER, "jo", "jo-sid");
        assertTrue(receiver.endMatching(event));
        assertTrue(active(later));
        assertTrue(active(sameSubject));
        assertTrue(active(sameSid));
        assertTrue(receiver.endMatching(verified("session-only", null, "jo-sid")));
        assertFalse(active(later));
        assertFalse(active(sameSid));
        assertTrue(active(sameSubject));
    }

    @Test void aFailedDeleteRollsBackTheDeliveryReceipt() throws Exception {
        var receiver = new PostgresqlLogoutSessions(database, "client", ISSUER);
        UUID session = login("client", ISSUER, "blocked", "sid");
        execute("CREATE TABLE hold_session (id uuid REFERENCES oidc_app_session(local_session_id))");
        try (var c = database.getConnection(); var hold = c.prepareStatement("INSERT INTO hold_session VALUES (?)")) {
            hold.setObject(1, session);
            hold.executeUpdate();
        }
        long generation = receiver.beginLogin();
        var event = verified("retry-after-failure", "blocked", null);
        assertFalse(receiver.endMatching(event));
        assertTrue(active(session));
        assertEquals(generation, receiver.beginLogin());
        UUID inFlight = UUID.randomUUID();
        assertTrue(receiver.admitSession(inFlight, generation, ISSUER, "blocked", "other"));
        execute("DROP TABLE hold_session");
        assertTrue(receiver.endMatching(event));
        assertFalse(active(session));
        assertFalse(active(inFlight));
    }

    @Test void concurrentDeliveriesAreAcknowledgedOnceCommitted() throws Exception {
        var receiver = new PostgresqlLogoutSessions(database, "client", ISSUER);
        var event = verified("concurrent", "parallel", null);
        UUID first = login("client", ISSUER, "parallel", "sid");
        var start = new CyclicBarrier(2);
        var workers = Executors.newFixedThreadPool(2);
        try {
            Callable<Boolean> deliver = () -> {
                start.await(5, TimeUnit.SECONDS);
                return receiver.endMatching(event);
            };
            var results = workers.invokeAll(List.of(deliver, deliver), 10, TimeUnit.SECONDS);
            for (var result : results) assertTrue(result.get());
        } finally { workers.shutdownNow(); }
        assertFalse(active(first));
        UUID next = login("client", ISSUER, "parallel", "new");
        assertTrue(receiver.endMatching(event));
        assertTrue(active(next));
    }

    @Test void delayedAuthenticationCannotReopenALoggedOutSession() throws Exception {
        var sessions = new PostgresqlLogoutSessions(database, "overlap", ISSUER);
        long old = sessions.beginLogin();
        assertEquals(0, old);
        var pending = new CountDownLatch(1);
        var releaseOld = new CountDownLatch(1);
        var workers = Executors.newSingleThreadExecutor();
        var oldSession = UUID.randomUUID();
        try {
            var delayed = workers.submit(() -> {
                pending.countDown();
                assertTrue(releaseOld.await(10, TimeUnit.SECONDS));
                return sessions.admitSession(oldSession, old, ISSUER, "overlap-subject", "old-sid");
            });
            assertTrue(pending.await(5, TimeUnit.SECONDS));
            var event = verified("overlap-event", "overlap-subject", null);
            assertTrue(sessions.endMatching(event));
            long fresh = sessions.beginLogin();
            assertEquals(old + 1, fresh);
            UUID freshSession = UUID.randomUUID();
            assertTrue(sessions.admitSession(freshSession, fresh, ISSUER, "overlap-subject", "new-sid"));
            assertTrue(sessions.admitSession(UUID.randomUUID(), old, ISSUER, "unrelated", "old-sid"));
            releaseOld.countDown();
            assertFalse(delayed.get(10, TimeUnit.SECONDS));
            assertFalse(active(oldSession));
            assertTrue(sessions.endMatching(event));
            assertEquals(fresh, sessions.beginLogin());
            assertTrue(active(freshSession));
        } finally { releaseOld.countDown(); workers.shutdownNow(); }
    }

    @Test void verifiedOidcLoginUsesTheTicketCapturedBeforeAuthorization() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            URI tokenUrl = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
            URI callback = URI.create("https://rp.example/callback");
            var clock = Clock.fixed(NOW, ZoneOffset.UTC);
            var registration = OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(ISSUER)
                    .authorizationEndpoint(URI.create(ISSUER + "/auth")).tokenEndpoint(tokenUrl)
                    .jwksUri(URI.create(ISSUER + "/keys")).build()).clientId("client").redirectUri(callback)
                    .allowInsecureLoopback(true).jwksSource(StaticJwksSource.fromJwks(requireNonNull(keys))).clock(clock).build();
            var sessions = new PostgresqlLogoutSessions(database, "callback", ISSUER);
            long ticket = sessions.beginLogin();
            var request = registration.beginAuthentication();
            var query = new HashMap<String, String>();
            for (String field : requireNonNull(request.getAuthorizationUri().getRawQuery()).split("&")) {
                String[] pair = field.split("=", 2);
                query.put(pair[0], URLDecoder.decode(pair[1], StandardCharsets.UTF_8));
            }
            var claims = JsonObject.builder().put("iss", ISSUER).put("sub", "browser").put("aud", "client")
                    .put("iat", NOW.getEpochSecond()).put("exp", NOW.plusSeconds(90).getEpochSecond())
                    .put("sid", "verified-sid").put("nonce", requireNonNull(query.get("nonce"))).build();
            byte[] response = JsonObject.builder().put("access_token", "fixture-access").put("token_type", "Bearer")
                    .put("id_token", signed("JWT", claims)).build().toJson().getBytes(StandardCharsets.UTF_8);
            server.createContext("/token", exchange -> {
                try (var output = exchange.getResponseBody()) {
                    exchange.getRequestBody().readNBytes(8192);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, response.length);
                    output.write(response);
                } finally { exchange.close(); }
            });
            server.start();
            var pending = InMemoryPendingAuthorizationStore.builder().clock(clock).build();
            var binding = BrowserBinding.fresh();
            assertEquals(PendingAuthorizationSaveResult.SAVED, request.getPendingAuthorization().saveToResult(pending, binding));
            var parsed = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
                    AuthorizationResponse.fromQueryStringResult("code=fixture-code&state=" + query.get("state")));
            var auth = assertInstanceOf(OidcAuthenticationResult.Succeeded.class, registration.completeAuthenticationResult(
                    parsed.getResponse(), PendingAuthorizationSource.fromStore(pending, binding), callback)).getAuthentication();
            UUID id = UUID.randomUUID();
            assertTrue(sessions.admitSession(id, ticket, auth));
            assertTrue(active(id));
            assertTrue(sessions.endMatching(verified("browser-logout", null, "verified-sid")));
            assertFalse(active(id));
            assertFalse(sessions.admitSession(UUID.randomUUID(), ticket, auth));
        } finally { server.stop(0); }
    }

    @Test void aRacingAdmissionAndSessionLogoutLeaveNoOldSession() throws Exception {
        var sessions = new PostgresqlLogoutSessions(database, "parallel-login", ISSUER);
        var start = new CyclicBarrier(2);
        var workers = Executors.newFixedThreadPool(2);
        try {
            for (int i = 0; i < 5; i++) {
                var id = UUID.randomUUID();
                long generation = sessions.beginLogin();
                var event = verified("sid-event-" + i, null, "parallel-sid");
                var admitted = workers.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return sessions.admitSession(id, generation, ISSUER, "one", "parallel-sid");
                });
                var ended = workers.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return sessions.endMatching(event);
                });
                admitted.get(10, TimeUnit.SECONDS); // Either transaction can acquire the scope lock first.
                assertTrue(ended.get(10, TimeUnit.SECONDS));
                assertFalse(active(id));
                assertTrue(sessions.admitSession(UUID.randomUUID(), generation, ISSUER, "one", null));
            }
        } finally { workers.shutdownNow(); }
    }

    @Test void longOpaqueIdentifiersAndBothSelectorsUseExactMatches() throws Exception {
        var sessions = new PostgresqlLogoutSessions(database, "long-values", ISSUER);
        long old = sessions.beginLogin();
        byte[] entropy = new byte[4096];
        new java.security.SecureRandom().nextBytes(entropy);
        String sid = encode(entropy);
        var event = verified("long-id", "subject", sid);
        UUID ended = UUID.randomUUID();
        assertTrue(sessions.admitSession(ended, old, ISSUER, "subject", sid));
        assertTrue(sessions.endMatching(event));
        assertFalse(active(ended));
        assertFalse(sessions.admitSession(UUID.randomUUID(), old, ISSUER, "subject", sid));
        assertTrue(sessions.admitSession(UUID.randomUUID(), old, ISSUER, "other", sid));
        assertTrue(sessions.admitSession(UUID.randomUUID(), old, ISSUER, "subject", "different"));
        assertTrue(sessions.admitSession(UUID.randomUUID(), old, ISSUER, "subject", null));
        assertFalse(sessions.admitSession(UUID.randomUUID(), old, "https://other.example", "subject", sid));
        assertFalse(sessions.admitSession(UUID.randomUUID(), sessions.beginLogin() + 1, ISSUER, "fresh", "sid"));
        var other = new PostgresqlLogoutSessions(database, "long-values", "https://other.example");
        assertFalse(other.endMatching(event));
    }

    private @NonNull UUID login(@NonNull String registration, @NonNull String issuer, @NonNull String subject,
            @NonNull String sid) throws SQLException {
        var sessions = new PostgresqlLogoutSessions(database, registration, issuer);
        UUID id = UUID.randomUUID();
        assertTrue(sessions.admitSession(id, sessions.beginLogin(), issuer, subject, sid));
        return id;
    }

    private boolean active(@NonNull UUID id) throws SQLException {
        try (var c = database.getConnection(); var query = c.prepareStatement("SELECT 1 FROM oidc_app_session WHERE local_session_id = ?")) {
            query.setObject(1, id);
            try (var result = query.executeQuery()) { return result.next(); }
        }
    }

    private void execute(@NonNull String sql) throws SQLException {
        try (var c = database.getConnection(); var statement = c.createStatement()) { statement.execute(sql); }
    }

    private OidcBackChannelLogoutResult.@NonNull Verified verified(@NonNull String jti, @Nullable String subject,
            @Nullable String sid) throws Exception {
        var claims = JsonObject.builder().put("iss", ISSUER).put("aud", "client").put("jti", jti)
                .put("iat", NOW.getEpochSecond()).put("exp", NOW.plusSeconds(90).getEpochSecond())
                .put("events", JsonObject.builder().put("http://schemas.openid.net/event/backchannel-logout", JsonObject.builder().build()).build());
        if (subject != null) claims.put("sub", subject);
        if (sid != null) claims.put("sid", sid);
        String body = "logout_token=" + signed("logout+jwt", claims.build());
        return assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, requireNonNull(client).verifyBackChannelLogoutResult(
                List.of("application/x-www-form-urlencoded"), body.getBytes(StandardCharsets.US_ASCII)));
    }

    private @NonNull String signed(@NonNull String type, @NonNull JsonObject claims) throws Exception {
        var header = JsonObject.builder().put("alg", "RS256").put("kid", "local").put("typ", type).build();
        String input = encode(header.toJson().getBytes(StandardCharsets.UTF_8)) + "."
                + encode(claims.toJson().getBytes(StandardCharsets.UTF_8));
        var signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(requireNonNull(key).getPrivate());
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encode(signature.sign());
    }

    private static @NonNull String unsigned(@NonNull BigInteger value) {
        byte[] bytes = value.toByteArray();
        return encode(bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes);
    }

    private static @NonNull String encode(byte @NonNull [] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
