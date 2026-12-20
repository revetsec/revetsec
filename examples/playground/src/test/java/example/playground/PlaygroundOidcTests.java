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
package example.playground;

import com.revetsec.json.JsonObject;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationStore;
import com.soklet.*;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import com.sun.net.httpserver.HttpExchange;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PlaygroundOidcTests {
    @Test void browserReturnOriginIsCanonicalWhileIssuerKeepsItsConfiguredSpelling() {
        String issuer = "https://IDP.EXAMPLE.TEST:443/tenant";
        PlaygroundConfig config = PlaygroundConfig.fromEnvironment(Map.of("PLAYGROUND_ISSUER", issuer));
        assertEquals(issuer, config.issuer);
        assertEquals("https://idp.example.test", config.formPostOrigin.toString());
        assertInstanceOf(com.revetsec.BrowserRequestOriginResult.Allowed.class,
                config.providerReturnOriginPolicy.checkResult("POST", List.of("cross-site"),
                        List.of("https://idp.example.test")));
    }

    @Test void authorizationAndFormPostCanUseSeparatelyTrustedOrigins() throws Exception {
        try (Provider provider = new Provider()) {
            provider.authorizationOrigin = "https://authorization.example.test";
            PlaygroundConfig config = PlaygroundConfig.fromEnvironment(Map.of(
                    "PLAYGROUND_ISSUER", provider.issuer, "PLAYGROUND_ALLOW_LOOPBACK_HTTP", "true",
                    "PLAYGROUND_CLIENT_ID", "synthetic-client", "PLAYGROUND_SECRET_REFERENCE", "none",
                    "PLAYGROUND_OIDC_AUTHORIZATION_ORIGINS", provider.authorizationOrigin + " https://login.example.test",
                    "PLAYGROUND_OIDC_FORM_POST_ORIGIN", "https://return.example.test"));
            OidcClient client = config.oidcClient(HttpClient.newHttpClient());
            var sessions = new BrowserSessions(Clock.systemUTC(), 4);
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), Clock.systemUTC());
            var session = sessions.begin();
            Response refused = oidc.begin(provider.config(), client, session, false, true, false);
            assertEquals(503, refused.getStatusCode());
            assertNull(session.flow);
            assertTrue(refused.getCookies().isEmpty());
            Response accepted = oidc.begin(config, client, session, false, true, false);
            assertEquals(302, accepted.getStatusCode());
            URI target = URI.create(accepted.getHeaders().get("Location").get(0));
            assertTrue(target.toString().startsWith(provider.authorizationOrigin + "/auth?"));
            Map<String, String> parameters = Provider.parameters(target.getRawQuery());
            provider.nonce = parameters.get("nonce");
            String body = "code=synthetic-code&state=" + Provider.escape(parameters.get("state"))
                    + "&iss=" + Provider.escape(provider.issuer);
            ResponseCookie cookie = accepted.getCookies().get(0);
            PlaygroundResources resources = new PlaygroundResources(config, sessions, new SafeViews(LocalSecrets.randomBytes()),
                    oidc, HttpClient.newHttpClient(), token -> { throw new AssertionError(); });
            for (String origin : List.of(provider.issuer, provider.authorizationOrigin,
                    "https://login.example.test", "https://return.example.test")) {
                Request request = Request.withPath(HttpMethod.POST, "/oidc/callback")
                        .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of(origin),
                                "Sec-Fetch-Site", List.of("cross-site"), "Content-Type", List.of("application/x-www-form-urlencoded"),
                                "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id + "; " + cookie.getName()
                                        + "=" + cookie.getValue().orElseThrow()))).body(body.getBytes(StandardCharsets.UTF_8)).build();
                assertEquals(origin.equals("https://return.example.test") ? 302 : 403, resources.callback(request).getStatusCode(), origin);
            }
            assertEquals(1, provider.posts.get());
        }
    }

    @Test void realOidcCompletionRotatesSessionAndAtomicReplayRejectsBeforeAnotherCodePost() throws Exception {
        roundTrip(false, false);
    }
    @Test void crossSiteFormPostSealedReplayUsesOriginalSourceAndAsSingleUseCodeBoundary() throws Exception {
        roundTrip(true, true);
    }

    /** A provider page sent with Referrer-Policy: no-referrer posts its form with the literal Origin "null". */
    @Test void formPostFromANoReferrerProviderPageCompletesTheLogin() throws Exception {
        try (Provider provider = new Provider()) {
            PlaygroundConfig config = provider.config();
            var sessions = new BrowserSessions(Clock.systemUTC(), 4);
            var session = sessions.begin();
            var views = new SafeViews(LocalSecrets.randomBytes());
            var oidc = new PlaygroundOidc(sessions, views, Clock.systemUTC());
            var resources = new PlaygroundResources(config, sessions, views, oidc, HttpClient.newHttpClient());
            Response redirect = oidc.begin(config, config.oidcClient(HttpClient.newHttpClient()), session, false, true, false);
            var fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").get(0)).getRawQuery());
            provider.nonce = fields.get("nonce");
            var cookie = redirect.getCookies().get(0);
            String form = "code=synthetic-code&state=" + Provider.escape(fields.get("state")) + "&iss=" + Provider.escape(provider.issuer);
            Request callback = Request.withPath(HttpMethod.POST, "/oidc/callback")
                    .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("null"),
                            "Sec-Fetch-Site", List.of("cross-site"), "Content-Type", List.of("application/x-www-form-urlencoded"),
                            "Cookie", List.of("g_state={\"i_l\":0}; " + BrowserSessions.COOKIE + "=" + session.id + "; "
                                    + cookie.getName() + "=" + cookie.getValue().orElseThrow())))
                    .body(form.getBytes(StandardCharsets.UTF_8)).build();
            for (List<String> refused : List.of(List.of("null", "null"), List.of("NULL"), List.of("null", provider.issuer),
                    List.of("https://attacker.example")))
                assertEquals(403, resources.callback(callback.copy().headers(h -> h.put("Origin", refused)).finish()).getStatusCode());
            assertEquals(400, resources.callback(callback.copy().headers(h -> h.put("Cookie",
                    List.of(BrowserSessions.COOKIE + "=" + session.id))).finish()).getStatusCode());
            for (String path : List.of("/oidc/begin", "/api/config"))
                assertEquals(403, (path.equals("/oidc/begin") ? resources.begin(mutation(path, session)) : resources.configure(mutation(path, session)))
                        .getStatusCode(), path);
            assertEquals(0, provider.posts.get());
            assertEquals(302, resources.callback(callback).getStatusCode());
            assertEquals(1, provider.posts.get());
        }
    }

    private static @NonNull Request mutation(@NonNull String path, BrowserSessions.@NonNull Session session) {
        return Request.withPath(HttpMethod.POST, path).headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("null"),
                "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id), "X-CSRF-Token", List.of(session.csrf),
                "Content-Type", List.of("application/x-www-form-urlencoded"))).body("mode=atomic".getBytes(StandardCharsets.UTF_8)).build();
    }

    @Test void changingProvidersAppliesTheNewReturnOriginOnlyToFutureLogins() throws Exception {
        try (Provider provider = new Provider()) {
            PlaygroundConfig config = provider.config();
            var sessions = new BrowserSessions(Clock.systemUTC(), 4);
            var session = sessions.begin();
            var views = new SafeViews(LocalSecrets.randomBytes());
            var oidc = new PlaygroundOidc(sessions, views, Clock.systemUTC());
            var resources = new PlaygroundResources(config, sessions, views, oidc, HttpClient.newHttpClient());
            Response redirect = oidc.begin(config, config.oidcClient(HttpClient.newHttpClient()), session, false, true, false);
            var fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").get(0)).getRawQuery());
            provider.nonce = fields.get("nonce");
            String newOrigin = "https://next.example.test";
            Request select = Request.withPath(HttpMethod.POST, "/api/config")
                    .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of(config.origin.toString()),
                            "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id), "X-CSRF-Token", List.of(session.csrf),
                            "Content-Type", List.of("application/x-www-form-urlencoded")))
                    .body(("issuer=" + Provider.escape(newOrigin)).getBytes(StandardCharsets.UTF_8)).build();
            assertEquals(200, resources.configure(select).getStatusCode());
            assertEquals(newOrigin, resources.profile().config.formPostOrigin.toString());
            var cookie = redirect.getCookies().get(0);
            String body = "code=synthetic-code&state=" + Provider.escape(fields.get("state"))
                    + "&iss=" + Provider.escape(provider.issuer);
            for (String origin : List.of(newOrigin, provider.issuer)) {
                Request callback = Request.withPath(HttpMethod.POST, "/oidc/callback")
                        .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of(origin),
                                "Sec-Fetch-Site", List.of("cross-site"), "Content-Type", List.of("application/x-www-form-urlencoded"),
                                "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id + "; " + cookie.getName()
                                        + "=" + cookie.getValue().orElseThrow()))).body(body.getBytes(StandardCharsets.UTF_8)).build();
                Response result = resources.callback(callback);
                assertEquals(origin.equals(provider.issuer) ? 302 : 403, result.getStatusCode());
                if (origin.equals(newOrigin)) assertTrue(result.getCookies().isEmpty());
            }
            assertEquals(1, provider.posts.get());
        }
    }

    @Test void aDelayedReturnFromAnExpiredFlowPreservesTheReplacement() throws Exception {
        try (Provider provider = new Provider()) {
            PlaygroundConfig config = provider.config();
            var clock = new BrowserSessionsTests.MutableClock();
            clock.now = Instant.now().minusSeconds(60);
            var sessions = new BrowserSessions(clock, 2);
            var session = sessions.begin();
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock);
            OidcClient client = OidcClient.withIssuer(provider.issuer).clientId("synthetic-client")
                    .redirectUri(config.callbackUri()).allowInsecureLoopback(true).clock(clock)
                    .pendingAuthorizationLifetime(Duration.ofSeconds(60)).build();
            var expired = oidc.begin(config, client, session, false, false, false);
            clock.now = session.flow.expires;
            sessions.cleanup();
            var current = oidc.begin(config, client, session, false, false, false);
            var currentCookie = current.getCookies().get(0);
            var oldCookie = expired.getCookies().get(0);
            String cookies = BrowserSessions.COOKIE + "=" + session.id + "; " + currentCookie.getName() + "="
                    + currentCookie.getValue().orElseThrow() + "; " + oldCookie.getName() + "=" + oldCookie.getValue().orElseThrow();
            for (Response redirect : List.of(expired, current)) {
                var fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").get(0)).getRawQuery());
                provider.nonce = fields.get("nonce");
                String query = "code=synthetic-code&state=" + Provider.escape(fields.get("state"))
                        + "&iss=" + Provider.escape(provider.issuer);
                Response result = oidc.callback(Request.withRawUrl(HttpMethod.GET, "/oidc/callback?" + query)
                        .headers(Map.of("Cookie", List.of(cookies))).build());
                if (redirect == expired) {
                    assertEquals(400, result.getStatusCode());
                    assertTrue(result.getCookies().isEmpty());
                    assertEquals(0, provider.posts.get());
                } else {
                    assertEquals(302, result.getStatusCode());
                    assertEquals(1, provider.posts.get());
                }
            }
        }
    }

    /** The user pressed Back at the provider and started again, with either kind of pending state. */
    @Test void aNewLoginReplacesAnAbandonedOneAndItsReturnChangesNothing() throws Exception {
        for (boolean sealed : List.of(false, true)) try (Provider provider = new Provider()) {
            PlaygroundConfig config = provider.config();
            var sessions = new BrowserSessions(Clock.systemUTC(), 2);
            var session = sessions.begin();
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), Clock.systemUTC());
            OidcClient client = config.oidcClient(HttpClient.newHttpClient());
            Response abandoned = oidc.begin(config, client, session, sealed, false, false);
            ResponseCookie oldCookie = abandoned.getCookies().get(0);
            Response current = oidc.begin(config, client, session, sealed, false, false);
            assertEquals(302, current.getStatusCode());
            assertTrue(current.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(oldCookie.getName())
                    && cookie.getMaxAge().filter(Duration::isZero).isPresent()));
            ResponseCookie newCookie = current.getCookies().stream()
                    .filter(cookie -> !cookie.getName().equals(oldCookie.getName())).findFirst().orElseThrow();
            var active = session.flow;
            String both = BrowserSessions.COOKIE + "=" + session.id + "; " + newCookie.getName() + "="
                    + newCookie.getValue().orElseThrow() + "; " + oldCookie.getName() + "=" + oldCookie.getValue().orElseThrow();
            for (Response redirect : List.of(abandoned, current)) {
                var fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").get(0)).getRawQuery());
                provider.nonce = fields.get("nonce");
                Response result = oidc.callback(Request.withRawUrl(HttpMethod.GET, "/oidc/callback?code=synthetic-code&state="
                        + Provider.escape(fields.get("state")) + "&iss=" + Provider.escape(provider.issuer))
                        .headers(Map.of("Cookie", List.of(both))).build());
                assertEquals(redirect == abandoned ? 400 : 302, result.getStatusCode());
                assertEquals(redirect == abandoned ? 0 : 1, provider.posts.get());
                if (redirect == abandoned) {
                    assertSame(active, session.flow);
                    assertTrue(result.getCookies().isEmpty());
                }
            }
        }
    }

    @Test void sessionExpiryDuringAuthorizationPreparationWithholdsTheRedirect() throws Exception {
        try (Provider provider = new Provider()) {
            var config = provider.config();
            for (boolean sealed : List.of(false, true)) {
                var clock = new BrowserSessionsTests.MutableClock();
                var sessions = new BrowserSessions(clock, 2);
                var session = sessions.begin();
                var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock);
                OidcClient client = OidcClient.withIssuer(config.issuer).clientId(config.clientId)
                        .redirectUri(config.callbackUri()).allowInsecureLoopback(true).clock(clock)
                        .observer(new com.revetsec.oidc.OidcObserver() {
                            @Override public void didBeginAuthorization(@NonNull URI endpoint) { clock.now = session.expires; }
                        }).build();
                Response refused = oidc.begin(config, client, session, sealed, false, false);
                assertEquals(400, refused.getStatusCode());
                assertFalse(refused.getHeaders().containsKey("Location"));
                assertTrue(refused.getCookies().isEmpty());
                assertNull(session.flow);
                assertEquals(0, sessions.size());
            }
        }
    }

    @Test void sessionClosedDuringPendingStoreSaveWithholdsTheRedirect() throws Exception {
        try (Provider provider = new Provider()) {
            var config = provider.config();
            var clock = new BrowserSessionsTests.MutableClock();
            var sessions = new BrowserSessions(clock, 2);
            var session = sessions.begin();
            PendingAuthorizationStore store = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state,
                        @NonNull String record, @NonNull Instant expiresAt, @NonNull Duration remaining) {
                    sessions.rotate(session, JsonObject.builder().build());
                    return PendingAuthorizationSaveResult.SAVED;
                }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                        @NonNull Duration remaining) { throw new AssertionError("Unexpected consume"); }
            };
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock, store);
            OidcClient client = OidcClient.withIssuer(config.issuer).clientId(config.clientId)
                    .redirectUri(config.callbackUri()).allowInsecureLoopback(true).clock(clock).build();
            Response refused = oidc.begin(config, client, session, false, false, false);
            assertEquals(400, refused.getStatusCode());
            assertTrue(refused.getCookies().isEmpty());
            assertFalse(refused.getHeaders().containsKey("Location"));
            assertNull(session.flow);
        }
    }

    @Test void pushedReferenceCanExpireWhileThePendingRecordIsBeingSaved() throws Exception {
        try (Provider provider = new Provider()) {
            var config = provider.config();
            URI issuer = URI.create(config.issuer);
            provider.server.createContext("/par", exchange -> {
                try (exchange) {
                    byte[] body = "{\"request_uri\":\"urn:test:short\",\"expires_in\":1}".getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(201, body.length);
                    exchange.getResponseBody().write(body);
                }
            });
            var metadata = com.revetsec.oidc.OidcProviderMetadata.withIssuer(config.issuer)
                    .authorizationEndpoint(issuer.resolve("/auth")).tokenEndpoint(issuer.resolve("/token"))
                    .jwksUri(issuer.resolve("/jwks")).pushedAuthorizationRequestEndpoint(issuer.resolve("/par")).build();
            var client = OidcClient.withProviderMetadata(metadata).clientId(config.clientId).redirectUri(config.callbackUri())
                    .allowInsecureLoopback(true).requirePushedAuthorizationRequests(true).build();
            var saves = new AtomicInteger();
            var store = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state,
                        @NonNull String record, @NonNull Instant expiresAt, @NonNull Duration remaining) {
                    saves.incrementAndGet();
                    try { Thread.sleep(1050); }
                    catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return PendingAuthorizationSaveResult.UNAVAILABLE; }
                    return PendingAuthorizationSaveResult.SAVED;
                }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                        @NonNull Duration remaining) { throw new AssertionError("Unexpected callback"); }
            };
            var clock = Clock.systemUTC();
            var sessions = new BrowserSessions(clock, 2);
            var session = sessions.begin();
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock, store);
            Response response = oidc.begin(config, client, session, false, false, false);
            assertEquals(1, saves.get());
            assertEquals(400, response.getStatusCode());
            assertFalse(response.getHeaders().containsKey("Location"));
            assertTrue(response.getCookies().isEmpty());
            assertNull(session.flow);
        }
    }

    @Test void loginRequiresAWholeCookieSecondAfterSavingAndAtPublication() {
        var config = PlaygroundConfig.fromEnvironment(Map.of("PLAYGROUND_ISSUER", "https://issuer.example"));
        URI issuer = URI.create(config.issuer);
        var metadata = com.revetsec.oidc.OidcProviderMetadata.withIssuer(config.issuer)
                .authorizationEndpoint(issuer.resolve("/authorize")).tokenEndpoint(issuer.resolve("/token"))
                .jwksUri(issuer.resolve("/keys")).build();
        var clock = new BrowserSessionsTests.MutableClock();
        var client = OidcClient.withProviderMetadata(metadata).clientId("client").redirectUri(config.callbackUri())
                .clock(clock).pendingAuthorizationLifetime(Duration.ofMinutes(1)).build();
        for (long remainingMillis : List.of(1000L, 999L, -1L)) {
            var sessions = new BrowserSessions(clock, 2);
            var session = sessions.begin();
            var store = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state,
                        @NonNull String record, @NonNull Instant expiresAt, @NonNull Duration remaining) {
                    clock.now = expiresAt.minusMillis(remainingMillis);
                    return PendingAuthorizationSaveResult.SAVED;
                }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                        @NonNull Duration remaining) { throw new AssertionError("Unexpected consume"); }
            };
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock, store);
            Response response = oidc.begin(config, client, session, false, false, false);
            if (remainingMillis == 1000) {
                assertEquals(302, response.getStatusCode());
                assertEquals(Duration.ofSeconds(1), response.getCookies().get(0).getMaxAge().orElseThrow());
                assertNotNull(session.flow);
            } else {
                assertEquals(400, response.getStatusCode());
                assertFalse(response.getHeaders().containsKey("Location"));
                assertTrue(response.getCookies().isEmpty());
                assertNull(session.flow);
            }
        }

        // The cookie can be prepared while the session store already sees less than a second left.
        var sessions = new BrowserSessions(Clock.offset(clock, Duration.ofMillis(59_001)), 2);
        var session = sessions.begin();
        var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock);
        Response response = oidc.begin(config, client, session, true, false, false);
        assertEquals(400, response.getStatusCode());
        assertFalse(response.getHeaders().containsKey("Location"));
        assertTrue(response.getCookies().isEmpty());
        assertNull(session.flow);
    }

    @Test void sessionExpiryDuringTheTokenExchangeReturnsAFixedFailure() throws Exception {
        try (Provider provider = new Provider()) {
            Instant start = Instant.now();
            Clock sessionClock = new Clock() {
                @Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return Clock.fixed(instant(), zone); }
                @Override public @NonNull Instant instant() {
                    return provider.posts.get() == 0 ? start : start.plus(BrowserSessions.LIFETIME);
                }
            };
            var config = provider.config();
            var sessions = new BrowserSessions(sessionClock, 2);
            var session = sessions.begin();
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), Clock.systemUTC());
            var redirect = oidc.begin(config, config.oidcClient(HttpClient.newHttpClient()), session, false, false, true);
            var cookie = redirect.getCookies().get(0);
            var fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").get(0)).getRawQuery());
            provider.nonce = fields.get("nonce");
            String query = "code=synthetic-code&state=" + Provider.escape(fields.get("state"))
                    + "&iss=" + Provider.escape(provider.issuer);
            Response result = oidc.callback(Request.withRawUrl(HttpMethod.GET, "/oidc/callback?" + query).headers(Map.of(
                    "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id + "; " + cookie.getName() + "="
                            + cookie.getValue().orElseThrow()))).build());
            assertEquals(400, result.getStatusCode());
            assertEquals("{\"outcome\":\"Browser session expired or closed.\"}", result.getBody().orElseThrow());
            assertEquals(1, provider.posts.get());
            assertEquals(0, sessions.size());
            assertNull(session.journal);
            assertEquals(1, result.getCookies().size());
            assertEquals(cookie.getName(), result.getCookies().get(0).getName());
            assertTrue(result.getCookies().get(0).getMaxAge().orElseThrow().isZero());
        }
    }

    private static void roundTrip(boolean sealed, boolean formPost) throws Exception {
        try (Provider provider = new Provider()) {
            BrowserSessions sessions = new BrowserSessions(Clock.systemUTC(), 4, BrowserSessions.SESSION_CHARGE_BYTES);
            SafeViews views = new SafeViews(LocalSecrets.randomBytes());
            PlaygroundOidc oidc = new PlaygroundOidc(sessions, views, Clock.systemUTC());
            PlaygroundConfig config = provider.config();
            BrowserSessions.Session original = sessions.begin();
            OidcClient client = config.oidcClient(HttpClient.newHttpClient());
            Response redirect = oidc.begin(config, client, original, sealed, formPost, true);
            assertEquals(302, redirect.getStatusCode());
            assertEquals(List.of("no-referrer"), redirect.getHeaders().get("Referrer-Policy"));
            URI auth = URI.create(redirect.getHeaders().get("Location").iterator().next());
            Map<String, String> parameters = Provider.parameters(auth.getRawQuery());
            provider.nonce = parameters.get("nonce");
            assertNotNull(provider.nonce);
            assertEquals("S256", parameters.get("code_challenge_method"));
            ResponseCookie cookie = redirect.getCookies().iterator().next();
            Instant pendingExpires = original.flow.expires;
            String callback = "code=synthetic-code&state=" + Provider.escape(parameters.get("state"))
                    + "&iss=" + Provider.escape(provider.issuer);
            Map<String, List<String>> headers = new java.util.LinkedHashMap<>();
            headers.put("Host", List.of("localhost:8443"));
            headers.put("Cookie", List.of(BrowserSessions.COOKIE + "=" + original.id + "; " + cookie.getName() + "=" + cookie.getValue().orElseThrow()));
            if (formPost) {
                headers.put("Origin", List.of(provider.issuer));
                headers.put("Content-Type", List.of("application/x-www-form-urlencoded"));
            }
            Request request = Request.withRawUrl(formPost ? HttpMethod.POST : HttpMethod.GET,
                    formPost ? "/oidc/callback" : "/oidc/callback?" + callback).headers(headers)
                    .body(formPost ? callback.getBytes(StandardCharsets.UTF_8) : null).build();
            Response head = oidc.callback(Request.withRawUrl(HttpMethod.HEAD,
                    "/oidc/callback?" + callback).headers(headers).build());
            assertEquals(405, head.getStatusCode());
            assertNotNull(original.flow);
            assertEquals(0, provider.posts.get());
            Response completed = oidc.callback(request);
            assertEquals(302, completed.getStatusCode());
            assertEquals(List.of("no-referrer"), completed.getHeaders().get("Referrer-Policy"));
            assertEquals(1, provider.posts.get());
            ResponseCookie rotatedCookie = completed.getCookies().stream().filter(c -> c.getName().equals(BrowserSessions.COOKIE)).findFirst().orElseThrow();
            String rotatedId = rotatedCookie.getValue().orElseThrow();
            assertNotEquals(original.id, rotatedId);
            assertTrue(sessions.find(Request.withPath(HttpMethod.GET, "/").headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + original.id))).build()).isEmpty());
            BrowserSessions.Session rotated = sessions.find(Request.withPath(HttpMethod.GET, "/").headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + rotatedId))).build()).orElseThrow();
            assertNotNull(rotated.identity); assertNotNull(rotated.journal);
            assertEquals(409, oidc.begin(config, client, rotated, sealed, formPost, true).getStatusCode());
            assertEquals(pendingExpires, rotated.journal.expires);
            assertEquals(BrowserSessions.SESSION_CHARGE_BYTES, sessions.chargedBytes());
            assertThrows(IllegalStateException.class, sessions::begin); // fixed charge already covers this identity+journal
            assertFalse(rotated.identity.toJson().contains("synthetic-private-subject"));
            assertFalse(BrowserSessions.csrfMatches(rotated, original.csrf));
            JsonObject replayed = oidc.replay(rotated);
            if (sealed) {
                assertEquals(2, provider.posts.get());
                assertTrue(replayed.toJson().contains("AS rejected single-use authorization code"), replayed.toJson());
            } else {
                assertEquals(1, provider.posts.get());
                assertTrue(replayed.toJson().contains("Rejected by normal callback validation"));
            }
            assertTrue(oidc.replay(rotated).toJson().contains("unavailable"));
            assertNull(rotated.journal);
            assertTrue(completed.getCookies().stream().anyMatch(c -> c.getName().equals(cookie.getName()) && c.getMaxAge().orElseThrow().isZero()));
        }
    }

    @Test void pendingStoreOutageClearsPendingCookieAndJournalWithoutIssuingTokens() throws Exception {
        try (Provider provider = new Provider()) {
            Clock clock = Clock.systemUTC();
            BrowserSessions sessions = new BrowserSessions(clock, 2);
            PendingAuthorizationStore offlineOnConsume = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state,
                        @NonNull String data, @NonNull Instant until, @NonNull Duration remaining) {
                    return PendingAuthorizationSaveResult.SAVED;
                }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                        @NonNull Duration remaining) {
                    throw new IllegalStateException("Store unavailable");
                }
            };
            var oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock, offlineOnConsume);
            var config = provider.config();
            var session = sessions.begin();
            var client = config.oidcClient(HttpClient.newHttpClient());
            Response redirect = oidc.begin(config, client, session, false, false, true);
            URI auth = URI.create(redirect.getHeaders().get("Location").iterator().next());
            String state = Provider.parameters(auth.getRawQuery()).get("state");
            ResponseCookie pending = redirect.getCookies().iterator().next();
            Response completed = oidc.callback(Request.withRawUrl(HttpMethod.GET,
                    "/oidc/callback?code=synthetic-code&state=" + Provider.escape(state)
                    + "&iss=" + Provider.escape(provider.issuer)).headers(Map.of("Cookie", List.of(
                            BrowserSessions.COOKIE + "=" + session.id + "; " + pending.getName() + "="
                            + pending.getValue().orElseThrow()))).build());
            assertEquals(503, completed.getStatusCode());
            assertTrue(completed.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(pending.getName())
                    && cookie.getMaxAge().filter(Duration::isZero).isPresent()));
            assertEquals(0, provider.posts.get());
            assertNull(session.identity);
            assertNull(session.flow);
            assertNull(session.journal);
        }
    }

    @Test void replayJournalIsOptInBoundedAndExpiresAtOriginalPendingLifetime() throws Exception {
        try (Provider provider = new Provider()) {
            BrowserSessionsTests.MutableClock clock = new BrowserSessionsTests.MutableClock();
            BrowserSessions sessions = new BrowserSessions(clock, 2);
            PlaygroundOidc oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), clock);
            BrowserSessions.Session session = sessions.begin();
            OidcClient client = OidcClient.withIssuer(provider.issuer).clientId("synthetic-client")
                    .redirectUri(provider.config().callbackUri()).allowInsecureLoopback(true).clock(clock)
                    .pendingAuthorizationLifetime(java.time.Duration.ofMinutes(3)).build();
            PlaygroundConfig disabled = new PlaygroundConfig(provider.config().origin, provider.issuer, "synthetic-client", "none",
                    "synthetic-client", "none", "jwt", true, false, 8080, 8081);
            assertEquals(302, oidc.begin(disabled, client, session, false, false, true).getStatusCode());
            assertFalse(session.flow.capture);
            assertEquals(clock.instant().plusSeconds(180), session.flow.expires);
            clock.now = session.flow.expires;
            sessions.cleanup();
            assertNull(session.flow);
            assertNull(session.journal);
        }
    }

    @Test void wrongBrowserAndMissingFlowCookieCannotTriggerTokenPostOrCreateJournal() throws Exception {
        try (Provider provider = new Provider()) {
            BrowserSessions sessions = new BrowserSessions(Clock.systemUTC(), 4);
            PlaygroundOidc oidc = new PlaygroundOidc(sessions, new SafeViews(LocalSecrets.randomBytes()), Clock.systemUTC());
            BrowserSessions.Session original = sessions.begin();
            BrowserSessions.Session foreign = sessions.begin();
            PlaygroundConfig config = provider.config();
            Response redirect = oidc.begin(config, config.oidcClient(HttpClient.newHttpClient()), original, false, false, true);
            Map<String, String> fields = Provider.parameters(URI.create(redirect.getHeaders().get("Location").iterator().next()).getRawQuery());
            String path = "/oidc/callback?code=synthetic-code&state=" + Provider.escape(fields.get("state")) + "&iss=" + Provider.escape(provider.issuer);
            Request wrongBrowser = Request.withRawUrl(HttpMethod.GET, path).headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + foreign.id))).build();
            Response rejectedCallback = oidc.callback(wrongBrowser);
            assertEquals(400, rejectedCallback.getStatusCode());
            assertEquals(List.of("no-referrer"), rejectedCallback.getHeaders().get("Referrer-Policy"));
            ResponseCookie flowCookie = redirect.getCookies().iterator().next();
            String duplicate = BrowserSessions.COOKIE + "=" + original.id + "; " + flowCookie.getName() + "=" + flowCookie.getValue().orElseThrow()
                    + "; " + flowCookie.getName() + "=" + flowCookie.getValue().orElseThrow();
            assertEquals(400, oidc.callback(Request.withRawUrl(HttpMethod.GET, path).headers(Map.of("Cookie", List.of(duplicate))).build()).getStatusCode());
            assertEquals(0, provider.posts.get());
            Request missingCookie = Request.withRawUrl(HttpMethod.GET, path).headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + original.id))).build();
            assertEquals(400, oidc.callback(missingCookie).getStatusCode());
            assertEquals(0, provider.posts.get()); assertNull(original.journal); assertNull(foreign.journal);
        }
    }

    static final class Provider implements AutoCloseable {
        final com.sun.net.httpserver.HttpServer server;
        final PlaygroundAdmissionTests.Fixtures signing;
        final String issuer;
        final AtomicInteger posts = new AtomicInteger();
        final AtomicInteger requests = new AtomicInteger();
        final AtomicInteger introspectionPosts = new AtomicInteger();
        volatile String introspectionAudience = "https://localhost:8443/mcp";
        volatile boolean active = true;
        volatile boolean introspectionUnavailable = false;
        volatile String authorizationOrigin;
        String nonce = "unset";
        Provider() throws Exception {
            signing = new PlaygroundAdmissionTests.Fixtures();
            server = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), 0), 0);
            issuer = "http://127.0.0.1:" + server.getAddress().getPort();
            authorizationOrigin = issuer;
            server.createContext("/", this::handle);
            server.start();
        }
        @NonNull PlaygroundConfig config() {
            return new PlaygroundConfig(URI.create("https://localhost:8443"), issuer, "synthetic-client", "none", "synthetic-client", "none", "jwt", true, true, 8080, 8081);
        }
        private void handle(@NonNull HttpExchange exchange) throws IOException {
            requests.incrementAndGet();
            try {
                String path = exchange.getRequestURI().getPath();
                String body;
                int status = 200;
                if (path.equals("/.well-known/oauth-authorization-server")) {
                    body = "{\"issuer\":\"" + issuer + "\",\"token_endpoint\":\"" + issuer + "/token\",\"introspection_endpoint\":\"" + issuer + "/introspect\","
                            + "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"],\"introspection_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
                } else if (path.equals("/introspect")) {
                    introspectionPosts.incrementAndGet();
                    byte[] input = exchange.getRequestBody().readNBytes(4097);
                    if (input.length > 4096 || !parameters(new String(input, StandardCharsets.UTF_8)).getOrDefault("token", "").equals("synthetic-opaque")
                            || exchange.getRequestHeaders().getFirst("Authorization") == null)
                        throw new IllegalArgumentException("Synthetic introspection binding.");
                    if (introspectionUnavailable) { status = 503; body = "{}"; }
                    else body = JsonObject.builder().put("active", active).put("iss", issuer).put("aud", introspectionAudience)
                            .put("sub", "synthetic-private-subject").put("client_id", "synthetic-client").put("token_type", "Bearer")
                            .put("scope", "mcp:discover mcp:whoami").build().toJson();
                } else if (path.equals("/.well-known/openid-configuration")) {
                    body = "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + authorizationOrigin + "/auth\",\"token_endpoint\":\"" + issuer + "/token\",\"jwks_uri\":\"" + issuer + "/jwks\","
                            + "\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"RS256\"],\"token_endpoint_auth_methods_supported\":[\"none\"],"
                            + "\"code_challenge_methods_supported\":[\"S256\"],\"authorization_response_iss_parameter_supported\":true}";
                } else if (path.equals("/jwks")) body = signing.jwks();
                else if (path.equals("/token")) {
                    byte[] input = exchange.getRequestBody().readNBytes(4097);
                    if (input.length > 4096) throw new IllegalArgumentException("Synthetic request cap.");
                    Map<String, String> parameters = parameters(new String(input, StandardCharsets.UTF_8));
                    if (!parameters.containsKey("code_verifier") || !parameters.getOrDefault("code", "").equals("synthetic-code")) throw new IllegalArgumentException("Synthetic code binding.");
                    if (posts.incrementAndGet() > 1) { status = 400; body = "{\"error\":\"invalid_grant\"}"; }
                    else {
                        String id = signing.sign("{\"alg\":\"RS256\",\"kid\":\"synthetic\"}", JsonObject.builder()
                                .put("iss", issuer).put("aud", "synthetic-client").put("sub", "synthetic-private-subject")
                                .put("iat", Instant.now().getEpochSecond()).put("exp", Instant.now().plusSeconds(60).getEpochSecond())
                                .put("nonce", nonce).build().toJson());
                        body = JsonObject.builder().put("access_token", "synthetic-access-token").put("token_type", "Bearer")
                                .put("expires_in", 60L).put("id_token", id).build().toJson();
                    }
                } else { status = 404; body = "{}"; }
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, bytes.length); exchange.getResponseBody().write(bytes);
            } catch (Exception failure) {
                byte[] bytes = "{}".getBytes(StandardCharsets.US_ASCII);
                exchange.sendResponseHeaders(500, bytes.length); exchange.getResponseBody().write(bytes);
            } finally { exchange.close(); }
        }
        static @NonNull Map<@NonNull String, @NonNull String> parameters(@NonNull String raw) {
            Map<String, String> values = new java.util.LinkedHashMap<>();
            for (String field : raw.split("&")) {
                String[] parts = field.split("=", 2);
                if (parts.length == 2) values.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8), URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
            }
            return values;
        }
        static @NonNull String escape(@NonNull String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
        @Override public void close() { server.stop(0); }
    }
}
