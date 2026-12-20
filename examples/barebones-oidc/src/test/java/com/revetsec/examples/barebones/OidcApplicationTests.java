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
package com.revetsec.examples.barebones;

import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.AuthorizationRequestOptions;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oidc.OidcClient;
import com.soklet.*;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.DynamicTest;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.function.Consumer;
import java.util.concurrent.*;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

final class OidcApplicationTests {
    static final @NonNull Instant NOW = Instant.parse("2026-10-01T12:00:00Z");

    @Test void outboundAndCallbackOriginsDefaultIndependentlyToTheIssuer() {
        URI issuer = URI.create("https://accounts.example:443/tenants/demo");
        assertEquals(URI.create("https://accounts.example"), BarebonesOidc.formPostOrigin(issuer, Map.of()));
        Map<String, String> config = Map.of("OIDC_FORM_POST_ORIGIN", ExampleLogin.LOGIN_ORIGIN.toString());
        assertEquals(ExampleLogin.LOGIN_ORIGIN, BarebonesOidc.formPostOrigin(issuer, config));
        assertEquals(Set.of(URI.create("https://accounts.example")), BarebonesOidc.authorizationOrigins(issuer, config));
        config = Map.of("OIDC_AUTHORIZATION_ORIGINS", "https://authorize.example https://broker.example");
        assertEquals(Set.of(ExampleLogin.AUTHORIZATION_ORIGIN, URI.create("https://broker.example")),
                BarebonesOidc.authorizationOrigins(issuer, config));
        assertEquals(URI.create("https://accounts.example"), BarebonesOidc.formPostOrigin(issuer, config));
    }

    @Test void providerUiConfigurationRequiresAnExactHttpsOrigin() {
        URI issuer = URI.create("https://accounts.example/tenants/demo");
        var client = OidcClient.withIssuer(issuer.toString()).clientId("synthetic-client")
                .clientAuthentication(ClientAuthentication.noneInstance())
                .redirectUri(ExampleLogin.APP_ORIGIN.resolve("/callback")).build();
        Clock clock = Clock.systemUTC();
        var store = new PendingStore(clock, 8, 262_144);
        for (String value : List.of("http://login.example", "https://login.example/", "https://login.example:443",
                "https://name@login.example", "https://login.example/path", "https://login.example?origin",
                "https://login.example#fragment", "null")) {
            URI configured = BarebonesOidc.formPostOrigin(issuer, Map.of("OIDC_FORM_POST_ORIGIN", value));
            assertThrows(IllegalArgumentException.class, () -> new OidcApplication(client,
                    ExampleLogin.APP_ORIGIN, Set.of(ExampleLogin.AUTHORIZATION_ORIGIN), configured,
                    clock, 8, store, AuthorizationRequestOptions.ResponseMode.FORM_POST));
            assertThrows(IllegalArgumentException.class, () -> new OidcApplication(client,
                    ExampleLogin.APP_ORIGIN, Set.of(configured), ExampleLogin.LOGIN_ORIGIN,
                    clock, 8, store, AuthorizationRequestOptions.ResponseMode.FORM_POST));
        }
    }

    @Test void unconfiguredAuthorizationOriginDoesNotStartOrStrandALogin() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock, URI.create("https://new.example"));
        with(login, clock, browser -> {
            var home = browser.start();
            for (int attempt = 0; attempt < 2; attempt++) {
                var result = browser.post("/login", "csrf=" + csrf(home), ExampleLogin.APP_ORIGIN.toString());
                assertEquals(503, status(result));
                assertTrue(result.getMarshaledResponse().getHeaders().getOrDefault("Location", List.of()).isEmpty());
                assertEquals(Set.of(OidcApplication.SESSION_COOKIE), browser.cookies.keySet());
            }
        });
    }

    @Test void pendingStoreFailureClearsTheCookieAndPreservesTheAnonymousSession() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        PendingStore store = new PendingStore(clock, 8, 262_144) {
            @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                    @NonNull Duration remaining) {
                throw new IllegalStateException("Store unavailable");
            }
        };
        var mode = AuthorizationRequestOptions.ResponseMode.QUERY;
        var app = login.application(8, store, mode);
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser browser = new Browser(simulator);
            Flow flow = begin(login, browser);
            String anonymous = browser.cookies.get(OidcApplication.SESSION_COOKIE);
            HttpRequestResult completed = browser.callback(flow.query, mode, null);
            assertEquals(503, status(completed));
            assertFalse(browser.cookies.containsKey(flow.cookieName));
            assertEquals(anonymous, browser.cookies.get(OidcApplication.SESSION_COOKIE));
            assertTrue(body(browser.get("/")).contains("Signed out"));
            assertEquals(0, login.tokenPosts.get());
            assertEquals(302, status(browser.post("/login", "csrf=" + csrf(browser.get("/")),
                    ExampleLogin.APP_ORIGIN.toString())));
        });
    }

    @Test void secondTabCannotBeginAnotherLoginWhileTheFirstCallbackIsCompleting() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        CountDownLatch consuming = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        PendingStore store = new PendingStore(clock, 8, 262_144) {
            @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding,
                    @NonNull String state, @NonNull Duration remaining) {
                consuming.countDown();
                try {
                    assertTrue(resume.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(interrupted);
                }
                return super.consume(binding, state, remaining);
            }
        };
        var mode = AuthorizationRequestOptions.ResponseMode.QUERY;
        SokletSimulator.run(login.application(8, store, mode).configuration(18080), simulator -> {
            Browser first = new Browser(simulator);
            Flow flow = begin(login, first);
            Browser second = new Browser(simulator);
            second.cookies.putAll(first.cookies);
            String csrfValue = csrf(second.get("/"));
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<HttpRequestResult> callback = worker.submit(() -> first.callback(flow.query, mode, null));
                assertTrue(consuming.await(5, TimeUnit.SECONDS));
                HttpRequestResult secondLogin = second.post("/login", "csrf=" + csrfValue,
                        ExampleLogin.APP_ORIGIN.toString());
                assertEquals(409, status(secondLogin));
                assertTrue(secondLogin.getMarshaledResponse().getCookies().isEmpty());
                resume.countDown();
                assertEquals(302, status(callback.get(5, TimeUnit.SECONDS)));
                assertEquals(1, login.tokenPosts.get());
            } catch (Exception failure) {
                throw new AssertionError(failure);
            } finally {
                resume.countDown();
                worker.shutdownNow();
            }
        });
    }

    @TestFactory
    @NonNull Stream<@NonNull DynamicTest> realSignedOidcCompletesBothDeliveryModesAndRotatesSession() {
        return Stream.of(AuthorizationRequestOptions.ResponseMode.QUERY, AuthorizationRequestOptions.ResponseMode.FORM_POST)
                .map(mode -> DynamicTest.dynamicTest(mode.name(), () -> {
                    MutableClock clock = new MutableClock();
                    ExampleLogin login = new ExampleLogin(clock);
                    OidcApplication app = login.application(8, 8, mode);
                    SokletSimulator.run(app.configuration(18080), simulator -> {
                        Browser browser = new Browser(simulator);
                        Flow flow = begin(login, browser);
                        assertEquals(405, status(browser.send(HttpMethod.HEAD, "/callback?" + flow.query, null, Map.of())));
                        assertEquals(0, login.tokenPosts.get());
                        String oldSession = browser.cookies.get(OidcApplication.SESSION_COOKIE);
                        Map<String, List<String>> origin = mode == AuthorizationRequestOptions.ResponseMode.FORM_POST
                                ? Map.of("Origin", List.of(ExampleLogin.LOGIN_ORIGIN.toString())) : Map.of();
                        String csp = browser.get("/").getMarshaledResponse().getHeaders().get("Content-Security-Policy")
                                .iterator().next();
                        assertTrue(csp.contains("form-action 'self' " + ExampleLogin.AUTHORIZATION_ORIGIN + ";"));
                        assertFalse(csp.contains(ExampleLogin.LOGIN_ORIGIN.toString()));
                        HttpRequestResult completed = browser.callback(flow.query, mode, origin);
                        assertEquals(302, status(completed));
                        assertEquals(List.of("no-referrer"), completed.getMarshaledResponse().getHeaders().get("Referrer-Policy"));
                        assertEquals("https://localhost:8443/", location(completed).toString());
                        assertNotEquals(oldSession, browser.cookies.get(OidcApplication.SESSION_COOKIE));
                        assertFalse(browser.cookies.containsKey(flow.cookieName));
                        assertEquals(1, login.tokenPosts.get()); assertEquals(1, login.keyGets.get());
                        String html = body(browser.get("/"));
                        assertTrue(html.contains("Signed in as user-"));
                        assertTrue(html.contains(ExampleLogin.ISSUER.toString()));
                        assertFalse(html.contains(ExampleLogin.SUBJECT), "Raw identity appeared in the page");
                        // Codes, states and refresh tokens are opaque values of this length, and signed tokens are longer.
                        assertEquals(Set.of(csrf(browser.get("/"))), Pattern.compile("[A-Za-z0-9_-]{43,}").matcher(html)
                                .results().map(MatchResult::group).collect(Collectors.toSet()),
                                "Only the CSRF token may look like a credential in the page");
                        HttpRequestResult replay = browser.callback(flow.query, mode, null);
                        assertEquals(400, status(replay)); assertEquals(1, login.tokenPosts.get());
                        Browser stale = new Browser(simulator); stale.cookies.put(OidcApplication.SESSION_COOKIE, oldSession);
                        assertTrue(body(stale.get("/")).contains("Signed out"));
                        HttpRequestResult home = browser.get("/");
                        assertEquals(302, status(browser.post("/logout", "csrf=" + csrf(home), "https://localhost:8443")));
                        assertFalse(browser.cookies.containsKey(OidcApplication.SESSION_COOKIE));
                        assertTrue(body(browser.get("/")).contains("Signed out"));
                    });
                }));
    }

    @TestFactory
    @NonNull Stream<@NonNull DynamicTest> normalOidcRejectsInvalidIdentityWithoutCreatingAppSession() {
        return Map.of("wrong nonce", JwtClaimsSet.builder().claim("nonce", "TEST-ONLY-other-nonce"),
                "no nonce", JwtClaimsSet.builder().claimNull("nonce"),
                "wrong issuer", JwtClaimsSet.builder().issuer("https://attacker.example"),
                "wrong audience", JwtClaimsSet.builder().audiences(List.of("attacker-client")),
                "expired", JwtClaimsSet.builder().expiresAt(NOW.minusSeconds(1))).entrySet().stream()
                .map(claims -> DynamicTest.dynamicTest(claims.getKey(), () -> {
                    MutableClock clock = new MutableClock();
                    ExampleLogin login = new ExampleLogin(clock);
                    with(login, clock, browser -> {
                        Flow flow = begin(login, browser, claims.getValue());
                        String original = browser.cookies.get(OidcApplication.SESSION_COOKIE);
                        HttpRequestResult rejected = browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null);
                        assertEquals(400, status(rejected)); assertEquals("Sign in failed", body(rejected));
                        assertEquals(original, browser.cookies.get(OidcApplication.SESSION_COOKIE));
                        assertFalse(browser.cookies.containsKey(flow.cookieName));
                        assertTrue(body(browser.get("/")).contains("Signed out"));
                        assertEquals(1, login.tokenPosts.get());
                        assertEquals(400, status(browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
                        assertEquals(1, login.tokenPosts.get());
                    });
                }));
    }

    @TestFactory
    @NonNull Stream<@NonNull DynamicTest> rawCallbackAndBrowserBindingRejectBeforeTokenPost() {
        return Stream.of("state", "duplicate", "malformed", "missing-binding", "wrong-binding", "wrong-session",
                "wrong-origin", "wrong-host", "mode", "post-query", "post-type")
                .map(name -> DynamicTest.dynamicTest(name, () -> {
                    MutableClock clock = new MutableClock();
                    ExampleLogin login = new ExampleLogin(clock);
                    with(login, clock, browser -> {
                        Flow flow = begin(login, browser);
                        String query = flow.query;
                        AuthorizationRequestOptions.ResponseMode mode = AuthorizationRequestOptions.ResponseMode.QUERY;
                        Map<String, List<String>> extra = new HashMap<>();
                        switch (name) {
                            case "state" -> query = "state=wrong&code=TEST-ONLY-code-1";
                            case "duplicate" -> query += "&state=duplicate";
                            case "malformed" -> { query += "&x=%GG"; mode = AuthorizationRequestOptions.ResponseMode.FORM_POST; }
                            case "missing-binding" -> browser.cookies.remove(flow.cookieName);
                            case "wrong-binding" -> browser.cookies.put(flow.cookieName, "A".repeat(43));
                            case "wrong-session" -> browser.cookies.put(OidcApplication.SESSION_COOKIE, "B".repeat(43));
                            case "wrong-origin" -> extra.put("Origin", List.of("https://attacker.example"));
                            case "wrong-host" -> extra.put("Host", List.of("attacker.example"));
                            case "mode" -> mode = AuthorizationRequestOptions.ResponseMode.FORM_POST;
                            case "post-query" -> mode = AuthorizationRequestOptions.ResponseMode.FORM_POST;
                            case "post-type" -> { mode = AuthorizationRequestOptions.ResponseMode.FORM_POST;
                                extra.put("Content-Type", List.of("text/plain")); }
                            default -> throw new IllegalStateException("Unknown test case");
                        }
                        HttpRequestResult response = name.equals("post-query")
                                ? browser.send(HttpMethod.POST, "/callback?code=query-conflict", query,
                                        Map.of("Content-Type", List.of("application/x-www-form-urlencoded")))
                                : browser.callback(query, mode, extra);
                        assertEquals(400, status(response));
                        assertEquals(name.equals("wrong-host") ? "Invalid request" : "Sign in failed", body(response));
                        assertEquals(0, login.tokenPosts.get()); assertEquals(1, login.keyGets.get()); // warmUp only
                    });
                }));
    }

    /** A provider page sent with Referrer-Policy: no-referrer posts its form with the literal Origin "null". */
    @Test void formPostFromANoReferrerProviderPageCompletesTheLogin() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        var mode = AuthorizationRequestOptions.ResponseMode.FORM_POST;
        SokletSimulator.run(login.application(8, 8, mode).configuration(18080), simulator -> {
            Browser browser = new Browser(simulator);
            Flow flow = begin(login, browser);
            for (List<String> refused : List.of(List.of("null", "null"), List.of("NULL"), List.of(""),
                    List.of("null", ExampleLogin.LOGIN_ORIGIN.toString()), List.of("https://attacker.example"),
                    List.of(ExampleLogin.LOGIN_ORIGIN.toString(), ExampleLogin.LOGIN_ORIGIN.toString())))
                assertEquals(400, status(browser.callback(flow.query, mode, Map.of("Origin", refused))), refused.toString());
            assertEquals(400, status(browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY,
                    Map.of("Origin", List.of("null")))));
            Map<String, List<String>> opaque = Map.of("Origin", List.of("null"), "Sec-Fetch-Site", List.of("cross-site"));
            assertEquals(400, status(browser.callback("state=wrong&code=TEST-ONLY-code-1", mode, opaque)));
            Browser other = new Browser(simulator); other.start();
            assertEquals(400, status(other.callback(flow.query, mode, opaque)));
            assertEquals(0, login.tokenPosts.get());
            assertEquals(302, status(browser.callback(flow.query, mode, opaque)));
            assertEquals(1, login.tokenPosts.get());
            HttpRequestResult home = browser.get("/");
            assertTrue(body(home).contains("Signed in as user-"));
            assertEquals(403, status(browser.post("/logout", "csrf=" + csrf(home), "null")));
            assertTrue(body(browser.get("/")).contains("Signed in as user-"));
            HttpRequestResult anonymous = other.get("/");
            assertEquals(403, status(other.post("/login", "csrf=" + csrf(anonymous), "null")));
        });
    }

    /** Other applications on the host choose these names and values, such as Google's JSON-valued g_state. */
    @Test void unrelatedAndLongCookiesDoNotHideTheSessionOrBindingCookie() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        with(login, clock, browser -> {
            browser.cookies.put("g_state", "{\"i_l\":0,\"i_ll\":1765843200000}");
            browser.cookies.put("prefs", "a,b"); browser.cookies.put("name", "caf\u00c3\u00a9");
            browser.cookies.put("long", "x".repeat(12_000));
            Flow flow = begin(login, browser);
            String session = OidcApplication.SESSION_COOKIE + "=" + browser.cookies.get(OidcApplication.SESSION_COOKIE);
            String binding = flow.cookieName + "=" + browser.cookies.get(flow.cookieName);
            for (String refused : List.of(session + "; " + binding + "; g_state={\"i_l\":0}; " + binding,
                    session + "; " + session + "; " + binding, session + "; " + binding + "; x=" + "x".repeat(16_384)))
                assertEquals(400, status(browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY,
                        Map.of("Cookie", List.of(refused)))));
            assertEquals(0, login.tokenPosts.get());
            assertEquals(302, status(browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertTrue(body(browser.get("/")).contains("Signed in as user-"));
        });
    }

    @Test void listenerAcceptsAnOrdinaryLongCookieHeaderAndStillBoundsIt() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(8, 8, AuthorizationRequestOptions.ResponseMode.QUERY);
        int port;
        try (var available = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) { port = available.getLocalPort(); }
        Soklet.run(app.configuration(port), () -> {
            assertEquals(200, home(port, "g_state={\"i_l\":0}; long=" + "x".repeat(16_000)));
            assertEquals(431, home(port, "long=" + "x".repeat(32_768)));
        });
    }

    private static int home(int port, @NonNull String cookies) throws Exception {
        try (var socket = new java.net.Socket(java.net.InetAddress.getByName("127.0.0.1"), port)) {
            socket.setSoTimeout(5000);
            socket.getOutputStream().write(("GET / HTTP/1.1\r\nHost: localhost:8443\r\nCookie: " + cookies
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            String status = new String(socket.getInputStream().readNBytes(12), StandardCharsets.US_ASCII);
            assertTrue(status.matches("HTTP/1\\.1 [0-9]{3}"), status);
            return Integer.parseInt(status.substring(9));
        }
    }

    @Test
    void mutatingRoutesRequireExactHostOriginCsrfAndUnambiguousRawForm() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        with(login, clock, browser -> {
            HttpRequestResult home = browser.start(); String csrf = csrf(home);
            assertEquals(403, status(browser.post("/login", "csrf=" + csrf, null)));
            assertEquals(403, status(browser.post("/login", "csrf=" + csrf, "https://attacker.example")));
            assertEquals(403, status(browser.post("/login", "csrf=wrong", "https://localhost:8443")));
            assertEquals(403, status(browser.post("/login", "csrf=" + csrf + "&csrf=" + csrf, "https://localhost:8443")));
            assertEquals(403, status(browser.post("/login?extra=1", "csrf=" + csrf, "https://localhost:8443")));
            assertEquals(400, status(browser.send(HttpMethod.GET, "/", null, Map.of("Host", List.of("attacker.example")))));
            assertEquals(400, status(browser.send(HttpMethod.GET, "/", null, Map.of("Host", List.of("localhost:8443", "attacker.example")))));
            assertEquals(403, status(browser.post("/logout", "csrf=" + csrf, "https://attacker.example")));
            assertEquals(0, login.tokenPosts.get());
            HttpRequestResult valid = browser.post("/login", "csrf=" + csrf, "https://localhost:8443");
            assertEquals(302, status(valid));
            assertEquals(302, status(browser.post("/logout", "csrf=" + csrf, "https://localhost:8443")));
            assertTrue(browser.cookies.isEmpty());
            assertEquals(0, login.tokenPosts.get());
        });
    }

    @Test
    void requestExpiryCleanupRejectsPendingAndSessionWithoutTokenPost() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        with(login, clock, browser -> {
            Flow flow = begin(login, browser);
            clock.advance(Duration.ofMinutes(5));
            assertEquals(400, status(browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertEquals(0, login.tokenPosts.get());
            Flow second = begin(login, browser);
            clock.advance(Duration.ofMinutes(30));
            assertEquals(400, status(browser.callback(second.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertEquals(0, login.tokenPosts.get());
            assertTrue(body(browser.get("/")).contains("Signed out"));
        });
    }

    @Test void delayedReturnFromExpiredLoginPreservesTheCurrentLoginAndItsCookie() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        with(login, clock, browser -> {
            Flow first = begin(login, browser);
            String session = browser.cookies.get(OidcApplication.SESSION_COOKIE);
            clock.advance(Duration.ofMinutes(5));
            Flow second = begin(login, browser);
            String binding = browser.cookies.get(second.cookieName);
            var mode = AuthorizationRequestOptions.ResponseMode.QUERY;
            HttpRequestResult stale = browser.callback(first.query, mode, null);
            assertEquals(400, status(stale));
            assertTrue(stale.getMarshaledResponse().getCookies().isEmpty());
            assertEquals(session, browser.cookies.get(OidcApplication.SESSION_COOKIE));
            assertEquals(binding, browser.cookies.get(second.cookieName));
            assertEquals(0, login.tokenPosts.get());
            assertEquals(302, status(browser.callback(second.query, mode, null)));
            assertEquals(1, login.tokenPosts.get());
        });
    }

    /** Back at the login, then Sign in again: the newest attempt replaces the one that never returned. */
    @Test void abandonedLoginIsReplacedAndItsCallbackFailsWithoutDisturbingTheNewOne() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        PendingStore store = new PendingStore(clock, 8, 262_144);
        var mode = AuthorizationRequestOptions.ResponseMode.QUERY;
        SokletSimulator.run(login.application(8, store, mode).configuration(18080), simulator -> {
            Browser browser = new Browser(simulator);
            Flow abandoned = begin(login, browser);
            String abandonedBinding = browser.cookies.get(abandoned.cookieName);
            HttpRequestResult again = browser.post("/login", "csrf=" + csrf(browser.get("/")), "https://localhost:8443");
            assertEquals(302, status(again));
            assertEquals(1, store.size());
            assertFalse(browser.cookies.containsKey(abandoned.cookieName));
            Flow current = flow(login, again, JwtClaimsSet.builder());
            assertNotEquals(abandoned.cookieName, current.cookieName);
            String session = browser.cookies.get(OidcApplication.SESSION_COOKIE);
            String binding = browser.cookies.get(current.cookieName);

            // A browser that still holds the old cookie gets no further than one that lost it.
            for (String cookies : List.of("", "; " + abandoned.cookieName + "=" + abandonedBinding)) {
                HttpRequestResult late = browser.callback(abandoned.query, mode, Map.of("Cookie", List.of(
                        OidcApplication.SESSION_COOKIE + "=" + session + "; " + current.cookieName + "=" + binding + cookies)));
                assertEquals(400, status(late));
                assertEquals("Sign in failed", body(late));
                assertTrue(late.getMarshaledResponse().getCookies().isEmpty());
            }
            assertEquals(0, login.tokenPosts.get());
            assertEquals(1, store.size());
            assertEquals(302, status(browser.callback(current.query, mode, null)));
            assertEquals(1, login.tokenPosts.get());
            assertTrue(body(browser.get("/")).contains("Signed in as user-"));
        });
    }

    @Test void lateCancellationResponsePreservesTheNextLogin() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        with(login, clock, browser -> {
            var mode = AuthorizationRequestOptions.ResponseMode.QUERY;
            Flow first = begin(login, browser);
            Browser firstTab = new Browser(browser.simulator);
            firstTab.cookies.putAll(browser.cookies);
            HttpRequestResult delayed = firstTab.callback(login.cancel(first.location), mode, null);
            assertEquals(400, status(delayed));
            assertEquals(0, login.tokenPosts.get());

            Flow second = begin(login, browser);
            browser.receiveCookies(delayed);
            assertFalse(browser.cookies.containsKey(first.cookieName));
            assertEquals(302, status(browser.callback(second.query, mode, null)));
            assertEquals(1, login.tokenPosts.get());
        });
    }

    @Test
    void finiteStoresRejectNewAdmissionAndClockRegressionExpiresSessions() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(2, 1, AuthorizationRequestOptions.ResponseMode.QUERY);
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser first = new Browser(simulator); Browser second = new Browser(simulator); Browser third = new Browser(simulator);
            begin(login, first);
            HttpRequestResult home = second.start();
            assertEquals(503, status(second.post("/login", "csrf=" + csrf(home), "https://localhost:8443")));
            assertEquals(200, status(third.get("/")));
            assertEquals(503, status(third.post("/session", "begin=1", "https://localhost:8443")));
            assertEquals(0, login.tokenPosts.get());
            clock.advance(Duration.ofSeconds(-1));
            assertEquals(200, status(third.get("/")));
            assertTrue(third.cookies.isEmpty());
            assertEquals(200, status(third.start()));
        });
    }

    @Test
    void sessionByteBudgetRejectsBeforeEntryCeilingAndLogoutReturnsCapacity() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(1024, 8, AuthorizationRequestOptions.ResponseMode.QUERY);
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser last = new Browser(simulator);
            HttpRequestResult lastHome = last.start();
            for (int index = 1; index < 512; index++) assertEquals(200, status(new Browser(simulator).start()));
            assertEquals(503, status(new Browser(simulator).post("/session", "begin=1", "https://localhost:8443")));
            assertEquals(302, status(last.post("/logout", "csrf=" + csrf(lastHome), "https://localhost:8443")));
            assertEquals(200, status(new Browser(simulator).start()));
            assertEquals(0, login.tokenPosts.get());
        });
    }

    @Test
    void infrastructureFailureIsFixedAndDoesNotExposeProviderResponse() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        login.provider.failRequests(OAuthEndpoint.TOKEN, 503, "temporarily_unavailable");
        with(login, clock, browser -> {
            Flow flow = begin(login, browser);
            HttpRequestResult response = browser.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null);
            assertEquals(503, status(response)); assertEquals("Please try again later", body(response));
            assertEquals(List.of("no-referrer"), response.getMarshaledResponse().getHeaders().get("Referrer-Policy"));
            assertEquals(1, login.tokenPosts.get()); assertEquals(1, login.keyGets.get()); // warmUp only
            assertFalse(browser.cookies.containsKey(flow.cookieName));
        });
    }

    @Test
    void racingCallbacksReserveOneFlowBeforeNetworkIo() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(8, 8, AuthorizationRequestOptions.ResponseMode.QUERY);
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser original = new Browser(simulator); Flow flow = begin(login, original);
            Browser first = new Browser(simulator); first.cookies.putAll(original.cookies);
            Browser second = new Browser(simulator); second.cookies.putAll(original.cookies);
            CountDownLatch ready = new CountDownLatch(2); CountDownLatch go = new CountDownLatch(1);
            ExecutorService executor = Executors.newFixedThreadPool(2);
            try {
                Future<Integer> left = executor.submit(() -> { ready.countDown(); assertTrue(go.await(5, TimeUnit.SECONDS));
                    return status(first.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)); });
                Future<Integer> right = executor.submit(() -> { ready.countDown(); assertTrue(go.await(5, TimeUnit.SECONDS));
                    return status(second.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)); });
                assertTrue(ready.await(5, TimeUnit.SECONDS)); go.countDown();
                assertEquals(Set.of(302, 400), Set.of(left.get(10, TimeUnit.SECONDS), right.get(10, TimeUnit.SECONDS)));
                assertEquals(1, login.tokenPosts.get());
            } catch (Exception exception) { throw new AssertionError("Concurrent callback test failed", exception); }
            finally { go.countDown(); executor.shutdownNow(); }
        });
    }

    @Test
    void cookieDuplicationAndCrossBrowserFlowSwapRejectWithoutConsumingOtherFlow() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(8, 8, AuthorizationRequestOptions.ResponseMode.QUERY);
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser first = new Browser(simulator); Flow flow = begin(login, first);
            Browser second = new Browser(simulator); Flow other = begin(login, second);
            String firstBinding = first.cookies.get(flow.cookieName);
            second.cookies.put(flow.cookieName, firstBinding);
            assertEquals(400, status(second.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertEquals(0, login.tokenPosts.get());
            String duplicateCookie = OidcApplication.SESSION_COOKIE + "=" + first.cookies.get(OidcApplication.SESSION_COOKIE)
                    + "; " + OidcApplication.SESSION_COOKIE + "=" + first.cookies.get(OidcApplication.SESSION_COOKIE)
                    + "; " + flow.cookieName + "=" + firstBinding;
            assertEquals(400, status(first.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY,
                    Map.of("Cookie", List.of(duplicateCookie)))));
            assertEquals(0, login.tokenPosts.get());
            assertEquals(302, status(first.callback(flow.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertEquals(302, status(second.callback(other.query, AuthorizationRequestOptions.ResponseMode.QUERY, null)));
            assertEquals(2, login.tokenPosts.get());
        });
    }

    @Test
    void securityHeadersCookiesOriginAndListenerAreExplicit() throws Exception {
        MutableClock clock = new MutableClock();
        ExampleLogin login = new ExampleLogin(clock);
        OidcApplication app = login.application(4, 4, AuthorizationRequestOptions.ResponseMode.QUERY);
        assertTrue(app.configuration(18080).getHttpServer().isPresent());
        assertThrows(IllegalArgumentException.class, () -> app.configuration(80));
        for (String origin : List.of("http://localhost:8443", "https://0.0.0.0:8443", "https://public.example",
                "https://user@localhost:8443", "https://localhost:8443/path", "https://localhost:8443/?x=1", "https://localhost:8443/#x"))
            assertThrows(IllegalArgumentException.class, () -> OidcApplication.checkedOrigin(URI.create(origin)));
        SokletSimulator.run(app.configuration(18080), simulator -> {
            Browser browser = new Browser(simulator); HttpRequestResult admission = browser.post("/session", "begin=1", "https://localhost:8443");
            assertEquals(303, status(admission)); HttpRequestResult home = browser.get("/");
            Map<String, List<String>> headers = home.getMarshaledResponse().getHeaders();
            assertEquals(List.of("no-store"), headers.get("Cache-Control"));
            assertEquals(List.of("no-referrer"), headers.get("Referrer-Policy"));
            assertTrue(headers.get("Content-Security-Policy").iterator().next().contains("default-src 'none'"));
            ResponseCookie cookie = admission.getMarshaledResponse().getCookies().iterator().next();
            assertTrue(cookie.getName().startsWith("__Host-")); assertTrue(cookie.getSecure()); assertTrue(cookie.getHttpOnly());
            assertEquals(Optional.of("/"), cookie.getPath()); assertTrue(cookie.getDomain().isEmpty());
            assertEquals(Optional.of(ResponseCookie.SameSite.NONE), cookie.getSameSite());
            assertEquals(404, status(browser.get("/not-a-route")));
        });
    }

    private static void with(@NonNull ExampleLogin login, @NonNull MutableClock clock,
                             @NonNull Consumer<@NonNull Browser> test) {
        OidcApplication app = login.application(8, 8, AuthorizationRequestOptions.ResponseMode.QUERY);
        SokletSimulator.run(app.configuration(18080), simulator -> test.accept(new Browser(simulator)));
    }
    private static @NonNull Flow begin(@NonNull ExampleLogin login, @NonNull Browser browser) {
        return begin(login, browser, JwtClaimsSet.builder());
    }
    private static @NonNull Flow begin(@NonNull ExampleLogin login, @NonNull Browser browser,
                                       JwtClaimsSet.@NonNull Builder claims) {
        HttpRequestResult home = browser.start(); assertEquals(200, status(home));
        HttpRequestResult redirect = browser.post("/login", "csrf=" + csrf(home), "https://localhost:8443");
        assertEquals(302, status(redirect));
        assertEquals(List.of("no-referrer"), redirect.getMarshaledResponse().getHeaders().get("Referrer-Policy"));
        assertEquals(1, redirect.getMarshaledResponse().getCookies().size());
        return flow(login, redirect, claims);
    }
    private static @NonNull Flow flow(@NonNull ExampleLogin login, @NonNull HttpRequestResult redirect,
                                      JwtClaimsSet.@NonNull Builder claims) {
        var issued = redirect.getMarshaledResponse().getCookies().stream()
                .filter(cookie -> !cookie.getMaxAge().orElseThrow().isZero()).toList();
        assertEquals(1, issued.size());
        return new Flow(location(redirect), login.approve(location(redirect), claims), issued.get(0).getName());
    }
    private static int status(@NonNull HttpRequestResult response) { return response.getMarshaledResponse().getStatusCode(); }
    private static @NonNull String body(@NonNull HttpRequestResult response) {
        if (response.getResponse().isPresent()) return response.getResponse().orElseThrow().getBody().orElseThrow().toString();
        return new String(((MarshaledResponseBody.Bytes) response.getMarshaledResponse().getBody().orElseThrow()).getBytes(), StandardCharsets.UTF_8);
    }
    private static @NonNull String csrf(@NonNull HttpRequestResult home) {
        var matcher = Pattern.compile("name=\"csrf\" value=\"([A-Za-z0-9_-]{43})\"").matcher(body(home));
        assertTrue(matcher.find()); return matcher.group(1);
    }
    private static @NonNull URI location(@NonNull HttpRequestResult result) {
        return URI.create(result.getMarshaledResponse().getHeaders().get("Location").iterator().next());
    }
    private record Flow(@NonNull URI location, @NonNull String query, @NonNull String cookieName) {}
    static final class MutableClock extends Clock {
        private @NonNull Instant now = NOW;
        synchronized void advance(@NonNull Duration duration) { this.now = this.now.plus(duration); }
        @Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return Clock.fixed(instant(), zone); }
        @Override public synchronized @NonNull Instant instant() { return this.now; }
    }
    private static final class Browser {
        final @NonNull Simulator simulator;
        final @NonNull Map<@NonNull String, @NonNull String> cookies = new HashMap<>();
        Browser(@NonNull Simulator simulator) { this.simulator = simulator; }
        @NonNull HttpRequestResult start() {
            assertEquals(303, status(post("/session", "begin=1", "https://localhost:8443")));
            return get("/");
        }
        @NonNull HttpRequestResult get(@NonNull String path) { return send(HttpMethod.GET, path, null, Map.of()); }
        @NonNull HttpRequestResult post(@NonNull String path, @NonNull String body, @Nullable String origin) {
            Map<String, List<String>> headers = new HashMap<>();
            headers.put("Content-Type", List.of("application/x-www-form-urlencoded"));
            if (origin != null) headers.put("Origin", List.of(origin));
            return send(HttpMethod.POST, path, body, headers);
        }
        @NonNull HttpRequestResult callback(@NonNull String query, AuthorizationRequestOptions.@NonNull ResponseMode mode,
                                            @Nullable Map<@NonNull String, @NonNull List<@NonNull String>> overrides) {
            Map<String, List<String>> headers = new HashMap<>();
            if (mode == AuthorizationRequestOptions.ResponseMode.FORM_POST)
                headers.put("Content-Type", List.of("application/x-www-form-urlencoded"));
            if (overrides != null) headers.putAll(overrides);
            return mode == AuthorizationRequestOptions.ResponseMode.QUERY ? send(HttpMethod.GET, "/callback?" + query, null, headers)
                    : send(HttpMethod.POST, "/callback", query, headers);
        }
        @NonNull HttpRequestResult send(@NonNull HttpMethod method, @NonNull String path, @Nullable String body,
                                        @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> overrides) {
            Map<String, List<String>> headers = new HashMap<>(); headers.put("Host", List.of("localhost:8443"));
            if (!this.cookies.isEmpty()) headers.put("Cookie", List.of(String.join("; ", this.cookies.entrySet().stream()
                    .map(entry -> entry.getKey() + "=" + entry.getValue()).toList())));
            headers.putAll(overrides);
            Request.RawBuilder builder = Request.withRawUrl(method, path).headers(headers);
            if (body != null) builder.body(body.getBytes(StandardCharsets.UTF_8));
            HttpRequestResult response = this.simulator.performHttpRequest(builder.build());
            receiveCookies(response);
            return response;
        }
        void receiveCookies(@NonNull HttpRequestResult response) {
            for (ResponseCookie cookie : response.getMarshaledResponse().getCookies()) {
                if (cookie.getMaxAge().map(Duration::isZero).orElse(false)) this.cookies.remove(cookie.getName());
                else this.cookies.put(cookie.getName(), cookie.getValue().orElseThrow());
            }
        }
    }
}
