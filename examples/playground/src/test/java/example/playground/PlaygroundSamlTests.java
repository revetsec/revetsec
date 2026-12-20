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

import com.revetsec.saml.SamlReplayCache;
import com.revetsec.saml.SamlServiceProvider;
import com.soklet.HttpMethod;
import com.soklet.Request;
import com.soklet.Response;
import com.soklet.ResponseCookie;
import com.soklet.SokletSimulator;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.http.HttpClient;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import com.revetsec.json.JsonObject;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcProviderMetadata;
import com.revetsec.oauth.ClientAuthentication;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Deflater;
import java.util.zip.Inflater;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** The application boundary keeps metadata, browser state, and logout input separate. */
final class PlaygroundSamlTests {
    @TempDir Path directory;
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-10T00:00:00Z"), ZoneOffset.UTC);

    @Test void startupUsesASelectedTrustedMetadataFileAndPublishesSpMetadata() throws IOException {
        assertNull(PlaygroundSaml.fromEnvironment(Map.of(), PlaygroundConfig.fromEnvironment(Map.of()),
                new BrowserSessions(CLOCK, 4), new SafeViews(LocalSecrets.randomBytes()), CLOCK));
        Fixture fixture = fixture();
        Request request = Request.withPath(HttpMethod.GET, "/saml/metadata")
                .headers(Map.of("Host", List.of("localhost:8443"))).build();
        Response metadata = fixture.resources.samlMetadata(request);
        assertEquals(200, metadata.getStatusCode());
        assertTrue(metadata.getBody().orElseThrow().toString().contains("https://localhost:8443/saml/metadata"));
        assertEquals(403, fixture.resources.samlMetadata(Request.withPath(HttpMethod.GET, "/saml/metadata")
                .headers(Map.of("Host", List.of("foreign.example"))).build()).getStatusCode());
        Path metadataFile = directory.resolve("idp.xml");
        String approvedMetadata = Files.readString(metadataFile);
        Files.writeString(metadataFile, approvedMetadata.replaceAll(
                "<md:SingleLogoutService[^>]*/>", ""));
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(fixture.environment,
                fixture.config, fixture.sessions, fixture.views, CLOCK));
        Files.writeString(directory.resolve("idp.xml"), "<not-metadata/>");
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(fixture.environment,
                fixture.config, fixture.sessions, fixture.views, CLOCK));
    }

    @Test void theInstalledConnectionStopsAtTheMetadataDeadline() throws IOException {
        var clock = new MutableClock(CLOCK.instant());
        Fixture fixture = fixture(clock);
        Path path = directory.resolve("idp.xml");
        Instant expiry = clock.instant().plusSeconds(10);
        Files.writeString(path, Files.readString(path).replace("<md:EntityDescriptor ",
                "<md:EntityDescriptor validUntil='" + expiry + "' "));
        var installed = requireNonNull(PlaygroundSaml.fromEnvironment(fixture.environment, fixture.config,
                fixture.sessions, fixture.views, clock));
        assertEquals(302, installed.begin(fixture.sessions.begin()).getStatusCode());
        clock.now.set(expiry);
        assertEquals(503, installed.begin(fixture.sessions.begin()).getStatusCode());
        clock.now.set(expiry.minusSeconds(1));
        assertEquals(503, installed.begin(fixture.sessions.begin()).getStatusCode());
    }

    @Test void undatedMetadataExpiresFromItsOriginalAcquisitionIncludingAcrossRestarts() throws IOException {
        var clock = new MutableClock(CLOCK.instant());
        Fixture fixture = fixture(clock);
        var environment = new LinkedHashMap<>(fixture.environment);
        String setting = "PLAYGROUND_SAML_METADATA_ACQUIRED_AT";
        for (String invalid : List.of("", "yesterday", clock.instant().plusSeconds(1).toString())) {
            environment.put(setting, invalid);
            assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(
                    environment, fixture.config, fixture.sessions, fixture.views, clock));
        }
        environment.remove(setting);
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(
                environment, fixture.config, fixture.sessions, fixture.views, clock));
        Instant acquiredAt = clock.instant().minus(Duration.ofDays(1)).plusSeconds(1);
        environment.put(setting, acquiredAt.toString());
        var installed = requireNonNull(PlaygroundSaml.fromEnvironment(environment, fixture.config,
                fixture.sessions, fixture.views, clock));
        assertEquals(302, installed.begin(fixture.sessions.begin()).getStatusCode());
        clock.now.set(acquiredAt.plus(Duration.ofDays(1)));
        assertEquals(503, installed.begin(fixture.sessions.begin()).getStatusCode());
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(
                environment, fixture.config, fixture.sessions, fixture.views, clock));
    }

    @Test void beginWithholdsRedirectAndCookieWhenThePendingFlowExpiresBeforeSaving() throws IOException {
        Fixture fixture = fixture();
        var sessions = new BrowserSessions(Clock.offset(CLOCK, Duration.ofHours(1)), 4);
        var saml = requireNonNull(PlaygroundSaml.fromEnvironment(fixture.environment, fixture.config,
                sessions, fixture.views, CLOCK));
        var browser = sessions.begin();
        Response response = saml.begin(browser);
        assertEquals(400, response.getStatusCode());
        assertFalse(response.getHeaders().containsKey("Location"));
        assertTrue(response.getCookies().isEmpty());
        assertNull(browser.samlFlow);
    }

    @Test void beginRequiresAppCsrfAndOnlyACorrelatedAcsConsumesBrowserPendingState() throws IOException {
        Fixture fixture = fixture();
        BrowserSessions.Session session = fixture.sessions.begin();
        Request begin = form("/saml/begin", session, "csrf=" + session.csrf);
        assertEquals(403, fixture.resources.samlBegin(form("/saml/begin", session, "csrf=wrong")).getStatusCode());
        Response started = fixture.resources.samlBegin(begin);
        assertEquals(302, started.getStatusCode());
        assertTrue(started.getHeaders().get("Location").get(0).startsWith("https://idp.example.test/sso?"));
        ResponseCookie pending = started.getCookies().get(0);
        String relay = outboundRelayState(started.getHeaders().get("Location").get(0));
        assertEquals("__Host-RevetsecSamlPending-" + relay, pending.getName());
        assertTrue(pending.getSecure());
        assertTrue(pending.getHttpOnly());
        assertEquals(ResponseCookie.SameSite.NONE, pending.getSameSite().orElseThrow());

        Request malformed = Request.withPath(HttpMethod.POST, "/saml/acs")
                .headers(Map.of("Host", List.of("localhost:8443"),
                        "Origin", List.of("https://idp.example.test"),
                        "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id + "; "
                                + pending.getName() + "=" + pending.getValue().orElseThrow()),
                        "Content-Type", List.of("application/x-www-form-urlencoded")))
                .body("SAMLResponse=%25".getBytes(StandardCharsets.US_ASCII)).build();
        Response rejected = fixture.resources.samlAcs(malformed);
        assertEquals(400, rejected.getStatusCode());
        assertNull(session.identity);
        assertNotNull(session.samlFlow);
        assertTrue(rejected.getCookies().isEmpty());

        Request correlated = malformed.copy().body(("SAMLResponse=PHJlamVjdGVkLz4%3D&RelayState=" + relay)
                .getBytes(StandardCharsets.US_ASCII)).finish();
        Response terminal = fixture.resources.samlAcs(correlated);
        assertEquals(400, terminal.getStatusCode());
        assertNull(session.samlFlow);
        assertTrue(terminal.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(pending.getName())
                && cookie.getMaxAge().orElseThrow().isZero()));
        assertTrue(fixture.resources.samlAcs(correlated).getCookies().isEmpty());
    }

    @Test void delayedLoginReturnPreservesTheNextTabsCookieAndSignedLogin() throws Exception {
        MutableClock clock = new MutableClock(CLOCK.instant().minusSeconds(300));
        Fixture fixture = fixture(clock);
        BrowserSessions.Session browser = fixture.sessions.begin();
        Response first = fixture.saml.begin(browser);
        assertEquals(302, first.getStatusCode());
        Request firstReturn = signedAuthenticationCallback(browser, first);
        clock.now.set(CLOCK.instant().plusSeconds(1));
        fixture.sessions.cleanup();

        Response second = fixture.saml.begin(browser);
        assertEquals(302, second.getStatusCode());
        String firstCookie = first.getCookies().get(0).getName();
        String secondCookie = second.getCookies().get(0).getName();
        assertNotEquals(firstCookie, secondCookie);
        Request secondReturn = signedAuthenticationCallback(browser, second);
        var currentFlow = browser.samlFlow;
        // One old POST was already in flight. Another carries the browser's current cookies.
        for (Request late : List.of(firstReturn, firstReturn.copy().headers(headers ->
                headers.put("Cookie", secondReturn.getHeaders().get("Cookie"))).finish())) {
            Response ignored = fixture.resources.samlAcs(late);
            assertEquals(400, ignored.getStatusCode());
            assertTrue(ignored.getCookies().isEmpty());
            assertSame(currentFlow, browser.samlFlow);
        }
        Response signedIn = fixture.resources.samlAcs(secondReturn);
        assertEquals(302, signedIn.getStatusCode());
        assertTrue(signedIn.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(secondCookie)
                && cookie.getMaxAge().orElseThrow().isZero()));
        assertTrue(signedIn.getCookies().stream().noneMatch(cookie -> cookie.getName().equals(firstCookie)));
        assertEquals(400, fixture.resources.samlAcs(secondReturn).getStatusCode());
    }

    @Test void aNewLoginReplacesAnAbandonedOneAndItsReturnChangesNothing() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session browser = fixture.sessions.begin();
        Response abandoned = fixture.saml.begin(browser);
        String oldCookie = abandoned.getCookies().get(0).getName();
        Request late = signedAuthenticationCallback(browser, abandoned);
        Response current = fixture.saml.begin(browser);
        assertEquals(302, current.getStatusCode());
        assertTrue(current.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(oldCookie)
                && cookie.getMaxAge().orElseThrow().isZero()));
        Response kept = current.copy().cookies(current.getCookies().stream()
                .filter(cookie -> !cookie.getName().equals(oldCookie)).toList()).finish();
        Request returned = signedAuthenticationCallback(browser, kept);
        var active = browser.samlFlow;
        for (Request old : List.of(late, late.copy().headers(headers ->
                headers.put("Cookie", returned.getHeaders().get("Cookie"))).finish())) {
            Response refused = fixture.resources.samlAcs(old);
            assertEquals(400, refused.getStatusCode());
            assertTrue(refused.getCookies().isEmpty());
            assertSame(active, browser.samlFlow);
        }
        assertEquals(302, fixture.resources.samlAcs(returned).getStatusCode());
    }

    @Test void callbackRejectsForeignOriginAndMalformedLogoutWithoutChangingSession() throws IOException {
        Fixture fixture = fixture();
        BrowserSessions.Session session = fixture.sessions.begin();
        Response started = fixture.resources.samlBegin(form("/saml/begin", session, "csrf=" + session.csrf));
        assertEquals(302, started.getStatusCode());
        Request foreign = Request.withPath(HttpMethod.POST, "/saml/acs")
                .headers(Map.of("Host", List.of("localhost:8443"),
                        "Origin", List.of("https://foreign.example"),
                        "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id),
                        "Content-Type", List.of("application/x-www-form-urlencoded")))
                .body("SAMLResponse=%25".getBytes(StandardCharsets.US_ASCII)).build();
        assertEquals(403, fixture.resources.samlAcs(foreign).getStatusCode());
        assertNotNull(session.samlFlow);
        assertEquals(400, fixture.resources.samlLogoutCallback(Request.withPath(HttpMethod.GET, "/saml/slo")
                .headers(Map.of("Host", List.of("localhost:8443"))).build()).getStatusCode());
        assertNotNull(session.samlFlow);
    }

    @Test void opaqueOriginOnAcsReachesPendingAndProtocolChecks() throws IOException {
        Fixture fixture = fixture();
        BrowserSessions.Session session = fixture.sessions.begin();
        Response started = fixture.resources.samlBegin(form("/saml/begin", session, "csrf=" + session.csrf));
        assertEquals(302, started.getStatusCode());
        ResponseCookie pending = started.getCookies().get(0);
        Request malformed = Request.withPath(HttpMethod.POST, "/saml/acs")
                .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("null"),
                        "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id + "; "
                                + pending.getName() + "=" + pending.getValue().orElseThrow()),
                        "Content-Type", List.of("application/x-www-form-urlencoded")))
                .body("SAMLResponse=%25".getBytes(StandardCharsets.US_ASCII)).build();
        assertEquals(400, fixture.resources.samlAcs(malformed).getStatusCode());
        assertNull(session.identity);
        assertNotNull(session.samlFlow);
        assertEquals(400, fixture.resources.samlAcs(malformed).getStatusCode());
        assertEquals(403, fixture.resources.samlLogoutCallback(Request.withPath(HttpMethod.GET, "/saml/slo")
                .headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("null")))
                .build()).getStatusCode());
    }

    @Test void sokletRoutesDeliverMetadataAndBeginResponse() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = fixture.sessions.begin();
        SokletSimulator.run(Playground.sokletConfig(fixture.config, fixture.resources, fixture.views), simulator -> {
            Response metadata = simulator.performHttpRequest(Request.withPath(HttpMethod.GET, "/saml/metadata")
                    .headers(Map.of("Host", List.of("localhost:8443"))).build()).getResponse().orElseThrow();
            assertEquals(200, metadata.getStatusCode());
            Response begin = simulator.performHttpRequest(form("/saml/begin", session, "csrf=" + session.csrf))
                    .getResponse().orElseThrow();
            assertEquals(302, begin.getStatusCode());
            assertEquals("__Host-RevetsecSamlPending-" + outboundRelayState(begin.getHeaders().get("Location").get(0)),
                    begin.getCookies().get(0).getName());
            Response rejected = simulator.performHttpRequest(Request.withPath(HttpMethod.POST, "/saml/acs")
                    .headers(Map.of("Host", List.of("localhost:8443"),
                            "Content-Type", List.of("application/x-www-form-urlencoded")))
                    .body("SAMLResponse=%25".getBytes(StandardCharsets.US_ASCII)).build())
                    .getResponse().orElseThrow();
            assertEquals(400, rejected.getStatusCode());
        });
    }

    @Test void verifiedLogoutWithAnotherSessionIndexDoesNotEndTheBrowserSession() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session loggedIn = authenticatedSession(fixture);
        Response unmatched = fixture.resources.samlLogoutCallback(signedLogoutRequest(
                "_unmatched-playground-logout", "session-other", idpPrivateKey()));
        assertEquals(302, unmatched.getStatusCode());
        assertNotNull(loggedIn.identity);
        assertNotNull(loggedIn.samlReference);

        Response matched = fixture.resources.samlLogoutCallback(signedLogoutRequest(
                "_matched-playground-logout", "session-123", idpPrivateKey()));
        assertEquals(302, matched.getStatusCode());
        assertNull(loggedIn.identity);
        assertNull(loggedIn.samlReference);
    }

    @Test void rejectedLogoutCallbacksPreserveTheAttemptUntilAGenuineResponseSucceeds() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = authenticatedSession(fixture);
        Response started = beginLogout(fixture, session);
        PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
        String genuine = logoutResponseQuery(started, "_genuine-completion",
                "https://localhost:8443/saml/slo", "Success");
        List<String> rejected = List.of("", genuine.substring(0, genuine.indexOf("&SigAlg=")),
                genuine.substring(0, genuine.indexOf("&Signature=") + "&Signature=".length())
                        + URLEncoder.encode(Base64.getEncoder().encodeToString(new byte[256]), StandardCharsets.UTF_8),
                logoutResponseQuery(started, "_wrong-destination", "https://localhost:8443/other", "Success"));
        for (String query : rejected) {
            Response response = fixture.resources.samlLogoutCallback(logoutCallback(session, query, flow.sealed));
            assertEquals(400, response.getStatusCode());
            assertPreserved(session, flow, response);
        }
        Response completed = fixture.resources.samlLogoutCallback(logoutCallback(session, genuine, flow.sealed));
        assertEquals(302, completed.getStatusCode());
        assertNull(session.samlLogout);
        assertLogoutCookieCleared(completed, flow.relayState);
        assertNull(session.identity);
        assertNull(session.samlReference);
    }

    @Test void delayedLogoutResponseHeadersPreserveASecondLogout() throws Exception {
        for (boolean post : List.of(false, true)) {
            Fixture fixture = fixture(CLOCK, post);
            Map<String, String> jar = new LinkedHashMap<>();
            BrowserSessions.Session first = authenticatedSession(fixture);
            Response firstStart = fixture.saml.beginLogout(first);
            applyCookies(jar, firstStart);
            Request firstReturn = genuineLogoutReturn(first, firstStart, post, "_first-tab");

            BrowserSessions.Session second = authenticatedSession(fixture);
            Response secondStart = fixture.saml.beginLogout(second);
            applyCookies(jar, secondStart);
            Request secondReturn = genuineLogoutReturn(second, secondStart, post, "_second-tab");
            String firstRelay = requireNonNull(first.samlLogout).relayState;
            String secondRelay = requireNonNull(second.samlLogout).relayState;
            assertNotEquals(firstRelay, secondRelay);

            Response firstDone = fixture.resources.samlLogoutCallback(withCookies(firstReturn, jar));
            assertEquals(302, firstDone.getStatusCode());
            assertLogoutCookieCleared(firstDone, firstRelay);
            applyCookies(jar, firstDone);
            assertEquals(2, jar.size());
            Response secondDone = fixture.resources.samlLogoutCallback(withCookies(secondReturn, jar));
            assertEquals(302, secondDone.getStatusCode());
            assertLogoutCookieCleared(secondDone, secondRelay);
            applyCookies(jar, secondDone);
            assertTrue(jar.isEmpty());
        }
    }

    private static @NonNull Request genuineLogoutReturn(BrowserSessions.@NonNull Session session,
            @NonNull Response start, boolean post, @NonNull String responseId) throws Exception {
        String destination = "https://localhost:8443/saml/slo";
        assertEquals(post ? 200 : 302, start.getStatusCode());
        if (post) return postLogout(session, start, signedResponse(
                postReturnXml(start, responseId, destination, "Success"), idpPrivateKey()), postFields(start).get("RelayState"));
        return logoutCallback(session, logoutResponseQuery(start, responseId, destination, "Success"),
                requireNonNull(session.samlLogout).sealed);
    }

    private static void applyCookies(@NonNull Map<@NonNull String, @NonNull String> jar, @NonNull Response response) {
        for (ResponseCookie cookie : response.getCookies()) {
            if (cookie.getMaxAge().orElseThrow().isZero()) jar.remove(cookie.getName());
            else jar.put(cookie.getName(), cookie.getValue().orElseThrow());
        }
    }

    private static @NonNull Request withCookies(@NonNull Request request, @NonNull Map<@NonNull String, @NonNull String> jar) {
        String header = jar.entrySet().stream().map(pair -> pair.getKey() + "=" + pair.getValue())
                .collect(java.util.stream.Collectors.joining("; "));
        return request.copy().headers(headers -> headers.put("Cookie", List.of(header))).finish();
    }

    @Test void missingWrongOrDuplicatePendingCookiesDoNotBurnTheLogoutAttempt() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = authenticatedSession(fixture);
        Response started = beginLogout(fixture, session);
        PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
        String genuine = logoutResponseQuery(started, "_cookie-bound-completion",
                "https://localhost:8443/saml/slo", "Success");
        for (String cookie : List.of("", "wrong", flow.sealed + "; " + PlaygroundSaml.LOGOUT_COOKIE_PREFIX + flow.relayState + "=duplicate")) {
            Response rejected = fixture.resources.samlLogoutCallback(logoutCallback(session, genuine,
                    cookie.isEmpty() ? null : cookie));
            assertEquals(400, rejected.getStatusCode());
            assertPreserved(session, flow, rejected);
        }
        Response completed = fixture.resources.samlLogoutCallback(logoutCallback(session, genuine, flow.sealed));
        assertEquals(302, completed.getStatusCode());
        assertNull(session.samlLogout);
        assertLogoutCookieCleared(completed, flow.relayState);
    }

    @Test void verifiedNonSuccessStatusEndsTheAttemptAndClearsItsCookie() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = authenticatedSession(fixture);
        Response started = beginLogout(fixture, session);
        PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
        String query = logoutResponseQuery(started, "_non-success-completion",
                "https://localhost:8443/saml/slo", "Responder");
        Response completed = fixture.resources.samlLogoutCallback(logoutCallback(session, query, flow.sealed));
        assertEquals(400, completed.getStatusCode());
        assertTrue(completed.getBody().orElseThrow().toString().contains("unsuccessful logout"));
        assertNull(session.samlLogout);
        assertLogoutCookieCleared(completed, flow.relayState);
        assertNull(session.identity);
        assertNull(session.samlReference);
    }

    @Test void expiryRetiresTheMarkerAndOnlyARecognizedReturnClearsItsCookies() throws Exception {
        for (boolean malformed : new boolean[] {false, true}) {
            MutableClock clock = new MutableClock(CLOCK.instant());
            Fixture fixture = fixture(clock);
            BrowserSessions.Session session = authenticatedSession(fixture);
            Response started = beginLogout(fixture, session);
            PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
            String query = malformed ? "" : logoutResponseQuery(started, "_expired-completion",
                    "https://localhost:8443/saml/slo", "Success");
            clock.now.set(flow.expires);
            Response rejected = fixture.resources.samlLogoutCallback(logoutCallback(session, query, flow.sealed));
            assertEquals(400, rejected.getStatusCode());
            assertNull(session.samlLogout);
            if (malformed) assertTrue(rejected.getCookies().isEmpty());
            else assertLogoutCookieCleared(rejected, flow.relayState);
            assertNull(session.identity);
            assertNull(session.samlReference);
        }
    }

    @Test void unavailableOrUncertainReplayAdmissionPreservesStateWithoutRestoringLocalAccess() throws Exception {
        for (SamlReplayCache.MarkResult outcome : List.of(SamlReplayCache.MarkResult.UNAVAILABLE,
                SamlReplayCache.MarkResult.INDETERMINATE)) {
            Fixture fixture = fixture();
            BrowserSessions.Session session = authenticatedSession(fixture);
            Response started = beginLogout(fixture, session);
            PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
            String query = logoutResponseQuery(started, "_store-fault-completion",
                    "https://localhost:8443/saml/slo", "Success");
            Field spField = PlaygroundSaml.class.getDeclaredField("sp");
            spField.setAccessible(true);
            SamlServiceProvider sp = assertInstanceOf(SamlServiceProvider.class, spField.get(fixture.saml));
            Field replayField = SamlServiceProvider.class.getDeclaredField("replayCache");
            replayField.setAccessible(true);
            SamlReplayCache original = assertInstanceOf(SamlReplayCache.class, replayField.get(sp));
            try {
                // Inject a storage fault after genuine login/begin, at the application's completion boundary.
                replayField.set(sp, (SamlReplayCache) (key, expiry, remaining) -> outcome);
                Response failed = fixture.resources.samlLogoutCallback(logoutCallback(session, query, flow.sealed));
                assertEquals(503, failed.getStatusCode());
                assertPreserved(session, flow, failed);
            } finally {
                replayField.set(sp, original);
            }
            Response completed = fixture.resources.samlLogoutCallback(logoutCallback(session, query, flow.sealed));
            assertEquals(302, completed.getStatusCode());
            assertNull(session.samlLogout);
            assertLogoutCookieCleared(completed, flow.relayState);
            assertNull(session.identity);
            assertNull(session.samlReference);
        }
    }

    @Test void concurrentGenuineCallbacksReportOnlyOneVerifiedCompletion() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = authenticatedSession(fixture);
        Response started = beginLogout(fixture, session);
        PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
        String query = logoutResponseQuery(started, "_concurrent-completion",
                "https://localhost:8443/saml/slo", "Success");
        Request callback = logoutCallback(session, query, flow.sealed);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        CountDownLatch gate = new CountDownLatch(1);
        try {
            List<Future<Response>> responses = List.of(workers.submit(() -> {
                assertTrue(gate.await(5, TimeUnit.SECONDS));
                return fixture.resources.samlLogoutCallback(callback);
            }), workers.submit(() -> {
                assertTrue(gate.await(5, TimeUnit.SECONDS));
                return fixture.resources.samlLogoutCallback(callback);
            }));
            gate.countDown();
            int successes = 0;
            for (Future<Response> future : responses) {
                Response response = future.get(5, TimeUnit.SECONDS);
                if (response.getStatusCode() == 302) successes++;
                else assertEquals(400, response.getStatusCode());
            }
            assertEquals(1, successes);
            assertNull(session.samlLogout);
            assertNull(session.identity);
            assertNull(session.samlReference);
        } finally {
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test void postProfileIsFixedByTrustedStartupAndDefaultStillRejectsPost() throws Exception {
        Fixture defaults = fixture(); BrowserSessions.Session session = authenticatedSession(defaults);
        Request request = Request.withPath(HttpMethod.POST, "/saml/slo").headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("https://idp.example.test"), "Content-Type", List.of("application/x-www-form-urlencoded"))).body("SAMLResponse=invalid".getBytes(StandardCharsets.US_ASCII)).build();
        assertEquals(405, defaults.resources.samlLogoutCallback(request).getStatusCode()); assertNotNull(session.identity);
        Map<String, String> bad = new LinkedHashMap<>(defaults.environment); bad.put("PLAYGROUND_SAML_LOGOUT_BINDING", "POST");
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(bad, defaults.config, defaults.sessions, defaults.views, CLOCK));
        bad.put("PLAYGROUND_SAML_LOGOUT_BINDING", "post");
        Path metadata = Path.of(bad.get("PLAYGROUND_SAML_METADATA_FILE"));
        Files.writeString(metadata, Files.readString(metadata).replaceAll("<md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"[^>]*/>", ""));
        assertThrows(IllegalArgumentException.class, () -> PlaygroundSaml.fromEnvironment(bad, defaults.config, defaults.sessions, defaults.views, CLOCK));
    }

    @Test void postReturnHostileCarriersAndCorrelationsPreservePendingForGenuineNullOriginReturn() throws Exception {
        Fixture fixture = fixture(CLOCK, true); BrowserSessions.Session session = authenticatedSession(fixture);
        Response begun = fixture.resources.samlBeginLogout(form("/saml/logout", session, "csrf=" + session.csrf));
        PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout); Map<String, String> fields = postFields(begun);
        String good = signedResponse(postReturnXml(begun, "_post-hostiles", "https://localhost:8443/saml/slo", "Success"), idpPrivateKey());
        Request valid = postLogout(session, begun, good, fields.get("RelayState"));
        for (Request rejected : List.of(
                valid.copy().headers(h -> h.put("Origin", List.of("https://wrong.invalid"))).finish(),
                valid.copy().headers(h -> h.put("Origin", List.of("null", "null"))).finish())) {
            assertEquals(403, fixture.resources.samlLogoutCallback(rejected).getStatusCode()); assertSame(flow, session.samlLogout);
        }
        for (Request rejected : List.of(
                valid.copy().headers(h -> h.put("Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id))).finish(),
                valid.copy().headers(h -> h.put("Cookie", List.of(valid.getHeaders().get("Cookie").get(0), valid.getHeaders().get("Cookie").get(0)))).finish(),
                valid.copy().headers(h -> h.put("Content-Type", List.of("application/x-www-form-urlencoded", "application/x-www-form-urlencoded"))).finish(),
                valid.copy().body((new String(valid.getBody().orElseThrow(), StandardCharsets.US_ASCII) + "&%53AMLResponse=duplicate").getBytes(StandardCharsets.US_ASCII)).finish(),
                Request.withRawUrl(HttpMethod.POST, "/saml/slo?SAMLResponse=query-confusion").headers(valid.getHeaders()).body(valid.getBody().orElseThrow()).build(),
                postLogout(session, begun, signedResponse(postReturnXml(begun, "_wrong-dest", "https://localhost:8443/wrong", "Success"), idpPrivateKey()), fields.get("RelayState")),
                postLogout(session, begun, signedResponse(postReturnXml(begun, "_wrong-correlation", "https://localhost:8443/saml/slo", "Success").replaceAll("InResponseTo='[^']*'", "InResponseTo='_wrong'"), idpPrivateKey()), fields.get("RelayState")),
                postLogout(session, begun, good, "wrong-relay"),
                postLogout(session, begun, good.replace("<a:Issuer>", "<a:Issuer>tampered"), fields.get("RelayState")))) {
            assertEquals(400, fixture.resources.samlLogoutCallback(rejected).getStatusCode()); assertSame(flow, session.samlLogout); assertNull(session.identity);
        }
        String redirect = signedRedirectQuery("SAMLResponse", postReturnXml(begun, "_wrong-binding", "https://localhost:8443/saml/slo", "Success"), fields.get("RelayState"), idpPrivateKey());
        assertEquals(400, fixture.resources.samlLogoutCallback(logoutCallback(session, redirect, flow.sealed)).getStatusCode()); assertSame(flow, session.samlLogout);
        assertEquals(302, fixture.resources.samlLogoutCallback(valid.copy().headers(h -> h.put("Origin", List.of("null"))).finish()).getStatusCode());
        assertNoAccess(fixture, session);
    }

    @Test void idpInitiatedSignedPostClosesOnlyMatchingSessionAndReplayCannotCloseFreshSession() throws Exception {
        Fixture fixture = fixture(CLOCK, true); BrowserSessions.Session session = authenticatedSession(fixture);
        Request wrong = postIdpRequest("_post-wrong-session", "other-session", idpPrivateKey());
        assertEquals(200, fixture.resources.samlLogoutCallback(wrong).getStatusCode()); assertNotNull(session.identity);
        Request valid = postIdpRequest("_post-idp-close", "session-123", idpPrivateKey()).copy().headers(h -> h.put("Origin", List.of("null"))).finish();
        Request tampered = valid.copy().body(new String(valid.getBody().orElseThrow(), StandardCharsets.US_ASCII).replace("SAMLRequest=", "SAMLRequest=x").getBytes(StandardCharsets.US_ASCII)).finish();
        assertEquals(400, fixture.resources.samlLogoutCallback(tampered).getStatusCode()); assertNotNull(session.identity);
        Response closed = fixture.resources.samlLogoutCallback(valid); assertEquals(200, closed.getStatusCode());
        assertTrue(postFields(closed).containsKey("SAMLResponse")); assertNoAccess(fixture, session);
        BrowserSessions.Session fresh = authenticatedSession(fixture);
        assertEquals(400, fixture.resources.samlLogoutCallback(valid).getStatusCode()); assertNotNull(fresh.identity); assertEquals(200, protectedControl(fixture, fresh).getStatusCode());
    }

    @Test void firstLoginChecksOverlappingLogoutWithOrWithoutAnExistingProviderSession() throws Exception {
        for (boolean previouslyLoggedIn : List.of(false, true)) {
            for (String index : List.of("different-session", "session-123", "")) {
                Fixture fixture = fixture();
                BrowserSessions.Session prior = previouslyLoggedIn ? authenticatedSession(fixture) : null;
                BrowserSessions.Session browser = fixture.sessions.begin();
                Response begun = fixture.saml.begin(browser);
                assertEquals(302, begun.getStatusCode());
                Request logout = signedLogoutRequest("_overlapping-logout", index, idpPrivateKey());
                assertEquals(302, fixture.resources.samlLogoutCallback(logout).getStatusCode());
                Response callback = fixture.resources.samlAcs(signedAuthenticationCallback(browser, begun));
                if (index.equals("different-session")) {
                    assertEquals(302, callback.getStatusCode());
                    if (prior != null) assertNotNull(prior.identity);
                } else {
                    assertEquals(400, callback.getStatusCode());
                    assertNull(browser.identity);
                    assertNull(browser.samlFlow);
                    assertTrue(callback.getCookies().stream().noneMatch(c -> c.getName().equals(BrowserSessions.COOKIE)));
                    if (prior != null) assertNoAccess(fixture, prior);
                    Response fresh = fixture.saml.begin(browser);
                    assertEquals(302, fixture.resources.samlAcs(signedAuthenticationCallback(browser, fresh)).getStatusCode());
                }
            }
        }
    }

    @Test void selectorCapacityCancelsOnlyOlderAttemptsAndMakesRoomForFreshLogin() throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session older = fixture.sessions.begin();
        Response oldRequest = fixture.saml.begin(older);
        PrivateKey key = idpPrivateKey();
        for (int batch = 0; batch < 4; batch++) {
            List<String> indexes = new ArrayList<>();
            for (int index = 0; index < 32; index++) indexes.add("other-" + batch + "-" + index);
            assertEquals(302, fixture.resources.samlLogoutCallback(
                    signedLogoutRequest("_batch-" + batch, indexes, key)).getStatusCode());
        }
        BrowserSessions.Session newer = fixture.sessions.begin();
        Response newRequest = fixture.saml.begin(newer);
        assertEquals(302, fixture.resources.samlLogoutCallback(
                signedLogoutRequest("_duplicate-selector", "other-0-0", key)).getStatusCode());
        assertNotNull(older.samlFlow);
        assertEquals(302, fixture.resources.samlLogoutCallback(
                signedLogoutRequest("_one-more", "other-extra", key)).getStatusCode());
        assertNull(older.samlFlow);
        assertEquals(400, fixture.resources.samlAcs(signedAuthenticationCallback(older, oldRequest)).getStatusCode());
        assertEquals(302, fixture.resources.samlAcs(signedAuthenticationCallback(newer, newRequest)).getStatusCode());
        Response fresh = fixture.saml.begin(older);
        assertEquals(302, fixture.resources.samlAcs(signedAuthenticationCallback(older, fresh)).getStatusCode());
    }

    @Test void providerSessionDeadlineBoundsTheLocalSessionAndItsCookie() throws Exception {
        var clock = new MutableClock(CLOCK.instant());
        Fixture fixture = fixture(clock);
        BrowserSessions.Session browser = fixture.sessions.begin();
        Response tooShort = fixture.resources.samlAcs(signedAuthenticationCallback(
                browser, fixture.saml.begin(browser), clock.instant().plusMillis(999)));
        assertEquals(400, tooShort.getStatusCode());
        assertTrue(tooShort.getCookies().stream().noneMatch(value -> value.getName().equals(BrowserSessions.COOKIE)));
        assertTrue(fixture.sessions.isActive(browser));
        assertNull(browser.identity);
        assertNull(browser.samlFlow);
        Instant deadline = clock.instant().plusSeconds(1);
        Response completed = fixture.resources.samlAcs(signedAuthenticationCallback(
                browser, fixture.saml.begin(browser), deadline));
        assertEquals(302, completed.getStatusCode());
        ResponseCookie cookie = completed.getCookies().stream()
                .filter(value -> value.getName().equals(BrowserSessions.COOKIE)).findFirst().orElseThrow();
        assertEquals(Duration.ofSeconds(1), cookie.getMaxAge().orElseThrow());
        Request request = Request.withPath(HttpMethod.GET, "/").headers(Map.of("Cookie",
                List.of(BrowserSessions.COOKIE + "=" + cookie.getValue().orElseThrow()))).build();
        clock.now.set(deadline.minusNanos(1));
        assertTrue(fixture.sessions.find(request).isPresent());
        clock.now.set(deadline);
        assertTrue(fixture.sessions.find(request).isEmpty());
        BrowserSessions.Session late = fixture.sessions.begin();
        Response refused = fixture.resources.samlAcs(signedAuthenticationCallback(late, fixture.saml.begin(late), deadline));
        assertEquals(400, refused.getStatusCode());
        assertTrue(refused.getCookies().stream().noneMatch(value -> value.getName().equals(BrowserSessions.COOKIE)));
    }

    @Test void logoutWithholdsBothBindingsWhenTheirCookiesExpireDuringPreparation() throws Exception {
        for (boolean post : List.of(false, true)) {
            var sessionClock = new MutableClock(CLOCK.instant());
            Fixture fixture = fixture(sessionClock, post);
            var session = authenticatedSession(fixture);
            var saml = requireNonNull(PlaygroundSaml.fromEnvironment(fixture.environment, fixture.config,
                    fixture.sessions, fixture.views, CLOCK));
            Response login = saml.begin(session);
            assertEquals(302, login.getStatusCode());
            String loginCookie = login.getCookies().get(0).getName();

            // The SP prepares a five-minute request; the session store publishes it with 999ms left.
            sessionClock.now.set(CLOCK.instant().plus(Duration.ofMinutes(5)).minusMillis(999));
            Response response = saml.beginLogout(session);
            assertEquals(503, response.getStatusCode());
            assertFalse(response.getHeaders().containsKey("Location"));
            assertEquals(1, response.getCookies().size());
            ResponseCookie cleared = response.getCookies().get(0);
            assertEquals(loginCookie, cleared.getName());
            assertEquals(Duration.ZERO, cleared.getMaxAge().orElseThrow());
            assertNull(session.samlLogout);
            assertNull(session.identity);
            assertTrue(session.authenticationClosed);
            assertEquals(0, fixture.sessions.size());
        }
    }

    @Test void logoutBindingOutlivesAuthenticationAndIsRetiredAfterTheSignedReturn() throws Exception {
        for (boolean post : List.of(false, true)) {
            var clock = new MutableClock(CLOCK.instant());
            Fixture fixture = fixture(clock, post);
            Instant deadline = clock.instant().plusSeconds(37);
            BrowserSessions.Session session = authenticatedSession(fixture, deadline);
            clock.now.set(deadline.minusSeconds(1));
            Response started = fixture.resources.samlBeginLogout(form("/saml/logout", session, "csrf=" + session.csrf));
            assertEquals(post ? 200 : 302, started.getStatusCode());
            PlaygroundSaml.LogoutFlow flow = requireNonNull(session.samlLogout);
            ResponseCookie binding = started.getCookies().stream()
                    .filter(cookie -> cookie.getName().equals(PlaygroundSaml.LOGOUT_BINDING_PREFIX + flow.relayState)).findFirst().orElseThrow();
            assertEquals(session.id, binding.getValue().orElseThrow());
            assertEquals(Duration.between(clock.instant(), flow.expires), binding.getMaxAge().orElseThrow());
            assertTrue(started.getCookies().stream().noneMatch(cookie -> cookie.getName().equals(BrowserSessions.COOKIE)));

            clock.now.set(deadline.plusSeconds(1));
            assertNoAccess(fixture, session);
            BrowserSessions.Session replacement = fixture.sessions.begin();
            String receiver = "https://localhost:8443/saml/slo";
            Request callback = post
                    ? postLogout(session, started, signedResponse(postReturnXml(started, "_late-return", receiver, "Success"),
                            idpPrivateKey()), postFields(started).get("RelayState"))
                    : logoutCallback(session, logoutResponseQuery(started, "_late-return", receiver, "Success"), flow.sealed);
            // A newly opened browser session can coexist with the outstanding logout.
            callback = callback.copy().headers(headers -> headers.put("Cookie", List.of(headers.get("Cookie").get(0)
                    + "; " + BrowserSessions.COOKIE + "=" + replacement.id))).finish();
            assertSame(session, fixture.sessions.findForSamlLogout(callback, flow.relayState).orElseThrow());
            Response completed = fixture.resources.samlLogoutCallback(callback);
            assertEquals(302, completed.getStatusCode());
            assertLogoutCookieCleared(completed, flow.relayState);
            assertTrue(fixture.sessions.findForSamlLogout(callback, flow.relayState).isEmpty());
            assertSame(replacement, fixture.sessions.find(callback).orElseThrow());
            assertEquals(1, fixture.sessions.size());
        }
    }

    @Test void homeFormActionsIncludeSelectedLogoutAndExcludeOtherBindingAndReturnOnlyOrigins() throws Exception {
        for (boolean post : List.of(false, true)) {
            Fixture fixture = fixture(CLOCK, post);
            Path metadata = Path.of(fixture.environment.get("PLAYGROUND_SAML_METADATA_FILE"));
            Files.writeString(metadata, Files.readString(metadata)
                    .replace("https://idp.example.test/slo-post", "https://post.example.test/end")
                    .replace("https://idp.example.test/slo", "https://redirect.example.test/end"));
            PlaygroundConfig config = PlaygroundConfig.fromEnvironment(Map.of(
                    "PLAYGROUND_OIDC_AUTHORIZATION_ORIGINS", "https://authorize.example.test https://login.example.test",
                    "PLAYGROUND_OIDC_FORM_POST_ORIGIN", "https://return.example.test"));
            PlaygroundSaml saml = requireNonNull(PlaygroundSaml.fromEnvironment(fixture.environment, config,
                    fixture.sessions, fixture.views, CLOCK));
            PlaygroundResources resources = new PlaygroundResources(config, fixture.sessions, fixture.views,
                    new PlaygroundOidc(fixture.sessions, fixture.views, CLOCK), HttpClient.newHttpClient(),
                    token -> { throw new AssertionError(); }, saml);
            Response home = resources.index(Request.withPath(HttpMethod.GET, "/")
                    .headers(Map.of("Host", List.of("localhost:8443"))).build());
            String csp = home.getHeaders().get("Content-Security-Policy").get(0);
            Request logoutOriginAtAcs = Request.withPath(HttpMethod.POST, "/saml/acs").headers(Map.of(
                    "Host", List.of("localhost:8443"), "Origin", List.of(saml.logoutOrigin().toString()))).build();
            assertEquals(403, resources.samlAcs(logoutOriginAtAcs).getStatusCode());
            Request redirectOriginAtSlo = Request.withPath(HttpMethod.GET, "/saml/slo").headers(Map.of(
                    "Host", List.of("localhost:8443"), "Origin", List.of("https://redirect.example.test"))).build();
            assertEquals(400, resources.samlLogoutCallback(redirectOriginAtSlo).getStatusCode());
            assertTrue(csp.contains("form-action 'self' https://authorize.example.test https://idp.example.test "
                    + "https://login.example.test " + (post ? "https://post.example.test;" : "https://redirect.example.test;")), csp);
        }
    }

    @Test void metadataEndpointOriginsMatchBrowserCallbacksAndPostFormPolicy() throws Exception {
        Fixture fixture = fixture(CLOCK, true);
        Path metadata = Path.of(fixture.environment.get("PLAYGROUND_SAML_METADATA_FILE"));
        Files.writeString(metadata, Files.readString(metadata).replace("Location=\"https://idp.example.test/sso",
                "Location=\"HTTPS://IDP.EXAMPLE.TEST:443/sso").replace("Location=\"https://idp.example.test/slo-post",
                "Location=\"https://LOGOUT.EXAMPLE.TEST:443/slo-post"));
        PlaygroundSaml app = requireNonNull(PlaygroundSaml.fromEnvironment(fixture.environment,
                fixture.config, fixture.sessions, fixture.views, CLOCK));
        assertEquals("https://idp.example.test", app.identityProviderOrigin().toString());
        BrowserSessions.Session initial = fixture.sessions.begin();
        Response callback = app.callback(signedAuthenticationCallback(initial, app.begin(initial)));
        assertEquals(302, callback.getStatusCode());
        BrowserSessions.Session signedIn = authenticatedSession(fixture);
        Response logout = app.beginLogout(signedIn);
        assertEquals(200, logout.getStatusCode());
        assertTrue(logout.getHeaders().get("Content-Security-Policy").get(0).contains("form-action https://logout.example.test;"));
        Request request = postIdpRequest("_canonical-post", "unrelated", idpPrivateKey())
                .copy().headers(h -> h.put("Origin", List.of("https://logout.example.test"))).finish();
        assertEquals(200, app.logoutCallback(request).getStatusCode());
    }

    @Test void cancellationAfterRealValidationBeforeRotationWithholdsAuthorityWithoutStoreSessionDeadlock() throws Exception {
        for (boolean initialLogin : List.of(false, true))
            verifyLogoutDuringCallback(initialLogin);
    }

    private void verifyLogoutDuringCallback(boolean initialLogin) throws Exception {
        Fixture fixture = fixture();
        BrowserSessions.Session session = initialLogin ? fixture.sessions.begin() : authenticatedSession(fixture);
        Response pending = fixture.resources.samlBegin(form("/saml/begin", session, "csrf=" + session.csrf));
        Request genuine = signedAuthenticationCallback(session, pending);
        Field spField = PlaygroundSaml.class.getDeclaredField("sp"); spField.setAccessible(true);
        SamlServiceProvider sp = assertInstanceOf(SamlServiceProvider.class, spField.get(fixture.saml));
        Field cacheField = SamlServiceProvider.class.getDeclaredField("replayCache"); cacheField.setAccessible(true);
        SamlReplayCache original = assertInstanceOf(SamlReplayCache.class, cacheField.get(sp));
        CountDownLatch marked = new CountDownLatch(1), release = new CountDownLatch(1); AtomicInteger calls = new AtomicInteger();
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            cacheField.set(sp, (SamlReplayCache) (key, expiry, remaining) -> {
                SamlReplayCache.MarkResult result = original.markIfAbsent(key, expiry, remaining);
                if (calls.getAndIncrement() == 0) { marked.countDown(); try { if (!release.await(2, TimeUnit.SECONDS)) throw new IllegalStateException("Bounded fixture wait"); } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return SamlReplayCache.MarkResult.UNAVAILABLE; } }
                return result;
            });
            Future<Response> callback = workers.submit(() -> fixture.resources.samlAcs(genuine));
            assertTrue(marked.await(2, TimeUnit.SECONDS));
            Request logout = signedLogoutRequest("_concurrent-idp-close", "session-123", idpPrivateKey());
            Future<Response> closing = workers.submit(() -> fixture.resources.samlLogoutCallback(logout));
            assertEquals(302, closing.get(1, TimeUnit.SECONDS).getStatusCode());
            release.countDown(); Response refused = callback.get(2, TimeUnit.SECONDS);
            assertEquals(400, refused.getStatusCode()); assertTrue(refused.getCookies().stream().noneMatch(c -> c.getName().equals(BrowserSessions.COOKIE))); assertNull(session.samlFlow);
            if (initialLogin) assertNull(session.identity);
            else assertNoAccess(fixture, session);
        } finally { release.countDown(); cacheField.set(sp, original); workers.shutdownNow(); assertTrue(workers.awaitTermination(3, TimeUnit.SECONDS)); }
    }

    @Test void rotationBeforeIdpClosePublishesReferenceAtomicallyAndClosesActualNewSession() throws Exception {
        Fixture fixture = fixture(); BrowserSessions.Session old = authenticatedSession(fixture);
        Response pending = fixture.resources.samlBegin(form("/saml/begin", old, "csrf=" + old.csrf));
        Response completed = fixture.resources.samlAcs(signedAuthenticationCallback(old, pending)); assertEquals(302, completed.getStatusCode());
        String id = completed.getCookies().stream().filter(c -> c.getName().equals(BrowserSessions.COOKIE)).findFirst().orElseThrow().getValue().orElseThrow();
        BrowserSessions.Session current = fixture.sessions.find(Request.withPath(HttpMethod.GET, "/").headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + id))).build()).orElseThrow();
        assertNotNull(current.samlReference); assertEquals(200, protectedControl(fixture, current).getStatusCode());
        assertEquals(302, fixture.resources.samlLogoutCallback(signedLogoutRequest("_after-rotation-close", "session-123", idpPrivateKey())).getStatusCode()); assertNoAccess(fixture, current);
    }

    @Test void localCloseCancelsOtherAuthPendingAndHeldObjectCannotRotateButFreshBootstrapCan() throws Exception {
        Fixture fixture = fixture(); BrowserSessions.Session old = authenticatedSession(fixture); JsonObject priorIdentity = requireNonNull(old.identity);
        URI issuer = URI.create(fixture.config.issuer);
        var metadata = OidcProviderMetadata.withIssuer(issuer.toString()).authorizationEndpoint(issuer.resolve("/authorize")).tokenEndpoint(issuer.resolve("/token")).jwksUri(issuer.resolve("/jwks")).tokenEndpointAuthMethodsSupported(Set.of("none")).build();
        OidcClient client = OidcClient.withProviderMetadata(metadata).clientId("fixture").redirectUri(fixture.config.callbackUri()).clientAuthentication(ClientAuthentication.noneInstance()).clock(CLOCK).build();
        PlaygroundOidc oidc = new PlaygroundOidc(fixture.sessions, fixture.views, CLOCK);
        assertEquals(302, oidc.begin(fixture.config, client, old, true, false, false).getStatusCode()); assertNotNull(old.flow);
        assertEquals(302, fixture.resources.samlBeginLogout(form("/saml/logout", old, "csrf=" + old.csrf)).getStatusCode());
        assertNull(old.flow); assertNull(old.journal); assertThrows(IllegalStateException.class, () -> fixture.sessions.rotate(old, priorIdentity)); assertNoAccess(fixture, old);
        BrowserSessions.Session fresh = authenticatedSession(fixture); assertNotSame(old, fresh); assertEquals(200, protectedControl(fixture, fresh).getStatusCode()); assertNotNull(fresh.identity);
    }

    @Test void generationExhaustionRetiresClosedSessionWithoutWrapOrPendingPublication() throws Exception {
        Fixture fixture = fixture(); BrowserSessions.Session old = authenticatedSession(fixture); old.authenticationGeneration = Long.MAX_VALUE;
        Response refused = fixture.resources.samlBeginLogout(form("/saml/logout", old, "csrf=" + old.csrf));
        assertEquals(503, refused.getStatusCode()); assertEquals(Long.MAX_VALUE, old.authenticationGeneration); assertNull(old.samlLogout); assertEquals(0, fixture.sessions.size()); assertNoAccess(fixture, old);
    }

    private static @NonNull Response protectedControl(@NonNull Fixture fixture, BrowserSessions.@NonNull Session session) {
        return fixture.resources.configure(form("/api/config", session, "secretReference=none&probeSecretReference=none").copy().headers(h -> h.put("X-CSRF-Token", List.of(session.csrf))).finish());
    }

    private static void assertNoAccess(@NonNull Fixture fixture, BrowserSessions.@NonNull Session session) {
        assertNull(session.identity); assertNull(session.samlReference);
        assertEquals(403, protectedControl(fixture, session).getStatusCode());
        assertTrue(fixture.sessions.find(Request.withPath(HttpMethod.GET, "/").headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id))).build()).isEmpty());
    }

    private static @NonNull String postReturnXml(@NonNull Response begun, @NonNull String id, @NonNull String destination, @NonNull String status) {
        String requestXml = new String(Base64.getDecoder().decode(postFields(begun).get("SAMLRequest")), StandardCharsets.UTF_8);
        Matcher request = Pattern.compile("\\bID=\"([^\"]+)\"").matcher(requestXml); assertTrue(request.find());
        return "<p:LogoutResponse xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='" + id + "' Version='2.0' IssueInstant='2026-10-10T00:00:00Z' Destination='" + destination + "' InResponseTo='" + request.group(1) + "'><a:Issuer>https://idp.example.test/</a:Issuer><p:Status><p:StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:" + status + "'/></p:Status></p:LogoutResponse>";
    }

    private static @NonNull Request postIdpRequest(@NonNull String id, @NonNull String sessionIndex, @NonNull PrivateKey key) throws Exception {
        String xml = "<p:LogoutRequest xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='" + id + "' Version='2.0' IssueInstant='2026-10-10T00:00:00Z' Destination='https://localhost:8443/saml/slo'><a:Issuer>https://idp.example.test/</a:Issuer><a:NameID Format='urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' NameQualifier='https://idp.example.test/'>alice</a:NameID><p:SessionIndex>" + sessionIndex + "</p:SessionIndex></p:LogoutRequest>";
        return Request.withPath(HttpMethod.POST, "/saml/slo").headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("https://idp.example.test"), "Content-Type", List.of("application/x-www-form-urlencoded"))).body(("SAMLRequest=" + URLEncoder.encode(Base64.getEncoder().encodeToString(signedResponse(xml, key).getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8) + "&RelayState=idp-post-relay").getBytes(StandardCharsets.US_ASCII)).build();
    }

    @Test void idpLogoutCancelsKnownSessionPendingSsoBeforeGenuineLateReturn() throws Exception {
        Fixture fixture = fixture(); BrowserSessions.Session session = authenticatedSession(fixture);
        Response pendingLogin = fixture.resources.samlBegin(form("/saml/begin", session, "csrf=" + session.csrf));
        Request genuineLateReturn = signedAuthenticationCallback(session, pendingLogin);
        Response logout = fixture.resources.samlLogoutCallback(signedLogoutRequest("_idp-cancel-pending", "session-123", idpPrivateKey()));
        assertEquals(302, logout.getStatusCode()); assertNull(session.identity); assertNull(session.samlReference);
        Response late = fixture.resources.samlAcs(genuineLateReturn);
        assertEquals(400, late.getStatusCode(), "A logout of the known SAML session must cancel its pending login");
        assertNull(session.samlFlow);
    }

    @Test void localLogoutCancelsPendingSsoAndGenuineLateReturnCannotReviveSession() throws Exception {
        Fixture fixture = fixture(); BrowserSessions.Session session = authenticatedSession(fixture);
        Response pendingLogin = fixture.resources.samlBegin(form("/saml/begin", session, "csrf=" + session.csrf));
        assertEquals(302, pendingLogin.getStatusCode()); assertNotNull(session.samlFlow); assertNotNull(session.identity);
        Request genuineLateReturn = signedAuthenticationCallback(session, pendingLogin);
        Response logout = fixture.resources.samlBeginLogout(form("/saml/logout", session, "csrf=" + session.csrf));
        assertEquals(302, logout.getStatusCode(), "Local logout must cancel a pending SSO attempt");
        assertNull(session.identity); assertNull(session.samlReference); assertNull(session.samlFlow);
        assertEquals(400, fixture.resources.samlAcs(genuineLateReturn).getStatusCode());
        assertNull(session.identity); assertNull(session.samlReference);
    }

    @Test void postOnlyLogoutProviderCompletesGenuineCorrelatedReturn() throws Exception {
        Fixture fixture = fixture(CLOCK, true, false);
        Map<String, String> redirect = new LinkedHashMap<>(fixture.environment);
        redirect.remove("PLAYGROUND_SAML_LOGOUT_BINDING");
        assertThrows(IllegalArgumentException.class,
                () -> PlaygroundSaml.fromEnvironment(redirect, fixture.config, fixture.sessions, fixture.views, CLOCK));
        BrowserSessions.Session session = authenticatedSession(fixture);
        Response begun = fixture.resources.samlBeginLogout(form("/saml/logout", session, "csrf=" + session.csrf));
        assertEquals(200, begun.getStatusCode(), "Trusted POST profile must render the actual SLO form");
        assertNull(session.identity); assertNull(session.samlReference); assertNotNull(session.samlLogout);
        Map<String, String> fields = postFields(begun);
        String requestXml = new String(Base64.getDecoder().decode(fields.get("SAMLRequest")), StandardCharsets.UTF_8);
        assertTrue(requestXml.contains("Signature"));
        Matcher id = Pattern.compile("\\bID=\"([^\"]+)\"").matcher(requestXml); assertTrue(id.find());
        String xml = "<p:LogoutResponse xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' "
                + "xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='_post-return' Version='2.0' "
                + "IssueInstant='2026-10-10T00:00:00Z' Destination='https://localhost:8443/saml/slo' InResponseTo='" + id.group(1) + "'>"
                + "<a:Issuer>https://idp.example.test/</a:Issuer><p:Status><p:StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:Success'/></p:Status></p:LogoutResponse>";
        Response completed = fixture.resources.samlLogoutCallback(postLogout(session, begun, signedResponse(xml, idpPrivateKey()), fields.get("RelayState")));
        assertEquals(302, completed.getStatusCode()); assertNull(session.samlLogout); assertLogoutCookieCleared(completed, fields.get("RelayState"));
        assertEquals(400, fixture.resources.samlLogoutCallback(postLogout(session, begun, signedResponse(xml, idpPrivateKey()), fields.get("RelayState"))).getStatusCode());
    }

    private static @NonNull Map<@NonNull String, @NonNull String> postFields(@NonNull Response response) {
        Object body = response.getBody().orElseThrow(); assertInstanceOf(byte[].class, body);
        String html = new String((byte[]) body, StandardCharsets.UTF_8);
        assertTrue(html.contains("action=\"https://idp.example.test/slo-post\""));
        Matcher fields = Pattern.compile("name=\"([^\"]+)\" value=\"([^\"]*)\"").matcher(html);
        Map<String, String> values = new LinkedHashMap<>(); while(fields.find()) assertNull(values.put(fields.group(1), fields.group(2)));
        return Map.copyOf(values);
    }

    private static @NonNull Request postLogout(BrowserSessions.@NonNull Session session, @NonNull Response begun, @NonNull String xml, @Nullable String relay) {
        String handle = postFields(begun).get("RelayState");
        String pending = begun.getCookies().stream().filter(c -> c.getName().equals(PlaygroundSaml.LOGOUT_COOKIE_PREFIX + handle)).findFirst().orElseThrow().getValue().orElseThrow();
        String body = "SAMLResponse=" + URLEncoder.encode(Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8)
                + (relay == null ? "" : "&RelayState=" + URLEncoder.encode(relay, StandardCharsets.UTF_8));
        return Request.withPath(HttpMethod.POST, "/saml/slo").headers(Map.of("Host", List.of("localhost:8443"), "Origin", List.of("https://idp.example.test"),
                "Cookie", List.of(PlaygroundSaml.LOGOUT_BINDING_PREFIX + handle + "=" + session.id + "; " + PlaygroundSaml.LOGOUT_COOKIE_PREFIX + handle + "=" + pending), "Content-Type", List.of("application/x-www-form-urlencoded"))).body(body.getBytes(StandardCharsets.US_ASCII)).build();
    }

    private static BrowserSessions.@NonNull Session authenticatedSession(@NonNull Fixture fixture) throws Exception {
        return authenticatedSession(fixture, null);
    }

    private static BrowserSessions.@NonNull Session authenticatedSession(@NonNull Fixture fixture,
            @Nullable Instant deadline) throws Exception {
        BrowserSessions.Session initial = fixture.sessions.begin();
        Response begun = fixture.resources.samlBegin(form("/saml/begin", initial, "csrf=" + initial.csrf));
        assertEquals(302, begun.getStatusCode());
        Request callback = signedAuthenticationCallback(initial, begun, deadline);
        Response completed = fixture.resources.samlAcs(callback);
        assertEquals(302, completed.getStatusCode());
        ResponseCookie browserCookie = completed.getCookies().stream()
                .filter(cookie -> cookie.getName().equals(BrowserSessions.COOKIE)).findFirst().orElseThrow();
        BrowserSessions.Session loggedIn = fixture.sessions.find(Request.withPath(HttpMethod.GET, "/")
                .headers(Map.of("Cookie", List.of(BrowserSessions.COOKIE + "="
                        + browserCookie.getValue().orElseThrow()))).build()).orElseThrow();
        assertNotNull(loggedIn.identity);
        assertEquals("session-123", loggedIn.samlReference.getSessionIndex().orElseThrow());
        return loggedIn;
    }

    private static @NonNull Request signedAuthenticationCallback(BrowserSessions.@NonNull Session initial, @NonNull Response begun) throws Exception {
        return signedAuthenticationCallback(initial, begun, null);
    }

    private static @NonNull Request signedAuthenticationCallback(BrowserSessions.@NonNull Session initial,
            @NonNull Response begun, @Nullable Instant providerExpiry) throws Exception {
        String requestId = outboundRequestId(begun.getHeaders().get("Location").get(0));
        ResponseCookie pendingCookie = begun.getCookies().get(0);
        String assertion = "<a:Assertion ID='_playground-assertion' Version='2.0' "
                + "IssueInstant='2026-10-10T00:00:00Z'>"
                + "<a:Issuer>https://idp.example.test/</a:Issuer>"
                + "<a:Subject><a:NameID Format='urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' "
                + "NameQualifier='https://idp.example.test/'>alice</a:NameID>"
                + "<a:SubjectConfirmation Method='urn:oasis:names:tc:SAML:2.0:cm:bearer'>"
                + "<a:SubjectConfirmationData Recipient='https://localhost:8443/saml/acs' "
                + "InResponseTo='" + requestId + "' NotOnOrAfter='2026-10-10T00:05:00Z'/>"
                + "</a:SubjectConfirmation></a:Subject>"
                + "<a:Conditions NotBefore='2026-10-09T23:59:00Z' NotOnOrAfter='2026-10-10T00:05:00Z'>"
                + "<a:AudienceRestriction><a:Audience>https://localhost:8443/saml/metadata</a:Audience>"
                + "</a:AudienceRestriction></a:Conditions>"
                + "<a:AuthnStatement AuthnInstant='2026-10-10T00:00:00Z' SessionIndex='session-123'"
                + (providerExpiry == null ? "" : " SessionNotOnOrAfter='" + providerExpiry + "'") + ">"
                + "<a:AuthnContext><a:AuthnContextClassRef>urn:example:password"
                + "</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement>"
                + "</a:Assertion>";
        String responseXml = "<p:Response xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' "
                + "xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' "
                + "ID='_playground-response' Version='2.0' IssueInstant='2026-10-10T00:00:00Z' "
                + "Destination='https://localhost:8443/saml/acs' InResponseTo='" + requestId + "'>"
                + "<a:Issuer>https://idp.example.test/</a:Issuer>"
                + "<p:Status><p:StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:Success'/></p:Status>"
                + assertion + "</p:Response>";
        String signed = signedResponse(responseXml.replace("_playground-assertion", "_playground-assertion-" + requestId.substring(1)).replace("_playground-response", "_playground-response-" + requestId.substring(1)), idpPrivateKey());
        String formBody = "SAMLResponse=" + URLEncoder.encode(
                Base64.getEncoder().encodeToString(signed.getBytes(StandardCharsets.UTF_8)),
                StandardCharsets.UTF_8) + "&RelayState="
                + URLEncoder.encode(outboundRelayState(begun.getHeaders().get("Location").get(0)),
                        StandardCharsets.UTF_8);
        return Request.withPath(HttpMethod.POST, "/saml/acs")
                .headers(Map.of("Host", List.of("localhost:8443"),
                        "Origin", List.of("https://idp.example.test"),
                        "Cookie", List.of(BrowserSessions.COOKIE + "=" + initial.id + "; "
                                + pendingCookie.getName() + "=" + pendingCookie.getValue().orElseThrow()),
                        "Content-Type", List.of("application/x-www-form-urlencoded")))
                .body(formBody.getBytes(StandardCharsets.US_ASCII)).build();
    }

    private static @NonNull Response beginLogout(@NonNull Fixture fixture,
            BrowserSessions.@NonNull Session session) {
        Response started = fixture.resources.samlBeginLogout(form("/saml/logout", session, "csrf=" + session.csrf));
        assertEquals(302, started.getStatusCode());
        assertNotNull(session.samlLogout);
        assertNull(session.identity);
        assertNull(session.samlReference);
        return started;
    }

    private static void assertPreserved(BrowserSessions.@NonNull Session session,
            PlaygroundSaml.@NonNull LogoutFlow flow, @NonNull Response response) {
        assertSame(flow, session.samlLogout);
        assertTrue(response.getCookies().stream().noneMatch(cookie -> cookie.getName().equals(PlaygroundSaml.LOGOUT_COOKIE_PREFIX + flow.relayState)));
        assertNull(session.identity);
        assertNull(session.samlReference);
    }

    private static void assertLogoutCookieCleared(@NonNull Response response, @NonNull String relay) {
        for (String name : List.of(PlaygroundSaml.LOGOUT_COOKIE_PREFIX + relay, PlaygroundSaml.LOGOUT_BINDING_PREFIX + relay))
            assertTrue(response.getCookies().stream().anyMatch(cookie -> cookie.getName().equals(name)
                    && cookie.getMaxAge().orElseThrow().isZero()));
    }

    private static @NonNull Request logoutCallback(BrowserSessions.@NonNull Session session,
            @NonNull String query, @Nullable String pendingCookie) {
        String relay = requireNonNull(session.samlLogout).relayState;
        String cookies = PlaygroundSaml.LOGOUT_BINDING_PREFIX + relay + "=" + session.id
                + (pendingCookie == null ? "" : "; " + PlaygroundSaml.LOGOUT_COOKIE_PREFIX + relay + "=" + pendingCookie);
        // Browser navigations may omit Origin; a callback still has to prove its SAML and pending bindings.
        return Request.withRawUrl(HttpMethod.GET, "/saml/slo" + (query.isEmpty() ? "" : "?" + query))
                .headers(Map.of("Host", List.of("localhost:8443"), "Cookie", List.of(cookies))).build();
    }

    private static @NonNull String logoutResponseQuery(@NonNull Response started, @NonNull String responseId,
            @NonNull String destination, @NonNull String status) throws Exception {
        String redirect = started.getHeaders().get("Location").get(0);
        String xml = "<p:LogoutResponse xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' "
                + "xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='" + responseId + "' Version='2.0' "
                + "IssueInstant='2026-10-10T00:00:00Z' Destination='" + destination
                + "' InResponseTo='" + outboundRequestId(redirect) + "'>"
                + "<a:Issuer>https://idp.example.test/</a:Issuer>"
                + "<p:Status><p:StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:" + status
                + "'/></p:Status></p:LogoutResponse>";
        return signedRedirectQuery("SAMLResponse", xml, outboundRelayState(redirect), idpPrivateKey());
    }

    private static @NonNull String outboundRequestId(@NonNull String redirect) throws Exception {
        String query = URI.create(redirect).getRawQuery();
        String encoded = query.substring("SAMLRequest=".length(), query.indexOf('&'));
        byte[] compressed = Base64.getDecoder().decode(URLDecoder.decode(encoded, StandardCharsets.UTF_8));
        Inflater inflater = new Inflater(true);
        try {
            inflater.setInput(compressed);
            byte[] output = new byte[16_384];
            int length = inflater.inflate(output);
            assertTrue(inflater.finished());
            Matcher matcher = Pattern.compile("\\bID=\"([^\"]+)\"").matcher(
                    new String(output, 0, length, StandardCharsets.UTF_8));
            assertTrue(matcher.find());
            return matcher.group(1);
        } finally { inflater.end(); }
    }

    private static @NonNull String outboundRelayState(@NonNull String redirect) {
        String query = URI.create(redirect).getRawQuery();
        String field = query.substring(query.indexOf("&RelayState=") + "&RelayState=".length());
        int end = field.indexOf('&');
        return URLDecoder.decode(end < 0 ? field : field.substring(0, end), StandardCharsets.UTF_8);
    }

    private static @NonNull PrivateKey idpPrivateKey() throws Exception {
        String pem = resource("idp-signing-rsa-2048-key.pem");
        String encoded = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(
                Base64.getDecoder().decode(encoded)));
    }

    private static @NonNull String signedResponse(@NonNull String xml, @NonNull PrivateKey key) throws Exception {
        DocumentBuilderFactory parser = DocumentBuilderFactory.newDefaultInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document document = parser.newDocumentBuilder().parse(new ByteArrayInputStream(
                xml.getBytes(StandardCharsets.UTF_8)));
        Element root = document.getDocumentElement();
        root.setIdAttributeNS(null, "ID", true);
        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM", "XMLDSig");
        Reference reference = factory.newReference("#" + root.getAttribute("ID"),
                factory.newDigestMethod(DigestMethod.SHA256, null),
                List.of(factory.newTransform(Transform.ENVELOPED,
                                (javax.xml.crypto.dsig.spec.TransformParameterSpec) null),
                        factory.newTransform(CanonicalizationMethod.EXCLUSIVE,
                                (javax.xml.crypto.dsig.spec.TransformParameterSpec) null)), null, null);
        var signedInfo = factory.newSignedInfo(factory.newCanonicalizationMethod(
                        CanonicalizationMethod.EXCLUSIVE,
                        (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
                factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(reference));
        DOMSignContext context = new DOMSignContext(key, root);
        context.setDefaultNamespacePrefix("ds");
        Node afterIssuer = root.getFirstChild().getNextSibling();
        if (afterIssuer != null) context.setNextSibling(afterIssuer);
        factory.newXMLSignature(signedInfo, null).sign(context);
        Transformer writer = TransformerFactory.newDefaultInstance().newTransformer();
        writer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        writer.transform(new DOMSource(document), new StreamResult(bytes));
        return bytes.toString(StandardCharsets.UTF_8);
    }

    private static @NonNull Request signedLogoutRequest(@NonNull String id, @NonNull String sessionIndex,
            @NonNull PrivateKey key) throws Exception {
        return signedLogoutRequest(id, sessionIndex.isEmpty() ? List.of() : List.of(sessionIndex), key);
    }

    private static @NonNull Request signedLogoutRequest(@NonNull String id,
            @NonNull List<@NonNull String> sessionIndexes, @NonNull PrivateKey key) throws Exception {
        StringBuilder indexes = new StringBuilder();
        for (String index : sessionIndexes)
            indexes.append("<p:SessionIndex>").append(index).append("</p:SessionIndex>");
        String xml = "<p:LogoutRequest xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' "
                + "xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='" + id + "' Version='2.0' "
                + "IssueInstant='2026-10-10T00:00:00Z' Destination='https://localhost:8443/saml/slo'>"
                + "<a:Issuer>https://idp.example.test/</a:Issuer>"
                + "<a:NameID Format='urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' "
                + "NameQualifier='https://idp.example.test/'>alice</a:NameID>"
                + indexes + "</p:LogoutRequest>";
        return Request.withRawUrl(HttpMethod.GET, "/saml/slo?" + signedRedirectQuery("SAMLRequest", xml, null, key))
                .headers(Map.of("Host", List.of("localhost:8443"),
                        "Origin", List.of("https://idp.example.test"))).build();
    }

    private static @NonNull String signedRedirectQuery(@NonNull String field, @NonNull String xml,
            @Nullable String relay, @NonNull PrivateKey key) throws Exception {
        Deflater compressor = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        byte[] compressed = new byte[8192];
        int length;
        try {
            compressor.setInput(xml.getBytes(StandardCharsets.UTF_8));
            compressor.finish();
            length = compressor.deflate(compressed);
            assertTrue(compressor.finished());
        } finally { compressor.end(); }
        String signed = field + "=" + URLEncoder.encode(Base64.getEncoder().encodeToString(
                java.util.Arrays.copyOf(compressed, length)), StandardCharsets.UTF_8)
                + (relay == null ? "" : "&RelayState=" + URLEncoder.encode(relay, StandardCharsets.UTF_8))
                + "&SigAlg=" + URLEncoder.encode(
                        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", StandardCharsets.UTF_8);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(signed.getBytes(StandardCharsets.US_ASCII));
        return signed + "&Signature=" + URLEncoder.encode(
                Base64.getEncoder().encodeToString(signature.sign()), StandardCharsets.UTF_8);
    }

    private @NonNull Fixture fixture() throws IOException {
        return fixture(CLOCK);
    }

    private @NonNull Fixture fixture(@NonNull Clock clock) throws IOException {
        return fixture(clock, false);
    }

    private @NonNull Fixture fixture(@NonNull Clock clock, boolean post) throws IOException {
        return fixture(clock, post, true);
    }

    private @NonNull Fixture fixture(@NonNull Clock clock, boolean post, boolean redirectLogout) throws IOException {
        String idpCertificate = resource("idp-signing-rsa-2048-cert.pem");
        String encoded = idpCertificate.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "").replaceAll("\\s", "");
        String metadata = "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" "
                + "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
                + "entityID=\"https://idp.example.test/\"><md:IDPSSODescriptor "
                + "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
                + "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
                + encoded + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                + "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" "
                + "Location=\"https://idp.example.test/sso\"/>"
                + (redirectLogout ? "<md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" "
                + "Location=\"https://idp.example.test/slo\"/>" : "")
                + "<md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp.example.test/slo-post\"/>"
                + "</md:IDPSSODescriptor></md:EntityDescriptor>";
        Path metadataFile = Files.writeString(directory.resolve("idp.xml"), metadata);
        Path signingKey = Files.writeString(directory.resolve("sp.key"), resource("sp-signing-rsa-2048-key.pem"));
        Path signingCertificate = Files.writeString(directory.resolve("sp.crt"), resource("sp-signing-rsa-2048-cert.pem"));
        Map<String, String> environment = new LinkedHashMap<>(Map.of(
                "PLAYGROUND_SAML_METADATA_FILE", metadataFile.toString(),
                "PLAYGROUND_SAML_METADATA_ACQUIRED_AT", clock.instant().toString(),
                "PLAYGROUND_SAML_IDP_ENTITY_ID", "https://idp.example.test/",
                "PLAYGROUND_SAML_CONNECTION_ID", "example-connection",
                "PLAYGROUND_SAML_SIGNING_KEY_FILE", signingKey.toString(),
                "PLAYGROUND_SAML_SIGNING_CERT_FILE", signingCertificate.toString()));
        if (post) environment.put("PLAYGROUND_SAML_LOGOUT_BINDING", "post");
        PlaygroundConfig config = PlaygroundConfig.fromEnvironment(Map.of());
        BrowserSessions sessions = new BrowserSessions(clock, 4);
        SafeViews views = new SafeViews(LocalSecrets.randomBytes());
        PlaygroundSaml saml = requireNonNull(PlaygroundSaml.fromEnvironment(environment, config,
                sessions, views, clock));
        PlaygroundOidc oidc = new PlaygroundOidc(sessions, views, clock);
        PlaygroundResources resources = new PlaygroundResources(config, sessions, views, oidc,
                HttpClient.newHttpClient(), token -> { throw new AssertionError("Not part of the SAML test"); }, saml);
        return new Fixture(config, sessions, views, resources, environment, saml);
    }

    private static @NonNull Request form(@NonNull String path, BrowserSessions.@NonNull Session session,
            @NonNull String body) {
        return Request.withPath(HttpMethod.POST, path).headers(Map.of(
                "Host", List.of("localhost:8443"), "Origin", List.of("https://localhost:8443"),
                "Cookie", List.of(BrowserSessions.COOKIE + "=" + session.id),
                "Content-Type", List.of("application/x-www-form-urlencoded")))
                .body(body.getBytes(StandardCharsets.US_ASCII)).build();
    }

    private static @NonNull String resource(@NonNull String name) throws IOException {
        try (var stream = PlaygroundSamlTests.class.getResourceAsStream("/saml/" + name)) {
            if (stream == null) throw new IOException("Missing SAML fixture");
            return new String(stream.readAllBytes(), StandardCharsets.US_ASCII);
        }
    }

    private static final class Fixture {
        final PlaygroundConfig config;
        final BrowserSessions sessions;
        final SafeViews views;
        final PlaygroundResources resources;
        final Map<String, String> environment;
        final PlaygroundSaml saml;
        Fixture(@NonNull PlaygroundConfig config, @NonNull BrowserSessions sessions, @NonNull SafeViews views,
                @NonNull PlaygroundResources resources,
                @NonNull Map<@NonNull String, @NonNull String> environment, @NonNull PlaygroundSaml saml) {
            this.config = config; this.sessions = sessions; this.views = views;
            this.resources = resources; this.environment = environment; this.saml = saml;
        }
    }

    private static final class MutableClock extends Clock {
        private final @NonNull AtomicReference<@NonNull Instant> now;
        private MutableClock(@NonNull Instant initial) { this.now = new AtomicReference<>(initial); }
        @Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
        @Override public @NonNull Instant instant() { return now.get(); }
    }
}
