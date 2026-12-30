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
package example.passkeys;

import com.revetsec.testkit.VirtualPasskeyDevice;
import com.soklet.HttpMethod;
import com.soklet.MarshaledResponse;
import com.soklet.MarshaledResponseBody;
import com.soklet.Request;
import com.soklet.ResponseCookie;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Passwords, security keys and automatic passkeys together: no step may stand in for a missing factor. */
final class PasskeyAdoptionTests {
    private static final String ORIGIN = "https://passkeys.example.test:9443";
    private static final String PASSWORD = "A".repeat(43);
    private static final String NEW_PASSWORD = "correct-horse-battery";

    private final @NonNull SessionClock clock = new SessionClock();
    private final @NonNull List<@NonNull String> mail = new ArrayList<>();
    private final @NonNull PasskeyApp app;

    PasskeyAdoptionTests() throws Exception {
        this.app = new PasskeyApp(ORIGIN, "passkeys.example.test", PASSWORD, this.clock, this.mail::add);
    }

    @Test void anAutomaticPasskeyIsAnnouncedAndNeedsThePasswordOnce() throws Exception {
        Browser browser = new Browser();
        browser.signInWithPassword(PASSWORD);
        Passkey passkey = browser.createAutomaticPasskey();
        assertEquals(1, this.mail.size());
        assertTrue(this.mail.get(0).startsWith("A passkey was created for your account"), this.mail.toString());
        assertTrue(browser.list().contains("\"mode\":\"PASSKEY_UPGRADE\""));

        Browser other = new Browser();
        assertEquals("Enter your password too.", other.signInWithPasskey(passkey, 200));
        assertEquals("password", other.step());
        other.assertNotSignedIn();
        other.post(403, this.app::accessLogin, Map.of("X-Demo-Access-Key", "B".repeat(43)), null);
        other.assertNotSignedIn();
        other.post(200, this.app::accessLogin, Map.of("X-Demo-Access-Key", PASSWORD), null);
        assertEquals("account", other.step());
        assertFalse(other.page().contains("data-upgrade='true'"), "This sign-in already had a passkey");

        Browser later = new Browser();
        assertEquals("Signed in.", later.signInWithPasskey(passkey, 200));
        Ceremony reauthentication = later.start(this.app::beginReauthentication, Map.of());
        later.finish(200, this.app::finishReauthentication, reauthentication, passkey.device().get(reauthentication.json()));
    }

    @Test void theOwnerHearsAboutEveryNewCredential() throws Exception {
        Browser browser = new Browser();
        browser.signInWithPassword(PASSWORD);
        Ceremony ceremony = browser.start(this.app::beginRegistration, Map.of("X-Demo-Access-Key", PASSWORD));
        browser.finish(400, this.app::finishRegistration, ceremony,
                VirtualPasskeyDevice.fromOrigin(ORIGIN).create(withoutUserVerification(ceremony.json())));
        assertEquals(List.of(), this.mail, "Nothing was stored");
        browser.finish(200, this.app::finishRegistration, ceremony,
                VirtualPasskeyDevice.fromOrigin(ORIGIN).create(ceremony.json()));
        assertEquals(1, this.mail.size(), this.mail.toString());
        assertTrue(this.mail.get(0).startsWith("A passkey was added to your account."), this.mail.toString());

        browser.addSecurityKey();
        assertEquals(2, this.mail.size(), this.mail.toString());
        assertTrue(this.mail.get(1).startsWith("A security key was added to your account. The password alone no longer"),
                this.mail.toString());
    }

    @Test void aPageCannotTurnOffUserVerificationAtSignIn() throws Exception {
        Browser browser = new Browser();
        browser.signInWithPassword(PASSWORD);
        Passkey passkey = browser.createAutomaticPasskey();
        Browser other = new Browser();
        Ceremony ceremony = other.start(this.app::beginSignIn, Map.of());
        other.finish(400, this.app::finishSignIn, ceremony, passkey.device().get(withoutUserVerification(ceremony.json())));
        assertEquals("login", other.step());
    }

    @Test void theUpgradeRunsOnceShortlyAfterEveryFactor() throws Exception {
        Browser browser = new Browser();
        browser.post(403, this.app::beginUpgrade, Map.of(), null);
        browser.signInWithPassword(PASSWORD);
        assertTrue(browser.page().contains("data-upgrade='true'"));
        browser.start(this.app::beginUpgrade, Map.of());
        browser.post(403, this.app::beginUpgrade, Map.of(), null);
        assertFalse(browser.page().contains("data-upgrade='true'"));

        Browser late = new Browser();
        late.signInWithPassword(PASSWORD);
        this.clock.advance(Duration.ofMinutes(1));
        assertFalse(late.page().contains("data-upgrade='true'"));
        late.post(403, this.app::beginUpgrade, Map.of(), null);

        Passkey key = late.addSecurityKey();
        Browser twoFactors = new Browser();
        twoFactors.post(200, this.app::accessLogin, Map.of("X-Demo-Access-Key", PASSWORD), null);
        assertFalse(twoFactors.page().contains("data-upgrade='true'"), "The second factor is still missing");
        twoFactors.post(403, this.app::beginUpgrade, Map.of(), null);
        twoFactors.useSecurityKey(key);
        assertTrue(twoFactors.page().contains("data-upgrade='true'"));
        twoFactors.start(this.app::beginUpgrade, Map.of());
    }

    @Test void aSecurityKeyIsOnlyASecondFactor() throws Exception {
        Browser browser = new Browser();
        browser.signInWithPassword(PASSWORD);
        browser.post(403, this.app::beginSecurityKey, Map.of(), null);
        Passkey key = browser.addSecurityKey();

        Browser alone = new Browser();
        alone.post(403, this.app::beginSecondFactor, Map.of(), null);
        Ceremony signIn = alone.start(this.app::beginSignIn, Map.of());
        assertTrue(assertThrows(IllegalStateException.class, () -> key.device().get(signIn.json())).getMessage()
                .startsWith("NotAllowedError"), "The browser finds no passkey on the key");
        assertEquals("login", alone.step());

        Browser both = new Browser();
        both.post(200, this.app::accessLogin, Map.of("X-Demo-Access-Key", PASSWORD), null);
        assertEquals("second-factor", both.step());
        both.assertNotSignedIn();
        Ceremony ceremony = both.start(this.app::beginSecondFactor, Map.of());
        String answer = key.device().get(ceremony.json());
        both.finish(400, this.app::finishSecondFactor, ceremony, answer.replace(
                Browser.capture(answer, "\"signature\":\"([A-Za-z0-9_-]+)\""),
                Browser.capture(key.device().get(ceremony.json()), "\"signature\":\"([A-Za-z0-9_-]+)\"")));
        both.assertNotSignedIn();
        both.useSecurityKey(key);
        assertEquals("account", both.step());
        both.list();
    }

    @Test void theServerRefusesASecurityKeyThatAChangedPageTurnedIntoAPasskey() throws Exception {
        Browser browser = new Browser();
        browser.signInWithPassword(PASSWORD);
        Passkey key = browser.register(this.app::beginSecurityKey, Map.of("X-Demo-Access-Key", PASSWORD),
                securityKey(), json -> json.replace("\"residentKey\":\"discouraged\"", "\"residentKey\":\"required\""));
        Browser alone = new Browser();
        alone.signInWithPasskey(key, 400);
        assertEquals("login", alone.step());
    }

    @Test void aPasswordResetKeepsTheSecondFactorAndShowsThePasskeys() throws Exception {
        Browser thief = new Browser();
        thief.signInWithPassword(PASSWORD);
        Passkey planted = thief.register(this.app::beginRegistration, Map.of("X-Demo-Access-Key", PASSWORD),
                VirtualPasskeyDevice.fromOrigin(ORIGIN), json -> json);
        Browser owner = new Browser();
        owner.signInWithPassword(PASSWORD);
        Passkey key = owner.addSecurityKey();
        this.mail.clear();

        Browser reset = new Browser();
        reset.post(200, this.app::beginReset, Map.of(), null);
        String code = this.mail.get(0).replaceFirst(".*: ", "");
        reset.post(403, this.app::finishReset, Map.of("X-Demo-Reset-Code", "B".repeat(43), "X-Demo-Access-Key", NEW_PASSWORD), null);
        reset.post(403, this.app::finishReset, Map.of("X-Demo-Reset-Code", code, "X-Demo-Access-Key", "short"), null);
        reset.post(200, this.app::finishReset, Map.of("X-Demo-Reset-Code", code, "X-Demo-Access-Key", NEW_PASSWORD), null);
        assertEquals("second-factor", reset.step(), "A mailed code replaces the password, not the security key");
        assertEquals("login", thief.step());
        assertEquals("login", owner.step());
        new Browser().post(403, this.app::finishReset, Map.of("X-Demo-Reset-Code", code, "X-Demo-Access-Key", NEW_PASSWORD), null);
        new Browser().post(403, this.app::accessLogin, Map.of("X-Demo-Access-Key", PASSWORD), null);

        assertEquals("Enter your password too.", thief.signInWithPasskey(planted, 200));
        thief.assertNotSignedIn();

        reset.useSecurityKey(key);
        assertEquals("review", reset.step());
        assertFalse(reset.page().contains("data-upgrade='true'"));
        for (Function<Request, MarshaledResponse> route : List.<Function<Request, MarshaledResponse>>of(
                this.app::beginUpgrade, this.app::beginReauthentication, this.app::sensitiveAction))
            reset.post(403, route, Map.of(), null);
        reset.post(403, this.app::beginRegistration, Map.of("X-Demo-Access-Key", NEW_PASSWORD), null);
        assertTrue(reset.list().contains(planted.credentialId()));
        reset.post(403, this.app::listCredentials, Map.of("X-Passkey-Signal", "review"), null);
        reset.post(200, this.app::removeCredential, Map.of("X-Credential-Id", planted.credentialId()), null);
        // The sign-in that waited for the password ends with its passkey, even if the password is right.
        thief.post(400, this.app::accessLogin, Map.of("X-Demo-Access-Key", NEW_PASSWORD), null);
        thief.assertNotSignedIn();
        reset.post(200, this.app::finishReview, Map.of(), null);
        assertEquals("account", reset.step());
        reset.post(403, this.app::removeCredential, Map.of("X-Credential-Id", key.credentialId()), null);
        new Browser().signInWithPasskey(planted, 400);
    }

    @Test void aResetCodeExpires() throws Exception {
        Browser reset = new Browser();
        reset.post(200, this.app::beginReset, Map.of(), null);
        String code = this.mail.get(0).replaceFirst(".*: ", "");
        this.clock.advance(Duration.ofMinutes(10));
        new Browser().post(403, this.app::finishReset, Map.of("X-Demo-Reset-Code", code, "X-Demo-Access-Key", NEW_PASSWORD), null);
    }

    @Test void onlyTheNameLocalhostRunsWithoutHttps() throws Exception {
        PasskeyApp local = new PasskeyApp("http://localhost:8093", "localhost", PASSWORD, Clock.systemUTC());
        Request home = Request.withRawUrl(HttpMethod.GET, "/").headers(Map.of("Host", List.of("localhost:8093"))).build();
        assertEquals(200, local.index(home).getStatusCode());
        for (String[] refused : new String[][] {{"http://127.0.0.1:8093", "127.0.0.1"}, {"http://localhost:8093", "example.test"},
                {"http://app.localhost:8093", "localhost"}, {"http://passkeys.example.test", "passkeys.example.test"}})
            assertThrows(IllegalArgumentException.class, () -> new PasskeyApp(refused[0], refused[1], PASSWORD, Clock.systemUTC()),
                    refused[0]);
    }

    /** A page script that asks for a weaker ceremony than the server did. */
    private static @NonNull String withoutUserVerification(@NonNull String options) {
        assertTrue(options.contains("\"userVerification\":\"required\""));
        return options.replace("\"userVerification\":\"required\"", "\"userVerification\":\"discouraged\"");
    }

    private static @NonNull VirtualPasskeyDevice securityKey() {
        return VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).build();
    }

    private record Ceremony(@NonNull String id, @NonNull String json) { }

    private record Passkey(@NonNull VirtualPasskeyDevice device, @NonNull String credentialId) { }

    /** One browser profile: it keeps the newest session cookie and reads the CSRF token from the page. */
    private final class Browser {
        private @NonNull String cookie = "";

        @NonNull String page() {
            Map<String, List<String>> headers = new LinkedHashMap<>(Map.of("Host", List.of("passkeys.example.test:9443")));
            if (!this.cookie.isEmpty()) headers.put("Cookie", List.of(this.cookie));
            MarshaledResponse response = PasskeyAdoptionTests.this.app.index(
                    Request.withRawUrl(HttpMethod.GET, "/").headers(headers).build());
            assertEquals(200, response.getStatusCode());
            keepCookie(response);
            return body(response);
        }

        @NonNull String step() { return capture(page(), "data-step='([a-z-]+)'"); }

        @NonNull String post(int expected, @NonNull Function<@NonNull Request, @NonNull MarshaledResponse> route,
                @NonNull Map<@NonNull String, @NonNull String> extra, byte @org.jspecify.annotations.Nullable [] content) {
            String csrf = capture(page(), "data-csrf='([A-Za-z0-9_-]{43})'");
            Map<String, List<String>> headers = new LinkedHashMap<>(Map.of("Host", List.of("passkeys.example.test:9443"),
                    "Origin", List.of(ORIGIN), "Cookie", List.of(this.cookie), "X-CSRF-Token", List.of(csrf)));
            extra.forEach((name, value) -> headers.put(name, List.of(value)));
            Request.RawBuilder request = Request.withRawUrl(HttpMethod.POST, "/route").headers(headers);
            if (content != null) request.body(content);
            MarshaledResponse response = route.apply(request.build());
            assertEquals(expected, response.getStatusCode(), body(response));
            keepCookie(response);
            return body(response);
        }

        @NonNull Ceremony start(@NonNull Function<@NonNull Request, @NonNull MarshaledResponse> route,
                @NonNull Map<@NonNull String, @NonNull String> extra) {
            String json = post(200, route, extra, null);
            return new Ceremony(capture(json, "\"ceremonyId\":\"([A-Za-z0-9_-]{43})\""), json);
        }

        @NonNull String finish(int expected, @NonNull Function<@NonNull Request, @NonNull MarshaledResponse> route,
                @NonNull Ceremony ceremony, @NonNull String credential) {
            return post(expected, route, Map.of("X-Ceremony-Id", ceremony.id(), "Content-Type", "application/json"),
                    credential.getBytes(StandardCharsets.UTF_8));
        }

        void signInWithPassword(@NonNull String password) {
            post(200, PasskeyAdoptionTests.this.app::accessLogin, Map.of("X-Demo-Access-Key", password), null);
            assertEquals("account", step());
        }

        @NonNull String signInWithPasskey(@NonNull Passkey passkey, int expected) {
            Ceremony ceremony = start(PasskeyAdoptionTests.this.app::beginSignIn, Map.of());
            return finish(expected, PasskeyAdoptionTests.this.app::finishSignIn, ceremony, passkey.device().get(ceremony.json()));
        }

        /** Registers on the device, with the options as the page script passes them on. */
        @NonNull Passkey register(@NonNull Function<@NonNull Request, @NonNull MarshaledResponse> route,
                @NonNull Map<@NonNull String, @NonNull String> extra, @NonNull VirtualPasskeyDevice device,
                @NonNull UnaryOperator<@NonNull String> page) {
            Ceremony ceremony = start(route, extra);
            String created = device.create(page.apply(ceremony.json()));
            finish(200, PasskeyAdoptionTests.this.app::finishRegistration, ceremony, created);
            return new Passkey(device, capture(created, "\"id\":\"([A-Za-z0-9_-]+)\""));
        }

        @NonNull Passkey createAutomaticPasskey() {
            return register(PasskeyAdoptionTests.this.app::beginUpgrade, Map.of(), VirtualPasskeyDevice.fromOrigin(ORIGIN),
                    json -> json);
        }

        @NonNull Passkey addSecurityKey() {
            return register(PasskeyAdoptionTests.this.app::beginSecurityKey, Map.of("X-Demo-Access-Key", PASSWORD),
                    securityKey(), json -> json);
        }

        void useSecurityKey(@NonNull Passkey key) {
            Ceremony ceremony = start(PasskeyAdoptionTests.this.app::beginSecondFactor, Map.of());
            finish(200, PasskeyAdoptionTests.this.app::finishSecondFactor, ceremony, key.device().get(ceremony.json()));
        }

        @NonNull String list() { return post(200, PasskeyAdoptionTests.this.app::listCredentials, Map.of(), null); }

        void assertNotSignedIn() {
            assertTrue(page().contains("data-authenticated='false'"));
            for (Function<Request, MarshaledResponse> route : List.<Function<Request, MarshaledResponse>>of(
                    PasskeyAdoptionTests.this.app::listCredentials, PasskeyAdoptionTests.this.app::sensitiveAction,
                    PasskeyAdoptionTests.this.app::beginReauthentication, PasskeyAdoptionTests.this.app::beginUpgrade,
                    PasskeyAdoptionTests.this.app::finishReview)) post(403, route, Map.of(), null);
            post(403, PasskeyAdoptionTests.this.app::beginRegistration, Map.of("X-Demo-Access-Key", PASSWORD), null);
        }

        private void keepCookie(@NonNull MarshaledResponse response) {
            for (ResponseCookie value : response.getCookies())
                this.cookie = value.getName() + "=" + value.getValue().orElseThrow();
        }

        private static @NonNull String capture(@NonNull String text, @NonNull String pattern) {
            Matcher match = Pattern.compile(pattern).matcher(text);
            assertTrue(match.find(), pattern);
            return match.group(1);
        }

        private static @NonNull String body(@NonNull MarshaledResponse response) {
            return new String(((MarshaledResponseBody.Bytes) response.getBody().orElseThrow()).getBytes(), StandardCharsets.UTF_8);
        }
    }

    /** Moves only the application's session time; the library keeps its own clock. */
    private static final class SessionClock extends Clock {
        private @NonNull Instant now = Instant.parse("2026-01-01T00:00:00Z");
        void advance(@NonNull Duration duration) { this.now = this.now.plus(duration); }
        @Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
        @Override public @NonNull Instant instant() { return this.now; }
    }
}
