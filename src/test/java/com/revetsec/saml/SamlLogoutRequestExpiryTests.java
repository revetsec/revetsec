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
package com.revetsec.saml;

import com.revetsec.testing.RewindableClock;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.Deflater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A logout request's NotOnOrAfter gets the clock skew, and its replay entry outlives that wider window. */
final class SamlLogoutRequestExpiryTests {
    private static final @NonNull Instant NOW = Instant.parse("2026-10-09T00:20:00Z");
    private static final @NonNull String SP = "https://sp.example.test/saml";
    private static final @NonNull String IDP = "https://idp.example.test/saml";
    private static final @NonNull URI SP_LOGOUT = URI.create("https://sp.example.test/logout");
    private static final @NonNull KeyPair KEY = rsa();

    @TestFactory @NonNull Stream<@NonNull DynamicTest> expiryGetsExactlyTheConfiguredSkew() {
        return Stream.of(Duration.ZERO, Duration.ofSeconds(1), Duration.ofMinutes(3), Duration.ofMinutes(5))
                .map(skew -> DynamicTest.dynamicTest("skew " + skew, () -> {
                    Instant firstRefused = NOW.minus(skew);
                    assertInstanceOf(SamlLogoutRequestResult.Accepted.class,
                            accept(sp(fixed(), skew), NOW, firstRefused.plusNanos(1).toString()));
                    for (Instant expired : List.of(firstRefused, firstRefused.minusNanos(1), Instant.EPOCH))
                        assertInstanceOf(SamlLogoutRequestResult.Rejected.class,
                                accept(sp(fixed(), skew), NOW, expired.toString()), expired.toString());
                }));
    }

    @Test void aMalformedExpiryIsRefusedAtAnySkew() throws Exception {
        for (String malformed : List.of("", "tomorrow", "2026-10-09", "2026-13-09T00:20:00Z"))
            assertInstanceOf(SamlLogoutRequestResult.Rejected.class,
                    accept(sp(fixed(), Duration.ofMinutes(5)), NOW, malformed), malformed);
    }

    @Test void aLaterExpiryNeverExtendsTheIssueInstantWindow() throws Exception {
        Duration skew = Duration.ofMinutes(3);
        Instant oldest = NOW.minus(Duration.ofMinutes(5)).minus(skew);
        String later = NOW.plus(Duration.ofHours(1)).toString();
        assertInstanceOf(SamlLogoutRequestResult.Rejected.class, accept(sp(fixed(), skew), oldest, later));
        assertInstanceOf(SamlLogoutRequestResult.Accepted.class, accept(sp(fixed(), skew), oldest.plusNanos(1), later));
    }

    @Test void theReplayEntryOutlivesTheWidenedWindow() throws Exception {
        Duration age = Duration.ofMinutes(15);
        Duration skew = Duration.ofMinutes(5);
        Instant expiry = NOW.plus(age);
        Instant lastAccepted = expiry.plus(skew).minusNanos(1);
        var clock = RewindableClock.fromInstant(NOW);
        SamlReplayCache backing = InMemorySamlReplayCache.fromLimit(clock, 8);
        List<Instant> retained = new ArrayList<>();
        SamlReplayCache cache = (key, expiresAt, remaining) -> {
            retained.add(expiresAt);
            return backing.markIfAbsent(key, expiresAt, remaining);
        };
        // The first node allows no skew. The second uses the widest policy and shares the replay cache.
        assertInstanceOf(SamlLogoutRequestResult.Accepted.class,
                accept(sp(clock, cache, Duration.ofSeconds(1), Duration.ZERO), NOW, expiry.toString()));
        clock.set(lastAccepted);
        assertInstanceOf(SamlLogoutRequestResult.Accepted.class,
                accept(sp(clock, InMemorySamlReplayCache.fromLimit(clock, 8), age, skew), NOW, expiry.toString()),
                "the widest policy would accept this request if it had no replay entry");
        assertInstanceOf(SamlLogoutRequestResult.Rejected.class,
                accept(sp(clock, cache, age, skew), NOW, expiry.toString()));
        assertFalse(retained.isEmpty());
        for (Instant until : retained) assertTrue(until.isAfter(lastAccepted));
        clock.set(expiry.plus(skew));
        assertInstanceOf(SamlLogoutRequestResult.Rejected.class,
                accept(sp(clock, InMemorySamlReplayCache.fromLimit(clock, 8), age, skew), NOW, expiry.toString()));
        assertEquals(2, retained.size());
    }

    private static @NonNull SamlLogoutRequestResult accept(@NonNull SamlServiceProvider sp, @NonNull Instant issued,
            @NonNull String notOnOrAfter) throws Exception {
        SamlIdentityProvider idp = SamlIdentityProvider.withEntityId(IDP).connectionId("tenant-one")
                .redirectSingleSignOnService(URI.create("https://idp.example.test/sso"))
                .signingKeys(List.of(KEY.getPublic())).build();
        return sp.acceptLogoutRequestResult(signed("<p:LogoutRequest xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol' "
                + "xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ID='_expiry-request' Version='2.0' IssueInstant='"
                + issued + "' NotOnOrAfter='" + notOnOrAfter + "' Destination='" + SP_LOGOUT + "'><a:Issuer>" + IDP
                + "</a:Issuer><a:NameID>alice</a:NameID><p:SessionIndex>session-123</p:SessionIndex></p:LogoutRequest>"), idp);
    }

    private static @NonNull SamlRedirectBindingMessage signed(@NonNull String xml) throws Exception {
        byte[] compressed = new byte[8_192];
        int length;
        Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        try {
            deflater.setInput(xml.getBytes(StandardCharsets.UTF_8));
            deflater.finish();
            length = deflater.deflate(compressed);
            assertTrue(deflater.finished());
        } finally { deflater.end(); }
        String query = "SAMLRequest=" + encoded(Arrays.copyOf(compressed, length)) + "&SigAlg="
                + URLEncoder.encode("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", StandardCharsets.UTF_8);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(KEY.getPrivate());
        signature.update(query.getBytes(StandardCharsets.US_ASCII));
        return assertInstanceOf(SamlRedirectBindingParseResult.Parsed.class,
                SamlRedirectBindingMessage.fromRawQueryResult(query + "&Signature=" + encoded(signature.sign()))).getMessage();
    }

    private static @NonNull String encoded(byte @NonNull [] value) {
        return URLEncoder.encode(Base64.getEncoder().encodeToString(value), StandardCharsets.UTF_8);
    }

    private static @NonNull Clock fixed() { return Clock.fixed(NOW, ZoneOffset.UTC); }

    private static @NonNull SamlServiceProvider sp(@NonNull Clock clock, @NonNull Duration skew) {
        return sp(clock, InMemorySamlReplayCache.fromLimit(clock, 8), Duration.ofMinutes(5), skew);
    }

    private static @NonNull SamlServiceProvider sp(@NonNull Clock clock, @NonNull SamlReplayCache replay,
            @NonNull Duration age, @NonNull Duration skew) {
        return SamlServiceProvider.withEntityId(SP).assertionConsumerServiceUrl(URI.create("https://sp.example.test/acs"))
                .singleLogoutServiceUrl(SP_LOGOUT).signingPrivateKey(KEY.getPrivate())
                .replayCache(replay).clock(clock).maximumResponseAge(age).clockSkew(skew).build();
    }

    private static @NonNull KeyPair rsa() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (java.security.NoSuchAlgorithmException exception) { throw new IllegalStateException(exception); }
    }
}
