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

package com.revetsec.oidc;

import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

final class OidcBackChannelLogoutTests {
    private static final String ISSUER = "https://issuer.example";
    private static final Instant NOW = OidcLogoutFixtures.NOW;
    private static final List<String> FORM = List.of("application/x-www-form-urlencoded");
    private static final OidcClient CLIENT = clientBuilder().build();

    private static OidcClient.@NonNull Builder clientBuilder() {
        return OidcClient.withProviderMetadata(
            OidcProviderMetadata.withIssuer(ISSUER)
                    .authorizationEndpoint(URI.create(ISSUER + "/authorize"))
                    .tokenEndpoint(URI.create(ISSUER + "/token"))
                    .jwksUri(URI.create(ISSUER + "/jwks")).build())
            .clientId("client").redirectUri(OidcLogoutFixtures.LOGIN)
            .jwksSource(OidcLogoutFixtures.keys(null)).clockSkew(Duration.ZERO)
            .clock(Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test void verifiesSessionAndSubjectWithoutContactingTheProvider() {
        for (String type : new String[] {null, "JWT", "logout+jwt"}) {
            var result = assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, verify(claims(), type));
            assertEquals(ISSUER, result.getIssuer());
            assertEquals("session-42", result.getSessionId().orElseThrow());
            assertEquals("subject-17", result.getSubject().orElseThrow());
            assertEquals("event-23", result.getTokenId());
            assertEquals(NOW, result.getIssuedAt());
            assertFalse(result.toString().contains("subject-17"));
        }
        var onlySession = claims();
        onlySession.remove("sub");
        assertTrue(assertInstanceOf(OidcBackChannelLogoutResult.Verified.class,
                verify(onlySession, null)).getSubject().isEmpty());
        var onlySubject = claims();
        onlySubject.remove("sid");
        assertTrue(assertInstanceOf(OidcBackChannelLogoutResult.Verified.class,
                verify(onlySubject, null)).getSessionId().isEmpty());
    }

    @Test void enforcesSessionRequirementPerRegistration() {
        OidcClient strict = clientBuilder().requireBackChannelLogoutSessionId(true).build();
        var values = claims();
        byte[] both = form("logout_token=" + signed(values, null));
        assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, strict.verifyBackChannelLogoutResult(FORM, both));
        values.remove("sub");
        byte[] onlySession = form("logout_token=" + signed(values, null));
        assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, strict.verifyBackChannelLogoutResult(FORM, onlySession));
        values = claims();
        values.remove("sid");
        byte[] onlySubject = form("logout_token=" + signed(values, null));
        var rejected = assertInstanceOf(OidcBackChannelLogoutResult.Rejected.class,
                strict.verifyBackChannelLogoutResult(FORM, onlySubject));
        assertEquals(OidcBackChannelLogoutResult.Reason.INVALID_TOKEN, rejected.getReason());
        for (Boolean optional : new Boolean[] {null, false}) {
            OidcClient client = clientBuilder().requireBackChannelLogoutSessionId(true)
                    .requireBackChannelLogoutSessionId(optional).build();
            assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, client.verifyBackChannelLogoutResult(FORM, onlySubject));
        }
    }

    @Test void requiresRegisteredClaimsAndUsableSessionSelectors() {
        for (String field : List.of("iss", "aud", "iat", "exp", "jti", "events")) {
            var missing = claims();
            missing.remove(field);
            assertRejected(missing);
        }
        var neither = claims();
        neither.remove("sub");
        neither.remove("sid");
        assertRejected(neither);
        for (String field : List.of("sid", "sub", "jti", "iss", "aud")) {
            var empty = claims();
            empty.put(field, JsonString.fromValue(""));
            assertRejected(empty);
        }
        var nonce = claims();
        nonce.put("nonce", JsonNull.defaultInstance());
        assertRejected(nonce);
        var wrongAudience = claims();
        wrongAudience.put("aud", JsonArray.fromElements(List.of(JsonString.fromValue("client"), JsonString.fromValue("other"))));
        assertRejected(wrongAudience);
        var wrongEvent = claims();
        wrongEvent.put("events", JsonObject.builder().put("other", JsonObject.builder().build()).build());
        assertRejected(wrongEvent);
        var stale = claims();
        stale.putAll(JsonObject.builder().put("iat", NOW.minusSeconds(301).getEpochSecond()).build().getMembers());
        assertRejected(stale);
    }

    @Test void enforcesIssuanceAndExpiryBoundaries() {
        var atMaximumAge = claims();
        atMaximumAge.putAll(JsonObject.builder().put("iat", NOW.minusSeconds(300).getEpochSecond()).build().getMembers());
        assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, verify(atMaximumAge, null));
        var future = claims();
        future.putAll(JsonObject.builder().put("iat", NOW.plusSeconds(1).getEpochSecond()).build().getMembers());
        assertRejected(future);
        var expired = claims();
        expired.putAll(JsonObject.builder().put("iat", NOW.minusSeconds(10).getEpochSecond())
                .put("exp", NOW.getEpochSecond()).build().getMembers());
        assertRejected(expired);
        for (String field : List.of("iat", "exp", "events", "sid", "sub", "jti")) {
            var invalidType = claims();
            invalidType.put(field, JsonNull.defaultInstance());
            assertRejected(invalidType);
        }
    }

    @Test void requiresTheConfiguredIssuerSigningKeyAndAlgorithm() {
        var differentIssuer = claims();
        differentIssuer.put("iss", JsonString.fromValue(ISSUER + "/other"));
        assertRejected(differentIssuer);
        String payload = JsonObject.fromMembers(claims()).toJson();
        String otherProvider = TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key")
                .payload(payload).sign(TestJwk.Fixture.IDP_SIGNING_RSA_3072.getPrivateKey());
        String otherAlgorithm = TestJws.withAlgorithm(TestJws.Algorithm.ES256).kid("key")
                .payload(payload).sign(TestJwk.Fixture.IDP_SIGNING_EC_P256.getPrivateKey());
        for (String compact : List.of(otherProvider, otherAlgorithm)) {
            var rejected = assertInstanceOf(OidcBackChannelLogoutResult.Rejected.class,
                    CLIENT.verifyBackChannelLogoutResult(FORM, form("logout_token=" + compact)));
            assertEquals(OidcBackChannelLogoutResult.Reason.INVALID_TOKEN, rejected.getReason());
        }
    }

    @Test void unavailableKeysProduceAnUnavailableResult() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            server.script("/jwks", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(503, "{}")));
            OidcClient client = OidcLogoutFixtures.builder(server, Clock.fixed(NOW, ZoneOffset.UTC))
                    .jwksSource(null).build();
            var values = claims();
            values.put("iss", JsonString.fromValue(server.getBaseUri().toString()));
            assertInstanceOf(OidcBackChannelLogoutResult.Unavailable.class,
                    client.verifyBackChannelLogoutResult(FORM, form("logout_token=" + signed(values, "JWT"))));
            assertEquals(1, server.getHitCount("/jwks"));
        }
    }

    @Test void unavailableClockDuringDiscoveryOrVerificationReturnsUnavailable() throws Exception {
        Clock unavailable = Clock.offset(Clock.fixed(Instant.MAX, ZoneOffset.UTC), Duration.ofSeconds(1));
        try (TestHttpsServer server = TestHttpsServer.start()) {
            String issuer = server.getBaseUri().toString();
            var values = claims();
            values.put("iss", JsonString.fromValue(issuer));
            byte[] body = form("logout_token=" + signed(values, "logout+jwt"));
            var discovery = OidcClient.withIssuer(issuer).clientId("client")
                    .redirectUri(OidcLogoutFixtures.LOGIN).clock(unavailable).build();
            var knownProvider = OidcLogoutFixtures.builder(server, unavailable).build();
            var remoteKeys = OidcLogoutFixtures.builder(server, unavailable).jwksSource(null).build();
            for (OidcClient client : List.of(discovery, knownProvider, remoteKeys)) {
                assertInstanceOf(OidcBackChannelLogoutResult.Unavailable.class,
                        client.verifyBackChannelLogoutResult(FORM, body));
            }
            assertEquals(0, server.getHitCount("/.well-known/openid-configuration"));
            assertEquals(0, server.getHitCount("/jwks"));
        }
    }

    @Test void validatesTheRawFormBeforeLookingUpKeys() {
        String compact = signed(claims(), null);
        assertInstanceOf(OidcBackChannelLogoutResult.Verified.class, CLIENT.verifyBackChannelLogoutResult(
                List.of("application/x-www-form-urlencoded; charset=utf-8"), form("extra=x&logout_token=" + compact)));
        for (String body : List.of("no_token=one", "logout_token=", "logout_token=%",
                "logout_token=" + compact + "&logout_token=" + compact)) {
            assertMalformed(CLIENT.verifyBackChannelLogoutResult(FORM, form(body)));
        }
        for (List<String> header : List.of(List.<String>of(), List.of("text/plain"),
                List.of("application/x-www-form-urlencoded;charset=latin1"), List.of(FORM.get(0), FORM.get(0)))) {
            assertMalformed(CLIENT.verifyBackChannelLogoutResult(header, form("logout_token=" + compact)));
        }
        assertMalformed(CLIENT.verifyBackChannelLogoutResult(FORM, new byte[65_537]));
    }

    private static void assertRejected(@NonNull Map<@NonNull String, @NonNull JsonValue> claims) {
        var failure = assertInstanceOf(OidcBackChannelLogoutResult.Rejected.class, verify(claims, null));
        assertEquals(OidcBackChannelLogoutResult.Reason.INVALID_TOKEN, failure.getReason());
    }

    private static void assertMalformed(@NonNull OidcBackChannelLogoutResult result) {
        assertEquals(OidcBackChannelLogoutResult.Reason.MALFORMED_REQUEST,
                assertInstanceOf(OidcBackChannelLogoutResult.Rejected.class, result).getReason());
    }

    private static @NonNull Map<@NonNull String, @NonNull JsonValue> claims() {
        return new LinkedHashMap<>(JsonObject.builder().put("iss", ISSUER).put("aud", "client")
                .put("sub", "subject-17").put("sid", "session-42").put("jti", "event-23")
                .put("iat", NOW.getEpochSecond()).put("exp", NOW.plusSeconds(120).getEpochSecond())
                .put("events", JsonObject.builder().put("http://schemas.openid.net/event/backchannel-logout",
                        JsonObject.builder().build()).build()).build().getMembers());
    }

    private static @NonNull OidcBackChannelLogoutResult verify(@NonNull Map<@NonNull String, @NonNull JsonValue> claims,
            @Nullable String type) {
        return CLIENT.verifyBackChannelLogoutResult(FORM, form("logout_token=" + signed(claims, type)));
    }

    private static byte @NonNull [] form(@NonNull String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static @NonNull String signed(@NonNull Map<@NonNull String, @NonNull JsonValue> claims,
            @Nullable String type) {
        return TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key").typ(type)
                .payload(JsonObject.fromMembers(claims).toJson()).sign(TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
    }
}
