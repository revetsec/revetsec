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

import org.jspecify.annotations.NonNull;

import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.jose.*;
import com.revetsec.oauth.*;
import com.revetsec.testing.*;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws.Algorithm;
import com.revetsec.json.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.DynamicTest;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

final class OidcAuthenticationResultTests {
    private static final URI CALLBACK = URI.create("https://rp.example/callback");
    private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String ACCESS = "TEST-ONLY-access-sentinel";
    private static final String REFRESH = "TEST-ONLY-refresh-sentinel";
    private static final String CODE = "TEST-ONLY-code-sentinel";

    @Test
    void successRunsOnceAndAtomicReplayReleasesNoAuthentication() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            AtomicInteger completed = new AtomicInteger();
            OidcClient client = builder(server).observer(new OidcObserver() {
                @Override public void didCompleteAuthentication() { completed.incrementAndGet(); }
            }).build();
            AuthorizationRedirect redirect = client.beginAuthentication();
            String token = sign(claims(server, nonce(redirect)), false);
            respond(server, "/token", 200, "application/json", response(token, "Bearer"));
            InMemoryPendingAuthorizationStore store = InMemoryPendingAuthorizationStore.builder().clock(CLOCK).build();
            com.revetsec.BrowserBinding binding = com.revetsec.BrowserBinding.fromTrustedPersistence("browser");
            org.junit.jupiter.api.Assertions.assertEquals(PendingAuthorizationSaveResult.SAVED, redirect.getPendingAuthorization().saveToResult(store, binding));
            PendingAuthorizationSource source = PendingAuthorizationSource.fromStore(store, binding);
            OidcAuthenticationResult.Succeeded success = assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
                    client.completeAuthenticationResult(callback(redirect), source, CALLBACK));
            assertEquals("subject", success.getAuthentication().getSubject());
            assertEquals(ACCESS, success.getAuthentication().getTokens().getAccessToken().getValue());
            assertRedacted(success.toString(), List.of(token, ACCESS, REFRESH, CODE, "subject"));
            OidcAuthenticationResult.RejectedAuthorization replay = assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class,
                    client.completeAuthenticationResult(callback(redirect), source, CALLBACK));
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND, replay.getReason());
            assertEquals(1, server.getRequests().size()); assertEquals(1, completed.get());
        }
    }

    @Test
    void pendingStoreFaultReturnsFixedFailureWithoutIdentityOrTokenPost() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            OidcClient client = builder(server).build();
            AuthorizationRedirect redirect = client.beginAuthentication();
            PendingAuthorizationStore broken = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state, @NonNull String opaque,
                                           @NonNull Instant expiry, @NonNull Duration remaining) { return PendingAuthorizationSaveResult.SAVED; }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                                                                             @NonNull Duration remaining) {
                    throw new IllegalStateException("TEST-ONLY-secret-provider-detail");
                }
            };
            PendingAuthorizationSource source = PendingAuthorizationSource.fromStore(broken,
                    com.revetsec.BrowserBinding.fromTrustedPersistence("browser"));
            OidcAuthenticationResult.Failed result = assertInstanceOf(OidcAuthenticationResult.Failed.class,
                    client.completeAuthenticationResult(callback(redirect), source, CALLBACK));
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_STORE_UNAVAILABLE, result.getReason());
            assertRedacted(result.toString(), List.of(ACCESS, REFRESH, CODE, "TEST-ONLY-secret-provider-detail"));
            assertEquals(0, server.getRequests().size());
        }
    }

    @TestFactory
    @NonNull Stream<@NonNull DynamicTest> rejectedIdTokensNeverReleaseEndpointTokensOrIdentity() {
        return Stream.of("expiry", "nonce", "signature").map(kind -> DynamicTest.dynamicTest(kind, () -> {
            try (TestHttpsServer server = TestHttpsServer.start()) {
                AtomicInteger rejected = new AtomicInteger();
                OidcClient client = builder(server).clockSkew(Duration.ZERO).observer(new OidcObserver() {
                    @Override public void didRejectIdToken(@NonNull OidcValidationException failure) { rejected.incrementAndGet(); }
                }).build();
                AuthorizationRedirect redirect = client.beginAuthentication();
                Map<String, String> claims = claims(server, nonce(redirect));
                if (kind.equals("expiry")) claims.put("exp", Long.toString(NOW.getEpochSecond()));
                if (kind.equals("nonce")) claims.put("nonce", "\"TEST-ONLY-wrong-nonce\"");
                String token = sign(claims, kind.equals("signature"));
                respond(server, "/token", 200, "application/json", response(token, "Bearer"));
                OidcAuthenticationResult.RejectedIdToken failure = assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class,
                        client.completeAuthenticationResult(callback(redirect), sealed(redirect), CALLBACK));
                OidcValidationException.Reason expected = switch (kind) {
                    case "expiry" -> OidcValidationException.Reason.EXPIRED;
                    case "nonce" -> OidcValidationException.Reason.NONCE_MISMATCH;
                    default -> OidcValidationException.Reason.ID_TOKEN_SIGNATURE_INVALID;
                };
                assertEquals(expected, failure.getReason());
                if (kind.equals("nonce")) assertTrue(failure.getJoseReason().isEmpty());
                else assertTrue(failure.getJoseReason().isPresent());
                assertRedacted(failure.toString(), List.of(token, ACCESS, REFRESH, CODE, nonce(redirect), "subject"));
                assertEquals(1, rejected.get()); assertEquals(1, server.getRequests().size());
            }
        }));
    }

    @Test
    void denialStillRequiresBrowserBindingAndProviderFailuresRemainExceptions() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            OidcClient client = builder(server).build();
            var data = Map.of("returnTo", "/account");
            AuthorizationRedirect redirect = client.beginAuthentication(OidcAuthenticationOptions.builder().applicationData(data).build());
            String state = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("state").get(0);
            PendingAuthorizationSource source = sealed(redirect);
            assertEquals(OAuthException.Reason.STATE_MISMATCH, assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class,
                    client.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=wrong&error=access_denied")).getResponse(), source, CALLBACK)).getReason());
            var denial = assertInstanceOf(OidcAuthenticationResult.Denied.class,
                    client.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + state + "&error=access_denied")).getResponse(), source, CALLBACK));
            assertEquals(data, denial.getApplicationData());
            assertFalse(denial.toString().contains("/account"));
            var error = assertInstanceOf(OidcAuthenticationResult.RejectedAuthorizationError.class, client.completeAuthenticationResult(
                    assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + state + "&error=temporarily_unavailable")).getResponse(), source, CALLBACK));
            assertEquals(com.revetsec.oauth.OAuthEndpointError.TEMPORARILY_UNAVAILABLE, error.getError());
            assertEquals(data, error.getApplicationData());
            assertThrows(UnsupportedOperationException.class, () -> error.getApplicationData().clear());
            assertFalse(error.toString().contains("/account"));
            assertEquals(0, server.getRequests().size());
            respond(server, "/token", 503, "application/json", "{\"error\":\"temporarily_unavailable\"}");
            assertThrows(OAuthErrorResponseException.class, () -> client.completeAuthenticationResult(callback(redirect), source, CALLBACK));
            assertEquals(1, server.getRequests().size());
        }
    }
	private static void respond(@NonNull TestHttpsServer server, @NonNull String path, int status, @NonNull String mediaType, @NonNull String body) { server.script(path, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(status).header("Content-Type", mediaType).body(body.getBytes(StandardCharsets.UTF_8)).build())); }
	private static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server) {
		return OidcClient.withProviderMetadata(metadata(server)).clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient()).jwksSource(keys());
	}
	private static @NonNull StaticJwksSource keys() { return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson())).getJwks()); }
	private static @NonNull OidcProviderMetadata metadata(@NonNull TestHttpsServer server) { return OidcProviderMetadata.withIssuer(server.getBaseUri().toString()).authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks")).build(); }
	private static @NonNull PendingAuthorizationSource sealed(@NonNull AuthorizationRedirect redirect) { StateSealer sealer = TestSealers.fromFixedKey(); return PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer, "oidc"), sealer, "oidc"); }
	private static @NonNull String nonce(@NonNull AuthorizationRedirect redirect) throws Exception { return QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("nonce").get(0); }
	private static @NonNull String callbackQuery(@NonNull AuthorizationRedirect redirect) throws Exception { return "state=" + QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("state").get(0) + "&code=" + CODE; }
	private static @NonNull AuthorizationResponse callback(@NonNull AuthorizationRedirect redirect) throws Exception { return assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(callbackQuery(redirect))).getResponse(); }
	private static @NonNull Map<@NonNull String, @NonNull String> claims(@NonNull TestHttpsServer server, @NonNull String nonce) { Map<String, String> claims = new LinkedHashMap<>(); claims.put("iss", JsonText.string(server.getBaseUri().toString())); claims.put("sub", "\"subject\""); claims.put("aud", "\"client\""); claims.put("exp", Long.toString(NOW.plusSeconds(300).getEpochSecond())); claims.put("iat", Long.toString(NOW.getEpochSecond())); claims.put("nonce", JsonText.string(nonce)); return claims; }
	private static @NonNull String sign(@NonNull Map<@NonNull String, @NonNull String> claims, boolean forged) { return TestJws.withAlgorithm(Algorithm.RS256).kid("key").payload(JsonText.object(new ArrayList<>(claims.entrySet()))).sign(forged ? Fixture.NEGATIVE_ATTACKER_RSA_2048.getPrivateKey() : Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()); }
	private static @NonNull String response(@Nullable String token, @NonNull String type) { return "{\"access_token\":" + JsonText.string(ACCESS) + ",\"refresh_token\":" + JsonText.string(REFRESH) + ",\"token_type\":" + JsonText.string(type) + (token == null ? "" : ",\"id_token\":" + JsonText.string(token)) + "}"; }
	private static void assertRedacted(@NonNull String text, @NonNull List<@NonNull String> secrets) { for (String secret : secrets) assertFalse(text.contains(secret), "A string form disclosed a sentinel"); }
}
