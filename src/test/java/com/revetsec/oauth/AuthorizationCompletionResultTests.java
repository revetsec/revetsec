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

package com.revetsec.oauth;

import org.jspecify.annotations.NonNull;

import com.revetsec.StateSealer;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestTls;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

final class AuthorizationCompletionResultTests {
    private static final URI CALLBACK = URI.create("https://app.example/callback");

    @Test
    void successfulResultConsumesAtomicStateOnceAndReplayDoesNotPost() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            respond(server, 200, "{\"access_token\":\"TEST-ONLY-access\",\"token_type\":\"Bearer\"}");
            OAuthClient client = client(server);
            PendingAuthorization pending = client.beginAuthorization().getPendingAuthorization();
            InMemoryPendingAuthorizationStore store = InMemoryPendingAuthorizationStore.builder().build();
            org.junit.jupiter.api.Assertions.assertEquals(PendingAuthorizationSaveResult.SAVED, pending.saveToResult(store, "browser"));
            PendingAuthorizationSource source = PendingAuthorizationSource.fromStore(store, "browser");
            AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&code=TEST-ONLY-code")).getResponse();
            AuthorizationCompletionResult.Succeeded success = assertInstanceOf(AuthorizationCompletionResult.Succeeded.class,
                    client.completeAuthorizationResult(response, source, CALLBACK));
            assertEquals("TEST-ONLY-access", success.getTokens().getAccessToken().getValue());
            assertFalse(success.toString().contains("TEST-ONLY-access"));
            AuthorizationCompletionResult.Rejected replay = assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                    client.completeAuthorizationResult(response, source, CALLBACK));
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND, replay.getReason());
            assertEquals(1, server.getRequests().size());
        }
    }

    @Test
    void checkedDenialDoesNotBypassStateIssuerOrRouteAndObserversFireOnce() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            AtomicInteger rejected = new AtomicInteger();
            OAuthClient client = builder(server).observer(new OAuthObserver() {
                @Override public void didRejectCallback(@NonNull OAuthValidationException failure) {
                    rejected.incrementAndGet(); throw new IllegalStateException("TEST-ONLY-hook");
                }
            }).build();
            var data = Map.of("returnTo", "/account");
            PendingAuthorization pending = client.beginAuthorization(AuthorizationRequestOptions.builder().applicationData(data).build())
                    .getPendingAuthorization();
            PendingAuthorizationSource source = sealed(pending);
            AuthorizationCompletionResult.Rejected wrongState = assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                    client.completeAuthorizationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=wrong&error=access_denied")).getResponse(), source, CALLBACK));
            assertEquals(OAuthException.Reason.STATE_MISMATCH, wrongState.getReason());
            assertEquals(1, rejected.get());
            AuthorizationResponse wrongIssuer = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state()
                    + "&iss=https%3A%2F%2Fwrong.example&error=access_denied")).getResponse();
            assertEquals(OAuthException.Reason.ISSUER_MISMATCH, assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                    client.completeAuthorizationResult(wrongIssuer, source, CALLBACK)).getReason());
            AuthorizationResponse denied = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&error=access_denied&error_description=TEST-ONLY-prose")).getResponse();
            assertEquals(OAuthException.Reason.CALLBACK_URI_MISMATCH, assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                    client.completeAuthorizationResult(denied, source, URI.create("https://app.example/other"))).getReason());
            AuthorizationCompletionResult result = client.completeAuthorizationResult(denied, source, CALLBACK);
            var restored = assertInstanceOf(AuthorizationCompletionResult.Denied.class, result).getApplicationData();
            assertEquals(data, restored);
            assertThrows(UnsupportedOperationException.class, () -> restored.put("returnTo", "/other"));
            assertFalse(result.toString().contains("/account"));
            assertFalse(result.toString().contains("TEST-ONLY-prose"));
            assertEquals(3, rejected.get()); assertEquals(0, server.getRequests().size());
        }
    }

    @Test
    void atomicDenialReturnsTheStoredContextOnce() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            var client = client(server);
            var data = Map.of("returnTo", "/settings");
            var pending = client.beginAuthorization(AuthorizationRequestOptions.builder().applicationData(data).build())
                    .getPendingAuthorization();
            var store = InMemoryPendingAuthorizationStore.builder().build();
            assertEquals(PendingAuthorizationSaveResult.SAVED, pending.saveToResult(store, "browser"));
            var source = PendingAuthorizationSource.fromStore(store, "browser");
            var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
                    AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&error=access_denied&returnTo=elsewhere"))
                    .getResponse();
            var denied = assertInstanceOf(AuthorizationCompletionResult.Denied.class,
                    client.completeAuthorizationResult(response, source, CALLBACK));
            assertEquals(data, denied.getApplicationData());
            var replay = assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                    client.completeAuthorizationResult(response, source, CALLBACK));
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND, replay.getReason());
            assertEquals(0, server.getRequests().size());
        }
    }

    @Test
    void checkedCallbackErrorsAreValuesAndInfrastructureFailuresRemainExceptions() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            OAuthClient client = client(server);
            var data = Map.of("returnTo", "/account");
            PendingAuthorization pending = client.beginAuthorization(AuthorizationRequestOptions.builder().applicationData(data).build())
                    .getPendingAuthorization();
            PendingAuthorizationSource source = sealed(pending);
            for (String code : java.util.List.of("temporarily_unavailable", "server_error", "invalid_request")) {
                AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&error=" + code)).getResponse();
                var rejected = assertInstanceOf(AuthorizationCompletionResult.RejectedAuthorizationError.class,
                        client.completeAuthorizationResult(response, source, CALLBACK));
                assertEquals(OAuthEndpointError.fromWireValue(code), rejected.getError());
                assertEquals(data, rejected.getApplicationData());
                assertFalse(rejected.toString().contains("/account"));
            }
            OAuthClient changed = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
                    .authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/changed")).build())
                    .clientId("client").clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK).httpClient(TestTls.httpClient()).build();
            AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&code=TEST-ONLY-code")).getResponse();
            assertEquals(OAuthException.Reason.METADATA_ENDPOINT_DRIFT, assertThrows(OAuthValidationException.class,
                    () -> changed.completeAuthorizationResult(response, source, CALLBACK)).getReason());
            assertEquals(0, server.getRequests().size());
            respond(server, 503, "{\"error\":\"temporarily_unavailable\"}");
            assertTrue(assertThrows(OAuthErrorResponseException.class,
                    () -> client.completeAuthorizationResult(response, source, CALLBACK)).isTemporaryCondition());
            assertEquals(1, server.getRequests().size());
        }
    }

    @Test
    void callbackClockOutagesExposeOnlyTheFixedReasonAndPreserveUnconsumedState() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            AtomicInteger readsUntilFailure = new AtomicInteger();
            InstantSource clock = () -> {
                if (readsUntilFailure.getAndDecrement() == 1)
                    throw new IllegalStateException("TEST-ONLY-clock-detail");
                return Instant.now();
            };
            var client = builder(server).clock(clock.withZone(ZoneOffset.UTC)).build();
            for (boolean stored : new boolean[] {true, false}) {
                for (int failingRead : new int[] {1, 2}) {
                    var pending = client.beginAuthorization().getPendingAuthorization();
                    PendingAuthorizationSource source;
                    if (stored) {
                        var store = InMemoryPendingAuthorizationStore.builder().build();
                        assertEquals(PendingAuthorizationSaveResult.SAVED, pending.saveToResult(store, "browser"));
                        source = PendingAuthorizationSource.fromStore(store, "browser");
                    } else {
                        source = sealed(pending);
                    }
                    var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
                            AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&error=access_denied"))
                            .getResponse();
                    readsUntilFailure.set(failingRead);
                    var failure = assertThrows(OAuthConfigurationException.class,
                            () -> client.completeAuthorizationResult(response, source, CALLBACK));
                    assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, failure.getReason());
                    assertNull(failure.getCause());
                    assertFalse(failure.toString().contains("TEST-ONLY-clock-detail"));
                    var recovered = client.completeAuthorizationResult(response, source, CALLBACK);
                    if (stored && failingRead == 2)
                        assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND,
                                assertInstanceOf(AuthorizationCompletionResult.Rejected.class, recovered).getReason());
                    else
                        assertInstanceOf(AuthorizationCompletionResult.Denied.class, recovered);
                }
            }
            assertEquals(0, server.getRequests().size());
        }
    }

    @Test
    void pendingStoreFaultReturnsFixedFailureWithoutTokenPost() throws Exception {
        try (TestHttpsServer server = TestHttpsServer.start()) {
            OAuthClient client = client(server);
            PendingAuthorization pending = client.beginAuthorization().getPendingAuthorization();
            PendingAuthorizationStore broken = new PendingAuthorizationStore() {
                @Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state, @NonNull String opaque,
                                           @NonNull Instant expiry, @NonNull Duration remaining) { return PendingAuthorizationSaveResult.SAVED; }
                @Override public @NonNull Optional<@NonNull String> consume(@NonNull String binding, @NonNull String state,
                                                                             @NonNull Duration remaining) {
                    throw new IllegalStateException("TEST-ONLY-secret-provider-detail");
                }
            };
            PendingAuthorizationSource source = PendingAuthorizationSource.fromStore(broken, "browser");
            AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&code=TEST-ONLY-code")).getResponse();
            AuthorizationCompletionResult.Failed result = assertInstanceOf(AuthorizationCompletionResult.Failed.class,
                    client.completeAuthorizationResult(response, source, CALLBACK));
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_STORE_UNAVAILABLE, result.getReason());
            assertFalse(result.toString().contains("TEST-ONLY-secret-provider-detail"));
            assertEquals(0, server.getRequests().size());
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_STORE_UNAVAILABLE,
                    assertInstanceOf(AuthorizationCompletionResult.Failed.class, client.completeAuthorizationResult(response, source, CALLBACK)).getReason());
            assertEquals(0, server.getRequests().size());
        }
    }

    @Test
    void callbackRequiresAnOrderedClockWithinTheExactPendingLifetime() {
        Instant created = Instant.parse("2026-09-28T12:00:00.500Z");
        Instant expiry = created.plusSeconds(60);
        for (boolean stored : new boolean[] {true, false}) {
            assertInstanceOf(AuthorizationCompletionResult.Denied.class,
                    deniedAt(stored, created, created, expiry.minusNanos(1)));
            for (Instant closing : new Instant[] {expiry.minusNanos(1), expiry}) {
                var expired = assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                        deniedAt(stored, created, expiry, closing));
                assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_EXPIRED, expired.getReason());
            }
            assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_EXPIRED,
                    assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
                            deniedAt(stored, created, created, expiry)).getReason());
            assertInstanceOf(AuthorizationCompletionResult.Denied.class,
                    deniedAt(stored, created, created.minusSeconds(5), created.minusMillis(500)));
            assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, assertThrows(OAuthConfigurationException.class,
                    () -> deniedAt(stored, created, created.minusSeconds(5).minusNanos(1), created)).getReason());
            assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, assertThrows(OAuthConfigurationException.class,
                    () -> deniedAt(stored, created, created.plusSeconds(5), created.plusSeconds(4))).getReason());
        }
    }

    private static @NonNull AuthorizationCompletionResult deniedAt(boolean stored, @NonNull Instant created,
            @NonNull Instant opening, @NonNull Instant closing) {
        var current = new AtomicReference<>(created);
        var following = new AtomicReference<>(created);
        InstantSource applicationTime = () -> current.getAndSet(following.get());
        var client = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer("https://issuer.example")
                        .authorizationEndpoint(URI.create("https://issuer.example/authorize"))
                        .tokenEndpoint(URI.create("https://issuer.example/token")).build())
                .clientId("client").clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK)
                .pendingAuthorizationLifetime(Duration.ofSeconds(60)).clock(applicationTime.withZone(ZoneOffset.UTC)).build();
        var pending = client.beginAuthorization().getPendingAuthorization();
        Clock storageTime = Clock.fixed(created, ZoneOffset.UTC);
        PendingAuthorizationSource source;
        if (stored) {
            var store = InMemoryPendingAuthorizationStore.builder().clock(storageTime).build();
            assertEquals(PendingAuthorizationSaveResult.SAVED, pending.saveToResult(store, "browser"));
            source = PendingAuthorizationSource.fromStore(store, "browser");
        } else {
            var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("pending")).clock(storageTime).build();
            source = PendingAuthorizationSource.fromSealedForm(pending.toSealedForm(sealer, "callback"), sealer, "callback");
        }
        var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
                AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&error=access_denied")).getResponse();
        current.set(opening);
        following.set(closing);
        return client.completeAuthorizationResult(response, source, CALLBACK);
    }

    private static @NonNull OAuthClient client(@NonNull TestHttpsServer server) { return builder(server).build(); }
    private static OAuthClient.@NonNull Builder builder(@NonNull TestHttpsServer server) {
        return OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
                .authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).build())
                .clientId("client").clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK).httpClient(TestTls.httpClient());
    }
    private static @NonNull PendingAuthorizationSource sealed(@NonNull PendingAuthorization pending) {
        StateSealer sealer = TestSealers.fromFixedKey();
        return PendingAuthorizationSource.fromSealedForm(pending.toSealedForm(sealer, "result-api"), sealer, "result-api");
    }
    private static void respond(@NonNull TestHttpsServer server, int status, @NonNull String body) {
        server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(status)
                .header("Content-Type", "application/json").body(body.getBytes(StandardCharsets.UTF_8)).build()));
    }
}
