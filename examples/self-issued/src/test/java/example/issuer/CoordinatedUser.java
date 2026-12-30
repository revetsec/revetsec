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

package example.issuer;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.oauth.*;
import com.revetsec.oidc.DelegatedRefreshCoordinator;
import com.revetsec.oidc.DelegatedRefreshResult;
import com.revetsec.oidc.DelegatedRefreshSeedResult;
import com.revetsec.oidc.DelegatedRefreshStore;
import java.net.URI;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static org.junit.jupiter.api.Assertions.*;

/** Single-account fixture for the socket test. Scheduling lives here, outside the example server. */
final class CoordinatedUser implements DelegatedRefreshStore {
    private static final Duration LIMIT = Duration.ofSeconds(15);
    private static final String FAMILY = "one";
    private final IssuerConfig config;
    private final StateSealer storage;
    private final AtomicReference<Instant> time = new AtomicReference<>(Instant.now());
    private final Clock clock = ((InstantSource) this.time::get).withZone(ZoneOffset.UTC);
    private final CountDownLatch admitted = new CountDownLatch(1), release = new CountDownLatch(1);
    private final AtomicInteger requests = new AtomicInteger();
    private final DpopAccessTokenValidator offline, introspection;
    private @Nullable Snapshot current;

    CoordinatedUser(@NonNull IssuerConfig config) {
        this.config = config;
        this.storage = StateSealer.withActiveKey(SealingKey.fromBase64("store",
                Base64.getEncoder().encodeToString(LocalInputs.randomBytes()))).maximumSealedLength(16384).build();
        var audiences = Set.of(config.resource.toString());
        var api = OAuthClient.withIssuer(config.origin.toString()).clientId("resource-client")
                .clientAuthentication(ClientAuthentication.fromClientSecretBasic(config.resourceKey))
                .allowInsecureLoopback(config.loopback).build();
        this.introspection = validator(TokenIntrospectionClient.withOAuthClient(api).expectedAudiences(audiences).build());
        this.offline = validator(JwtAccessTokenValidator.withIssuer(config.origin.toString())
                .expectedAudiences(audiences).allowInsecureLoopback(config.loopback).build());
    }

    private @NonNull DpopAccessTokenValidator validator(@NonNull AccessTokenValidator source) {
        return DpopAccessTokenValidator.withAccessTokenValidator(source)
                .publicBaseUri(this.config.resource.resolve("/")).replayCache(InMemoryDpopReplayCache.fromLimit(100)).build();
    }

    private @NonNull DelegatedRefreshCoordinator coordinator() {
        var client = OAuthClient.withIssuer(this.config.origin.toString()).clientId("demo-public")
                .clientAuthentication(ClientAuthentication.noneInstance()).allowInsecureLoopback(this.config.loopback)
                .clock(this.clock).redirectUri(this.config.redirect).requireDpop(true).dpopKeySealer(this.storage)
                .resources(List.of(this.config.resource)).scopes(IssuerConfig.SCOPES)
                .observer(new OAuthObserver() {
                    @Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
                            @NonNull Integer status, @NonNull Duration elapsed) {
                        if (endpoint == OAuthEndpoint.TOKEN) requests.incrementAndGet();
                    }
                }).build();
        return DelegatedRefreshCoordinator.withOAuthClient(client).store(this).policyId("socket/web")
                .stateSealer(this.storage).clock(this.clock).minimumRemainingLifetime(Duration.ofSeconds(100))
                .requestOptions(TokenRequestOptions.builder().resources(List.of(this.config.resource)).build()).build();
    }

    @Override public synchronized @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
        assertEquals(FAMILY, id);
        return this.current == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(this.current, this.clock.instant());
    }

    @Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
        synchronized (this) {
            var now = this.clock.instant();
            if (!change.getExpectedRevision().equals(Optional.ofNullable(this.current).map(Snapshot::getRevision))
                    || change.getValidFrom().filter(now::isBefore).isPresent()
                    || change.getValidBefore().filter(t -> !now.isBefore(t)).isPresent()) return ChangeStatus.CONFLICT;
            this.current = change.getReplacement();
        }
        if (change.getReplacement().getRevision() == 2L) {
            this.admitted.countDown();
            try {
                if (!this.release.await(8, TimeUnit.SECONDS)) return ChangeStatus.INDETERMINATE;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return ChangeStatus.INDETERMINATE;
            }
        }
        return ChangeStatus.APPLIED;
    }

    @NonNull AccessToken rotate(@NonNull TokenResponse login) throws Exception {
        var insert = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class,
                coordinator().prepareSeedResult(FAMILY, 1L, login)).getChange();
        assertEquals(ChangeStatus.APPLIED, compareAndSet(insert, LIMIT));
        // The issuer issues for two minutes. Move to the renewal threshold within its allowed proof window.
        this.time.set(login.getExpiresAt().orElseThrow().minusSeconds(99));
        var first = coordinator();
        var other = coordinator();
        try (var pool = Executors.newSingleThreadExecutor()) {
            var call = pool.submit(() -> first.getAccessTokenResult(FAMILY, 0L, LIMIT));
            try {
                assertTrue(this.admitted.await(8, TimeUnit.SECONDS));
                assertInstanceOf(DelegatedRefreshResult.InProgress.class, other.getAccessTokenResult(FAMILY, 0L, LIMIT));
                assertEquals(0, this.requests.get());
            } finally {
                this.release.countDown();
            }
            var published = assertInstanceOf(DelegatedRefreshResult.Ready.class, call.get(15, TimeUnit.SECONDS));
            var seen = assertInstanceOf(DelegatedRefreshResult.Ready.class, other.getAccessTokenResult(FAMILY, 0L, LIMIT));
            assertEquals(1L, published.getGeneration());
            assertEquals(1L, seen.getGeneration());
            assertEquals(1, this.requests.get());
            assertEquals(4L, Objects.requireNonNull(this.current).getRevision());
            assertEquals(login.getAccessToken().getDpopKey().orElseThrow().getThumbprint(),
                    seen.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
            return seen.getAccessToken();
        }
    }

    private @NonNull DpopAccessTokenResult check(@NonNull DpopAccessTokenValidator validator, @NonNull AccessToken token) {
        var signed = DpopRequestSigner.fromDefaults().sign(token, "POST", this.config.resource);
        return validator.validateResult("POST", "/mcp", List.of(signed.getAuthorizationHeaderValue()), List.of(signed.getDpopHeaderValue()));
    }

    void compareDecisions(@NonNull AccessToken token, boolean revoked) {
        assertInstanceOf(DpopAccessTokenResult.Succeeded.class, check(this.offline, token));
        var online = check(this.introspection, token);
        if (revoked) assertEquals(AccessTokenValidationException.Reason.INACTIVE,
                assertInstanceOf(DpopAccessTokenResult.Rejected.class, online).getReason());
        else assertInstanceOf(DpopAccessTokenResult.Succeeded.class, online);
    }
}
