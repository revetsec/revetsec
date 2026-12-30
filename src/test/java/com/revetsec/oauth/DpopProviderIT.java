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

import com.revetsec.StateSealer;
import com.revetsec.oidc.DelegatedRefreshCoordinator;
import com.revetsec.oidc.DelegatedRefreshResult;
import com.revetsec.oidc.DelegatedRefreshSeedResult;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.testing.TestClock;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcUserInfoResult;
import com.revetsec.oidc.OidcObserver;
import com.revetsec.oidc.OidcRefreshResult;
import com.revetsec.oidc.OidcSessionReference;
import com.revetsec.oidc.OidcSessionReferenceParseResult;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.revetsec.oauth.ResourceProviderFixturesIT.CALLBACK;
import static org.junit.jupiter.api.Assertions.*;

final class DpopProviderIT {
	private final StateSealer sealer = TestSealers.fromFixedKey();
	private final List<Integer> posts = new ArrayList<>();
	private final List<Integer> pushed = new ArrayList<>();
	private final List<Integer> userInfo = new ArrayList<>();

	private @NonNull OidcClient client(@NonNull ResourceProviderFixturesIT fixture, boolean par) {
		return OidcClient.withIssuer(fixture.issuer()).clientId(ResourceProviderFixturesIT.NODE_CLIENT)
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic(ResourceProviderFixturesIT.NODE_SECRET))
				.redirectUri(CALLBACK).httpClient(fixture.httpClient()).allowInsecureLoopback(true)
				.requirePushedAuthorizationRequests(par).requireDpop(true).dpopKeySealer(this.sealer)
				.observer(new OidcObserver() {
					@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
							@NonNull Integer status, @NonNull Duration elapsed) {
						if (endpoint == OAuthEndpoint.TOKEN) posts.add(status);
						if (endpoint == OAuthEndpoint.USERINFO) userInfo.add(status);
						if (endpoint == OAuthEndpoint.PUSHED_AUTHORIZATION) pushed.add(status);
					}
				}).build();
	}

	private @NonNull OidcAuthentication login(@NonNull ResourceProviderFixturesIT fixture, boolean par, @NonNull TestReporter report,
			@NonNull OidcClient client) throws Exception {
		var begin = client.beginAuthentication(OidcAuthenticationOptions.builder()
				.scopes(Set.of("openid", "offline_access")).prompt("consent").build());
		String sealed = begin.getPendingAuthorization().toSealedForm(this.sealer, "browser");
		report.publishEntry("pending-length", Integer.toString(sealed.length()));
		var browser = fixture.httpClientBuilder().cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
		URI next = begin.getAuthorizationUri();
		assertEquals(!par, next.getRawQuery().contains("dpop_jkt="));
		for (int step = 0; step < 12; step++) {
			assertEquals(URI.create(fixture.issuer()).getAuthority(), next.getAuthority());
			assertEquals("https", next.getScheme());
			var reply = browser.send(HttpRequest.newBuilder(next).timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.discarding());
			assertTrue(Set.of(302, 303).contains(reply.statusCode()), "Expected an interaction redirect");
			next = next.resolve(reply.headers().firstValue("Location").orElseThrow());
			if (next.getAuthority().equals(CALLBACK.getAuthority())) {
				assertEquals(CALLBACK.getScheme(), next.getScheme());
				assertEquals(CALLBACK.getRawPath(), next.getRawPath());
				var parsed = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
						AuthorizationResponse.fromQueryStringResult(next.getRawQuery()));
				var completion = client.completeAuthenticationResult(parsed.getResponse(),
						PendingAuthorizationSource.fromSealedForm(sealed, this.sealer, "browser"), CALLBACK);
				var login = assertInstanceOf(OidcAuthenticationResult.Succeeded.class, completion).getAuthentication();
				this.userInfo.clear();
				assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(login));
				assertEquals(List.of(401, 200), this.userInfo);
				return login;
			}
		}
		throw new AssertionError("Excessive interaction redirects");
	}

	private static final class PausedStore implements DelegatedRefreshStore {
		private final @NonNull AtomicReference<Snapshot> row = new AtomicReference<>();
		private final @NonNull TestClock clock;
		private final @NonNull CountDownLatch admitted = new CountDownLatch(1);
		private final @NonNull CountDownLatch release = new CountDownLatch(1);

		PausedStore(@NonNull TestClock clock) { this.clock = clock; }

		@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
			var current = this.row.get();
			return current == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(current, this.clock.instant());
		}

		@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			var current = this.row.get();
			var now = this.clock.instant();
			if (!java.util.Optional.ofNullable(current).map(Snapshot::getRevision).equals(change.getExpectedRevision())
					|| change.getValidFrom().filter(now::isBefore).isPresent()
					|| change.getValidBefore().filter(t -> !now.isBefore(t)).isPresent()
					|| !this.row.compareAndSet(current, change.getReplacement())) return ChangeStatus.CONFLICT;
			if (change.getReplacement().getRevision() == 2L) {
				this.admitted.countDown();
				try {
					if (!this.release.await(10, TimeUnit.SECONDS)) return ChangeStatus.INDETERMINATE;
				} catch (InterruptedException interrupted) {
					Thread.currentThread().interrupt();
					return ChangeStatus.INDETERMINATE;
				}
			}
			return ChangeStatus.APPLIED;
		}
	}

	private static @NonNull DelegatedRefreshCoordinator coordinator(@NonNull OidcClient client, @NonNull PausedStore store) {
		var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("family")).maximumSealedLength(16384).build();
		return DelegatedRefreshCoordinator.withOidcClient(client).policyId("profile").store(store).clock(store.clock)
				.stateSealer(sealer).requestOptions(TokenRequestOptions.builder().build()).build();
	}

	@Test void oneOwnerAcrossRestartAndOneAdmittedNonceResubmission(@NonNull TestReporter report) throws Exception {
		try (var fixture = ResourceProviderFixturesIT.withRequiredNonce()) {
			var first = client(fixture, false);
			var login = login(fixture, false, report, first);
			var store = new PausedStore(TestClock.fromInstant(login.getTokens().getRequestStartedAt()));
			var limit = Duration.ofSeconds(20);
			var seed = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class,
					coordinator(first, store).prepareSeedResult("family", 1L, login));
			assertEquals(DelegatedRefreshStore.ChangeStatus.APPLIED, store.compareAndSet(seed.getChange(), limit));
			var owner = coordinator(client(fixture, false), store);
			var other = coordinator(client(fixture, false), store);
			this.posts.clear();
			this.userInfo.clear();
			assertEquals(0L, assertInstanceOf(DelegatedRefreshResult.Ready.class,
					other.getAccessTokenResult("family", 0L, limit)).getGeneration());
			store.clock.advance(Duration.ofSeconds(61));
			var executor = Executors.newSingleThreadExecutor();
			try {
				var call = executor.submit(() -> owner.getAccessTokenResult("family", 0L, limit));
				try {
					assertTrue(store.admitted.await(10, TimeUnit.SECONDS));
					assertInstanceOf(DelegatedRefreshResult.InProgress.class, other.getAccessTokenResult("family", 0L, limit));
					assertTrue(this.posts.isEmpty());
				} finally {
					store.release.countDown();
				}
				var result = assertInstanceOf(DelegatedRefreshResult.Ready.class, call.get(20, TimeUnit.SECONDS));
				assertEquals(1L, result.getGeneration());
				assertEquals(login.getTokens().getAccessToken().getDpopKey().orElseThrow().getThumbprint(),
						result.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
				var observed = assertInstanceOf(DelegatedRefreshResult.Ready.class, other.getAccessTokenResult("family", 0L, limit));
				assertEquals(1L, observed.getGeneration());
				assertEquals(5L, store.row.get().getRevision());
				assertEquals(List.of(400, 200), this.posts);
				assertTrue(this.userInfo.isEmpty());
			} finally {
				executor.shutdownNow();
			}
		}
	}

	@Test void nonceLoginRestartRefresh(@NonNull TestReporter report) throws Exception {
		try (var fixture = ResourceProviderFixturesIT.withRequiredNonce()) {
			for (boolean par : List.of(false, true)) {
				this.posts.clear();
				this.pushed.clear();
				var authentication = login(fixture, par, report, client(fixture, par));
				assertEquals(par ? List.of(400, 201) : List.of(), this.pushed);
				assertEquals(par ? List.of(200) : List.of(400, 200), this.posts);
				var tokens = authentication.getTokens();
				var key = tokens.getAccessToken().getDpopKey().orElseThrow();
				var refresh = tokens.getRefreshToken().orElseThrow();
				assertSame(key, refresh.getDpopKey().orElseThrow());
				String context = par ? "test-grant-par" : "test-grant";
				Duration lifetime = Duration.ofMinutes(5);
				List<String> saved = List.of("1", key.toSealedForm(this.sealer, context, lifetime),
						this.sealer.seal(refresh.getValue(), context, lifetime),
						authentication.getSessionReference().toSealedForm(this.sealer, context, lifetime));
				this.posts.clear();
				var restarted = client(fixture, par);
				assertEquals("1", saved.get(0));
				var restored = assertInstanceOf(DpopKeyParseResult.Succeeded.class,
						DpopKey.fromSealedFormResult(saved.get(1), this.sealer, context)).getKey();
				var original = assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class,
						OidcSessionReference.fromSealedFormResult(saved.get(3), this.sealer, context)).getReference();
				String value = assertInstanceOf(com.revetsec.StateUnsealResult.Succeeded.class,
						this.sealer.unsealResult(saved.get(2), context)).getValue();
				var result = restarted.refreshResult(RefreshToken.fromValue(value, restored), original);
				var updated = assertInstanceOf(OidcRefreshResult.Succeeded.class, result).getRefresh();
				assertEquals(List.of(400, 200), this.posts);
				this.userInfo.clear();
				assertInstanceOf(OidcUserInfoResult.Succeeded.class, restarted.fetchUserInfoResult(updated));
				assertEquals(List.of(401, 200), this.userInfo);
				assertSame(restored, updated.getTokens().getAccessToken().getDpopKey().orElseThrow());
				assertSame(restored, updated.getRefreshToken().getDpopKey().orElseThrow());
				assertEquals(key.getThumbprint(), restored.getThumbprint());
				assertFalse(value.equals(updated.getRefreshToken().getValue()), "The provider must rotate this refresh token");
				report.publishEntry("restart", "PAR=" + par + ", token statuses " + this.posts + ", same key, new refresh credential");
			}
		}
	}
}
