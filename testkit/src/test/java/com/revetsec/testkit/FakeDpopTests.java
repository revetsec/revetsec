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

package com.revetsec.testkit;

import com.revetsec.StateSealer;
import com.revetsec.SealingKey;
import com.revetsec.oauth.*;
import java.net.URI;
import java.util.List;
import java.util.Set;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcRefreshResult;
import com.revetsec.oidc.OidcUserInfoResult;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

final class FakeDpopTests {
	@Test void noncesRequireProofChecking() {
		assertThrows(IllegalStateException.class, () -> FakeOidcProvider.withIssuer(TestApplication.ISSUER)
				.requireDpopNonce(true).build());
	}

	@Test void proofKeySurvivesLoginUserInfoAndRefreshWithOrWithoutParAndNonce() {
		for (boolean nonce : new boolean[]{false, true}) for (boolean par : new boolean[]{false, true}) {
			var app = new TestApplication();
			app.advance(java.time.Duration.between(app.clock().instant(), java.time.Instant.now()));
			var provider = FakeOidcProvider.withIssuer(TestApplication.ISSUER).clock(app.clock())
					.requireDpop(true).requireDpopNonce(nonce).build();
			var sealer = StateSealer.withActiveKey(SealingKey.fromBase64("demo",
					Base64.getEncoder().encodeToString("test-key-0123456789abcdef-012345".getBytes(StandardCharsets.US_ASCII))))
					.clock(app.clock()).build();
			var client = app.clientBuilder(provider).requireDpop(true).requirePushedAuthorizationRequests(par)
					.dpopKeySealer(sealer).build();
			var login = assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
					app.login(provider, client, TestApplication.user("a"))).getAuthentication();
			var validator = JwtAccessTokenValidator.withIssuer(provider.getIssuer()).expectedAudiences(Set.of(provider.getIssuer()))
					.clock(app.clock()).httpClient(provider.getHttpClient()).build();
			var api = URI.create("https://api.example");
			var proofValidator = DpopAccessTokenValidator.withAccessTokenValidator(validator).publicBaseUri(api)
					.replayCache(InMemoryDpopReplayCache.fromLimit(20)).build();
			var signed = DpopRequestSigner.fromDefaults().sign(login.getTokens().getAccessToken(), "GET", api.resolve("/items"));
			assertInstanceOf(DpopAccessTokenResult.Succeeded.class, proofValidator.validateResult("GET", "/items",
					List.of(signed.getAuthorizationHeaderValue()), List.of(signed.getDpopHeaderValue())));
			var refresh = login.getTokens().getRefreshToken().orElseThrow();
			var key = refresh.getDpopKey().orElseThrow();
			assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(login));
			var second = assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
					app.login(provider, client, TestApplication.user("b"))).getAuthentication();
			var other = second.getTokens().getAccessToken().getDpopKey().orElseThrow();
			assertNotEquals(key.getThumbprint(), other.getThumbprint());
			var restarted = app.clientBuilder(provider).requireDpop(true).dpopKeySealer(sealer).build();
			assertFalse(restarted.refreshResult(RefreshToken.fromValue(refresh.getValue(), other),
					login.getSessionReference()) instanceof OidcRefreshResult.Succeeded);
			var updated = assertInstanceOf(OidcRefreshResult.Succeeded.class, restarted.refreshResult(refresh,
					login.getSessionReference())).getRefresh();
			assertSame(key, updated.getRefreshToken().getDpopKey().orElseThrow());
			assertInstanceOf(OidcUserInfoResult.Succeeded.class, restarted.fetchUserInfoResult(updated));
		}
	}
}
