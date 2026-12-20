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

import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcClient;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The login half of an application: a real client, a browser session and a pending store, with a clock the test moves.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
final class TestApplication {
	static final String ISSUER = "https://login.example.com";
	static final String CLIENT_ID = "web-app";
	static final URI CALLBACK = URI.create("https://app.example.com/callback");
	static final Instant START = Instant.parse("2026-12-16T10:00:00Z");

	private final AtomicReference<@NonNull Instant> now = new AtomicReference<>(START);
	private final Clock clock = ((InstantSource) this.now::get).withZone(ZoneOffset.UTC);
	private final InMemoryPendingAuthorizationStore store = InMemoryPendingAuthorizationStore.builder().clock(this.clock)
			.build();

	@NonNull Clock clock() {
		return this.clock;
	}

	void advance(@NonNull Duration duration) {
		this.now.updateAndGet(instant -> instant.plus(duration));
	}

	@NonNull FakeOidcProvider provider() {
		return FakeOidcProvider.withIssuer(ISSUER).clock(this.clock).build();
	}

	OidcClient.@NonNull Builder clientBuilder(@NonNull FakeOidcProvider provider) {
		return clientBuilder(provider.getIssuer(), provider.getHttpClient());
	}

	OidcClient.@NonNull Builder clientBuilder(@NonNull String issuer, @NonNull HttpClient httpClient) {
		return OidcClient.withIssuer(issuer).clientId(CLIENT_ID)
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic("any secret")).redirectUri(CALLBACK)
				.scopes(Set.of("openid", "profile")).clock(this.clock).httpClient(httpClient);
	}

	@NonNull URI login(@NonNull OidcClient client, @NonNull BrowserBinding browser) {
		return login(client, browser, OidcAuthenticationOptions.builder().build());
	}

	@NonNull URI login(@NonNull OidcClient client, @NonNull BrowserBinding browser,
			@NonNull OidcAuthenticationOptions options) {
		AuthorizationRedirect redirect = client.beginAuthentication(options);
		Assertions.assertEquals(PendingAuthorizationSaveResult.SAVED,
				redirect.getPendingAuthorization().saveToResult(this.store, browser));
		return redirect.getAuthorizationUri();
	}

	@NonNull OidcAuthenticationResult callback(@NonNull OidcClient client, @NonNull BrowserBinding browser,
			@NonNull FakeOidcCallback callback) {
		AuthorizationResponseParseResult parsed = callback.getFormBody()
				.map(body -> AuthorizationResponse.fromFormBodyResult(body.getBytes(StandardCharsets.UTF_8),
						List.of("application/x-www-form-urlencoded"), callback.getUri().getRawQuery()))
				.orElseGet(() -> AuthorizationResponse.fromQueryStringResult(callback.getUri().getRawQuery()));
		return client.completeAuthenticationResult(
				Assertions.assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, parsed).getResponse(),
				PendingAuthorizationSource.fromStore(this.store, browser), CALLBACK);
	}

	/**
	 * A whole login with the user's claims.
	 */
	@NonNull OidcAuthenticationResult login(@NonNull FakeOidcProvider provider, @NonNull OidcClient client,
			@NonNull JwtClaimsSet claims) {
		BrowserBinding browser = BrowserBinding.fresh();
		return callback(client, browser, provider.approve(login(client, browser), claims));
	}

	static @NonNull JwtClaimsSet user(@NonNull String subject) {
		return JwtClaimsSet.builder().subject(subject).build();
	}
}
