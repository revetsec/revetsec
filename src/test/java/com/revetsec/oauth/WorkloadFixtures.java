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

import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestTls;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.NonNull;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Shared by the tests of supplied client assertions, the JWT bearer grant and token exchange. */
final class WorkloadFixtures {
	static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	static final String CLIENT = "workload-client";
	static final String AUDIENCE = "api://AzureADTokenExchange";
	static final String TOKENS = "{\"access_token\":\"TEST-ONLY-issued\",\"token_type\":\"Bearer\",\"expires_in\":300}";

	private WorkloadFixtures() { }

	/** A platform's JWT. Its signature is arbitrary: the client has no key to check it with, and must not claim to. */
	static @NonNull String jwt(@NonNull String claims) {
		return encode("{\"alg\":\"RS256\",\"kid\":\"platform\"}") + "." + encode(claims) + "." + encode("TEST-ONLY-signature");
	}

	static @NonNull String assertion(@NonNull String audienceJson, @NonNull Instant expires) {
		return jwt("{\"iss\":\"https://platform.example\",\"sub\":\"system:serviceaccount:reports:worker\",\"aud\":"
				+ audienceJson + ",\"exp\":" + expires.getEpochSecond() + "}");
	}

	static @NonNull String assertion(@NonNull Instant expires) { return assertion("\"" + AUDIENCE + "\"", expires); }

	static @NonNull String assertion() { return assertion(NOW.plusSeconds(600)); }

	static @NonNull String encode(@NonNull String text) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	/** Every endpoint accepts assertions and advertises an algorithm that the supplied ones do not use. */
	static AuthorizationServerMetadata.@NonNull Builder metadata(@NonNull TestHttpsServer server) {
		return AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
				.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
				.revocationEndpoint(server.uri("/revoke")).introspectionEndpoint(server.uri("/introspect"))
				.deviceAuthorizationEndpoint(server.uri("/device")).pushedAuthorizationRequestEndpoint(server.uri("/push"))
				.tokenEndpointAuthMethodsSupported(Set.of("private_key_jwt"))
				.revocationEndpointAuthMethodsSupported(Set.of("private_key_jwt"))
				.introspectionEndpointAuthMethodsSupported(Set.of("private_key_jwt"))
				.tokenEndpointAuthSigningAlgValuesSupported(Set.of("ES384"))
				.revocationEndpointAuthSigningAlgValuesSupported(Set.of("ES384"))
				.introspectionEndpointAuthSigningAlgValuesSupported(Set.of());
	}

	static OAuthClient.@NonNull Builder client(@NonNull AuthorizationServerMetadata metadata,
			@NonNull ClientAuthentication authentication) {
		return OAuthClient.withAuthorizationServerMetadata(metadata).clientId(CLIENT).clientAuthentication(authentication)
				.httpClient(TestTls.httpClient()).clock(CLOCK);
	}

	static @NonNull ClientAuthentication secret() { return ClientAuthentication.fromClientSecretBasic("TEST-ONLY-secret"); }

	static void respond(@NonNull TestHttpsServer server, @NonNull String path, int status, @NonNull String json) {
		server.script(path, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(status, json)));
	}

	static @NonNull QueryParameters form(@NonNull TestHttpsServer server, @NonNull String path) throws Exception {
		List<TestHttpsServer.RecordedRequest> requests = server.getRequests(path);
		return QueryParameters.parse(requests.get(requests.size() - 1).getBodyAsString());
	}

	static @NonNull TokenRequestOptions noOptions() { return TokenRequestOptions.builder().build(); }

	/** Records the order of the events that concern client authentication and endpoint requests. */
	static final class Events implements AccessTokenObserver {
		final List<String> names = new ArrayList<>();
		final List<OAuthException> failures = new ArrayList<>();

		@Override public void didFailClientAssertionPreparation(@NonNull OAuthEndpoint endpoint, @NonNull OAuthException failure) {
			this.names.add("preparation failed " + endpoint);
			this.failures.add(failure);
		}
		@Override public void didEnableClientAssertionAudience(@NonNull ClientAssertionAudience audience) { this.names.add("enabled"); }
		@Override public void didUseClientAssertionAudience(@NonNull ClientAssertionAudience audience) { this.names.add("used"); }
		@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) { this.names.add("will " + endpoint); }
		@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status,
				@NonNull Duration elapsed) {
			this.names.add("did " + endpoint);
		}
		@Override public void didFailEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull OAuthException failure,
				@NonNull Duration elapsed) {
			this.names.add("failed " + endpoint);
			this.failures.add(failure);
		}

		void assertFailed(@NonNull OAuthException failure, @NonNull String @NonNull ... expected) {
			assertEquals(List.of(expected), this.names);
			assertEquals(1, this.failures.size());
			assertTrue(this.failures.get(0) == failure, "The observer sees the exception the caller gets.");
		}
	}
}
