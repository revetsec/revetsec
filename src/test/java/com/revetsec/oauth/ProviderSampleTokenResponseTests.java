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
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The token-response samples of {@link ProviderSamples}, received by an {@link OAuthClient} with its default settings
 * after an authorization code or a refresh token.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleTokenResponseTests {
	private static final URI TOKEN_ENDPOINT = URI.create("https://idp.example/token");
	private static final URI CALLBACK = URI.create("https://app.example/callback");

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> tokenResponses() {
		return ProviderSamples.tests("token-responses", sample -> {
			CannedHttpClient http = new CannedHttpClient();
			sample.getObject("response").respond(http, TOKEN_ENDPOINT);
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata
							.withIssuer("https://idp.example").authorizationEndpoint(URI.create("https://idp.example/authorize"))
							.tokenEndpoint(TOKEN_ENDPOINT).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretPost("secret"))
					.redirectUri(CALLBACK).httpClient(http).clock(ProviderSamples.CLOCK).build();
			Set<String> scopes = Set.copyOf(sample.getTexts("requestedScopes"));
			String outcome;
			try {
				outcome = switch (sample.getText("grant")) {
					case "authorization_code" -> authorizationCode(client, scopes, sample);
					case "refresh_token" -> refreshToken(client, scopes, sample);
					default -> throw new IllegalArgumentException(sample.getText("grant"));
				};
			} catch (OAuthException e) {
				outcome = ProviderSamples.REFUSED + e.getReason();
			}
			assertEquals(List.of(TOKEN_ENDPOINT), http.getRequests());
			return outcome;
		});
	}

	private static @NonNull String authorizationCode(@NonNull OAuthClient client, @NonNull Set<@NonNull String> scopes,
			@NonNull SampleObject sample) throws Exception {
		AuthorizationRedirect redirect = client.beginAuthorization(AuthorizationRequestOptions.builder().scopes(scopes).build());
		StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("samples")).clock(ProviderSamples.CLOCK).build();
		String state = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("state").get(0);
		AuthorizationCompletionResult result = client.completeAuthorizationResult(
				assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
						AuthorizationResponse.fromQueryStringResult("code=sample-code&state=" + state)).getResponse(),
				PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer, "samples"),
						sealer, "samples"), CALLBACK);
		if (result instanceof AuthorizationCompletionResult.RejectedEndpoint rejected)
			return refused(rejected.getError(), rejected.getStatus());
		return accepted(assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, result).getTokens(), sample);
	}

	private static @NonNull String refreshToken(@NonNull OAuthClient client, @NonNull Set<@NonNull String> scopes,
			@NonNull SampleObject sample) {
		OAuthTokenRequestResult result = client.refreshResult(RefreshToken.fromValue("sample-refresh-token"),
				TokenRequestOptions.builder().scopes(scopes).build());
		if (result instanceof OAuthTokenRequestResult.Rejected rejected)
			return refused(rejected.getError(), rejected.getStatus());
		return accepted(assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, result).getTokens(), sample);
	}

	private static @NonNull String accepted(@NonNull TokenResponse tokens, @NonNull SampleObject sample) {
		assertEquals(Set.copyOf(sample.getTexts("grantedScopes")), tokens.getGrantedScopes().orElseThrow());
		return ProviderSamples.ACCEPTED;
	}

	private static @NonNull String refused(@NonNull OAuthEndpointError error, @NonNull Integer status) {
		return ProviderSamples.REFUSED + error + " (HTTP " + status + ")";
	}
}
