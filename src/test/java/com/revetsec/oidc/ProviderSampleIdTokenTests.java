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

import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestJws.Algorithm;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The ID-token samples of {@link ProviderSamples}: a login starts, the header and the claims are signed with a test key
 * or with the client secret, and the same login then completes with that ID token.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleIdTokenTests {
	private static final String SECRET = "sample-client-secret-of-32-bytes";
	private static final URI AUTHORIZATION_ENDPOINT = URI.create("https://idp.example/authorize");
	private static final URI TOKEN_ENDPOINT = URI.create("https://idp.example/token");
	private static final URI CALLBACK = URI.create("https://app.example/callback");

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> idTokens() {
		StaticJwksSource keys = StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class,
				Jwks.fromJsonResult(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson())).getJwks());
		return ProviderSamples.tests("id-tokens", sample -> {
			List<String> algorithms = sample.getTexts("idTokenSigningAlgorithms");
			CannedHttpClient http = new CannedHttpClient();
			OidcClient client = OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(sample.getText("issuer"))
							.authorizationEndpoint(AUTHORIZATION_ENDPOINT).tokenEndpoint(TOKEN_ENDPOINT)
							.jwksUri(URI.create("https://idp.example/keys"))
							.idTokenSigningAlgValuesSupported(Set.copyOf(algorithms)).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretPost(SECRET))
					.redirectUri(CALLBACK).jwksSource(keys).httpClient(http).clock(ProviderSamples.CLOCK)
					.idTokenSigningAlgorithms(algorithms.stream().map(JwsAlgorithm::valueOf).collect(Collectors.toUnmodifiableSet()))
					.compatibility(sample.getTexts("compatibility").stream().map(OidcCompatibilityMode::valueOf)
							.collect(Collectors.toUnmodifiableSet())).build();

			AuthorizationRedirect redirect = client.beginAuthentication();
			QueryParameters request = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
			String idToken = sample.has("idToken") ? sample.getText("idToken") : sign(sample, request.getValues("nonce").get(0));
			http.respond(TOKEN_ENDPOINT, 200, Map.of("Content-Type", "application/json"),
					"{\"access_token\":\"sample-access-token\",\"token_type\":\"Bearer\",\"id_token\":" + JsonText.string(idToken) + "}");

			StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("samples")).clock(ProviderSamples.CLOCK).build();
			OidcAuthenticationResult result = client.completeAuthenticationResult(
					assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse
							.fromQueryStringResult("code=sample-code&state=" + request.getValues("state").get(0))).getResponse(),
					PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer, "samples"),
							sealer, "samples"), CALLBACK);
			if (result instanceof OidcAuthenticationResult.RejectedIdToken rejected)
				return ProviderSamples.REFUSED + rejected.getReason();
			assertInstanceOf(OidcAuthenticationResult.Succeeded.class, result);
			return ProviderSamples.ACCEPTED;
		});
	}

	private static @NonNull String sign(@NonNull SampleObject sample, @NonNull String nonce) {
		Algorithm algorithm = Algorithm.valueOf(sample.getTexts("idTokenSigningAlgorithms").get(0));
		TestJws.Builder token = TestJws.withAlgorithm(algorithm).header(sample.getJson("header").toJson())
				.payload(sample.getJson("claims").toJson().replace("{nonce}", nonce));
		return algorithm == Algorithm.HS256 ? token.sign(SECRET.getBytes(StandardCharsets.UTF_8))
				: token.sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
	}
}
