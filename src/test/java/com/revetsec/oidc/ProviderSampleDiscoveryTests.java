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

import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.AuthorizationStartResult;
import com.revetsec.oauth.ClientAssertionKeyProvider;
import com.revetsec.oauth.ClientAssertionSigningKey;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthException;
import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The discovery samples of {@link ProviderSamples}: the named client finds its document from the issuer alone, and the
 * OAuth and OpenID Connect clients then start a login with it.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleDiscoveryTests {
	private static final URI CALLBACK = URI.create("https://app.example/callback");
	// One key for each signature algorithm of the samples. These tests do not check a token.
	private static final String KEY_SET = TestJwk.keySet(Stream.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256,
			Fixture.IDP_SIGNING_EC_P384).map(key -> TestJwk.withFixture(key).kid(key.name()).toJson()).toList());

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> discovery() {
		return ProviderSamples.tests("discovery", sample -> {
			CannedHttpClient http = new CannedHttpClient();
			List<URI> listed = new ArrayList<>();
			List<URI> keySets = new ArrayList<>();
			for (SampleObject response : sample.getObjects("responses")) {
				URI uri = URI.create(response.getText("url"));
				listed.add(uri);
				response.respond(http, uri);
				if (response.find("body").orElse(null) instanceof JsonObject body
						&& body.find("jwks_uri").orElse(null) instanceof JsonString jwksUri) {
					keySets.add(URI.create(jwksUri.getValue()));
					http.respond(keySets.get(0), 200, Map.of("Content-Type", "application/json"), KEY_SET);
				}
			}
			String outcome = discover(sample, http);
			// The sample lists exactly the addresses that were tried, in order. Key sets are not part of it.
			assertEquals(listed, http.getRequests().stream().filter(uri -> !keySets.contains(uri)).toList());
			return outcome;
		});
	}

	private static @NonNull String discover(@NonNull SampleObject sample, @NonNull CannedHttpClient http) {
		String issuer = sample.getText("issuer");
		try {
			switch (sample.getText("client")) {
				case "JwtAccessTokenValidator" -> JwtAccessTokenValidator.withIssuer(issuer).httpClient(http)
						.clock(ProviderSamples.CLOCK).expectedAudiences(Set.of("https://api.example")).build().warmUp();
				case "OAuthClient" -> {
					OAuthClient client = OAuthClient.withIssuer(issuer).httpClient(http).clock(ProviderSamples.CLOCK)
							.clientId("client").clientAuthentication(authentication(sample)).redirectUri(CALLBACK).build();
					client.warmUp();
					assertInstanceOf(AuthorizationStartResult.Prepared.class, client.beginAuthorizationResult());
				}
				case "OidcClient" -> {
					OidcClient client = OidcClient.withIssuer(issuer).httpClient(http).clock(ProviderSamples.CLOCK)
							.clientId("client").clientAuthentication(authentication(sample)).redirectUri(CALLBACK)
							.idTokenSigningAlgorithms(algorithms(sample)).build();
					client.warmUp();
					assertInstanceOf(AuthorizationStartResult.Prepared.class, client.beginAuthenticationResult());
				}
				default -> throw new IllegalArgumentException(sample.getText("client"));
			}
			return ProviderSamples.ACCEPTED;
		} catch (OAuthException e) {
			return ProviderSamples.REFUSED + e.getReason();
		}
	}

	// RS256 is the client's default.
	private static @NonNull Set<@NonNull JwsAlgorithm> algorithms(@NonNull SampleObject sample) {
		return sample.has("idTokenSigningAlgorithms") ? sample.getTexts("idTokenSigningAlgorithms").stream()
				.map(JwsAlgorithm::valueOf).collect(Collectors.toUnmodifiableSet()) : Set.of(JwsAlgorithm.RS256);
	}

	private static @NonNull ClientAuthentication authentication(@NonNull SampleObject sample) {
		if (!sample.has("clientAuthentication"))
			return ClientAuthentication.noneInstance();
		return switch (sample.getText("clientAuthentication")) {
			case "client_secret_basic" -> ClientAuthentication.fromClientSecretBasic("secret");
			case "client_secret_post" -> ClientAuthentication.fromClientSecretPost("secret");
			case "private_key_jwt" -> ClientAuthentication.fromPrivateKeyJwt(ClientAssertionKeyProvider.fromKey(
					ClientAssertionSigningKey.withSigner(JwsSigner.fromRsaKeyPair(Fixture.SP_SIGNING_RSA_2048.getPrivateKey(),
							Fixture.SP_SIGNING_RSA_2048.getPublicKey(), JwsAlgorithm.valueOf(sample.getText("clientAssertionAlgorithm"))))
							.keyId("client-key").build()));
			default -> throw new IllegalArgumentException(sample.getText("clientAuthentication"));
		};
	}
}
