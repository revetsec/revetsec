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

import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Pinned Keycloak registration requiring proof, including provider-issued JWT and binding checks. */
final class KeycloakDpopIT {
	private static @NonNull JsonArray registration() throws Exception {
		try (var input = requireNonNull(KeycloakDpopIT.class.getResourceAsStream("/interop/m5/keycloak-resource-realm.json"))) {
			var text = new String(input.readAllBytes(), StandardCharsets.UTF_8).replace("resource-strict", "resource-proof");
			var realm = (JsonObject) JsonCodec.parse(text.getBytes(StandardCharsets.UTF_8), JsonLimits.protocolDocument(1024 * 1024));
			var template = (JsonObject) ((JsonArray) realm.getMembers().get("clients")).getElements().get(0);
			var attributes = JsonObject.builder();
			((JsonObject) template.getMembers().get("attributes")).getMembers().forEach(attributes::put);
			attributes.put("dpop.bound.access.tokens", "true");
			var client = JsonObject.builder();
			template.getMembers().forEach((name, value) -> client.put(name, "attributes".equals(name) ? attributes.build() : value));
			return JsonArray.fromElements(List.of(client.build()));
		}
	}

	private static @NonNull OAuthClient client(@NonNull ResourceProviderFixturesIT provider) {
		return OAuthClient.withIssuer(provider.issuer()).clientId("resource-proof")
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic(ResourceProviderFixturesIT.KEYCLOAK_SECRET))
				.redirectUri(ResourceProviderFixturesIT.CALLBACK).allowInsecureLoopback(true).httpClient(provider.httpClient())
				.requireDpop(true).dpopKeySealer(TestSealers.fromFixedKey()).build();
	}

	@Test void requiredProofCodeRefreshAndApi() throws Exception {
		try (var provider = ResourceProviderFixturesIT.fromKeycloak(registration())) {
			var options = TokenRequestOptions.builder().build();
			var legacy = provider.client("resource-proof", ResourceProviderFixturesIT.KEYCLOAK_SECRET, null);
			assertInstanceOf(OAuthTokenRequestResult.Rejected.class, legacy.requestClientCredentialsResult(options));
			var tokens = provider.codeFlow(client(provider), false);
			var validator = DpopAccessTokenValidator.withAccessTokenValidator(provider.validator())
					.publicBaseUri(URI.create("https://resource.example.test"))
					.replayCache(InMemoryDpopReplayCache.fromDefaults()).build();
			var signer = DpopRequestSigner.fromDefaults();
			var refresh = tokens.getRefreshToken().orElseThrow();
			var sealer = TestSealers.fromFixedKey();
			var key = refresh.getDpopKey().orElseThrow();
			var saved = key.toSealedForm(sealer, "grant", Duration.ofMinutes(10));
			var restored = assertInstanceOf(DpopKeyParseResult.Succeeded.class,
					DpopKey.fromSealedFormResult(saved, sealer, "grant")).getKey();
			var renewed = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client(provider).refreshResult(
					RefreshToken.fromValue(refresh.getValue(), restored), options)).getTokens();
			for (var issued : List.of(tokens, renewed)) {
				var access = issued.getAccessToken();
				assertEquals(key.getThumbprint(), access.getDpopKey().orElseThrow().getThumbprint());
				var proof = signer.sign(access, "GET", URI.create(ResourceProviderFixturesIT.RESOURCE));
				assertInstanceOf(DpopAccessTokenResult.Succeeded.class, validator.validateResult("GET", "/mcp",
						List.of(proof.getAuthorizationHeaderValue()), List.of(proof.getDpopHeaderValue())));
			}
		}
	}
}
