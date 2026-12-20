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
package com.revetsec.oauth.server;

import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.TestJwk;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** The exact metadata document of each combination of settings. The expected files are written by hand from RFC 8414. */
final class OAuthIssuerMetadataGoldenTests {
	private static final @NonNull String ISSUER = "https://issuer.example/tenant";
	OAuthIssuerMetadataGoldenTests() { }
	private static @NonNull URI at(@NonNull String path) { return URI.create(ISSUER + path); }
	private static OAuthAuthorizationServer.@NonNull Builder builder() {
		return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(at("/authorize")).tokenEndpoint(at("/token")).jwksEndpoint(at("/jwks"))
				.clientRepository((id, budget) -> Optional.empty()).store(new OAuthAtomicStoreFixture(NOW)).stateSealer(OAuthIssuerEngineFixture.sealer())
				.resources(Map.of(RESOURCE, Set.of("write", "read"))).clock(Clock.fixed(NOW, ZoneOffset.UTC)).grantPolicy((context, budget) -> { throw new AssertionError("no grant"); })
				.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",
						TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey(), TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPublicKey())).generation("g1").publishedAt(NOW).build()));
	}
	private static final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> SCIM = Map.of("https://scim.example/v2", Set.of("scim"));
	private static OAuthAuthorizationServer.@NonNull Builder machineOnly() {
		return builder().authorizationEndpoint(null).grantPolicy(null).resources(null).clientCredentialsResources(SCIM);
	}
	private static @NonNull OAuthIdentityAssertionAuthorizer nobody() {
		return new OAuthIdentityAssertionAuthorizer() {
			@Override public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remainingTime) { return Optional.empty(); }
			@Override public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remainingTime) { return OAuthAuthorizationDecision.deniedInstance(); }
		};
	}
	private static @NonNull String golden(@NonNull String name) throws IOException {
		try (InputStream file = requireNonNull(OAuthIssuerMetadataGoldenTests.class.getResourceAsStream("/fixtures/oauth/metadata/" + name + ".json"))) {
			return new String(file.readAllBytes(), StandardCharsets.UTF_8);
		}
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyCombinationPublishesExactlyItsDocument() {
		OAuthClientMetadataPolicy documents = OAuthClientMetadataPolicy.fromAddressResolverAndCache((host, budget) -> { throw new AssertionError("no lookup"); },
				InMemoryOAuthClientMetadataCache.fromMaximumEntries(1));
		return Stream.of(Map.entry("browser", builder()),
				Map.entry("browser-identity-assertion", builder().identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(nobody()).build())),
				Map.entry("browser-refresh", builder().refreshTokensEnabled(true).revocationEndpoint(at("/revoke"))),
				Map.entry("browser-and-machine", builder().clientCredentialsResources(SCIM)),
				Map.entry("machine", machineOnly().revocationEndpoint(at("/revoke")).introspectionEndpoint(at("/introspect"))),
				Map.entry("browser-every-setting", builder().refreshTokensEnabled(true).revocationEndpoint(at("/revoke")).introspectionEndpoint(at("/introspect")).clientMetadataPolicy(documents)
						.clientAssertionAlgorithms(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256))))
				.map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
					OAuthAuthorizationServer server = entry.getValue().build();
					assertEquals(golden(entry.getKey()), new String(server.metadataResponse("GET").toHttpBodyWithCredentials(), StandardCharsets.UTF_8));
					assertEquals(entry.getKey().equals("machine") ? Optional.empty() : Optional.of(at("/authorize")), server.getAuthorizationEndpoint());
				}));
	}
	/** Without a resource for machine clients no grant would be left, so such an issuer is incomplete and says which settings are missing. */
	@Test void browserSettingsAreAllRequiredWithoutMachineClients() {
		OAuthAuthorizationServer.Builder builder = machineOnly().clientCredentialsResources(null);
		assertEquals(Set.of(ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED, ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED, ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED),
				Set.copyOf(builder.configurationDiagnostics()));
		assertThrows(IllegalStateException.class, builder::build);
	}
	/** The document of an issuer without browser sign-in promises no authorization endpoint, response type, PKCE or public client. */
	@Test void documentWithoutBrowserSignInLeavesOutWhatOnlyABrowserUses() {
		OAuthIssuerCapabilities none = new OAuthIssuerCapabilities(false, false, false, false);
		assertEquals(Set.of(), none.grants()); assertEquals(List.of("client_secret_basic", "client_secret_post"), none.clientAuthenticationMethods());
		var members = metadata(null, none);
		for (String browser : List.of("authorization_endpoint", "response_types_supported", "code_challenge_methods_supported", "authorization_response_iss_parameter_supported"))
			assertFalse(members.contains("\"" + browser + "\""), browser);
		assertFalse(members.contains("\"none\"")); assertTrue(members.contains("\"token_endpoint\""));
		assertThrows(IllegalArgumentException.class, () -> metadata(at("/authorize"), none));
		assertThrows(IllegalArgumentException.class, () -> metadata(null, new OAuthIssuerCapabilities(true, false, false, false)));
		assertThrows(IllegalArgumentException.class, () -> new OAuthIssuerCapabilities(false, true, false, false));
		assertThrows(IllegalArgumentException.class, () -> new OAuthIssuerCapabilities(false, false, true, false));
		assertThrows(IllegalArgumentException.class, () -> new OAuthIssuerCapabilities(false, false, false, true, true, Set.of()));
	}
	private static @NonNull String metadata(@org.jspecify.annotations.Nullable URI authorization, @NonNull OAuthIssuerCapabilities capabilities) {
		return new String(new OAuthIssuerMetadata(URI.create(ISSUER), authorization, at("/token"), at("/jwks"), at("/revoke"), null, capabilities, false, Set.of(), Duration.ZERO, 16384, 4096)
				.metadata("GET", OAuthIssuerEngineFixture.deadline()).body(), StandardCharsets.UTF_8);
	}
	/** What the document offers and what the token endpoint accepts come from the same set. */
	@Test void advertisedGrantsAreTheAcceptedOnes() {
		for (boolean refresh : new boolean[] {false, true}) for (boolean machine : new boolean[] {false, true}) {
			OAuthIssuerCapabilities capabilities = new OAuthIssuerCapabilities(true, refresh, false, machine);
			assertEquals(Stream.of("authorization_code", refresh ? "refresh_token" : "", machine ? "client_credentials" : "").filter(type -> !type.isEmpty()).toList(), capabilities.grantTypes());
			assertThrows(UnsupportedOperationException.class, () -> capabilities.grants().clear());
		}
		assertEquals(List.of("client_credentials"), new OAuthIssuerCapabilities(false, false, false, true).grantTypes());
	}
}
