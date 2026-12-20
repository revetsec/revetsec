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
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static org.junit.jupiter.api.Assertions.*;

/** The settings of the identity assertion grant. */
final class OAuthIdentityAssertionPolicyTests {
	private final @NonNull OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
	OAuthIdentityAssertionPolicyTests() { }

	@Test void policyIsOffUntilItHasAnAuthorizer() {
		OAuthIdentityAssertionPolicy off = OAuthIdentityAssertionPolicy.disabledInstance(); assertFalse(off.getEnabled()); assertEquals(Optional.empty(), off.getAuthorizer());
		OAuthIdentityAssertionPolicy policy = OAuthIdentityAssertionPolicy.withAuthorizer(f.authorizer).build();
		assertTrue(policy.getEnabled()); assertEquals(Optional.of(f.authorizer), policy.getAuthorizer()); assertEquals(Optional.empty(), policy.getAddressResolver());
		assertEquals(Duration.ofMinutes(10), policy.getMaximumAssertionLifetime()); assertEquals(256, policy.getMaximumCachedKeySets()); assertEquals(8, policy.getMaximumConcurrentFetches());
	}
	@Test void limitsHaveRangesAndNullResetsThem() {
		OAuthServerAddressResolver resolver = (host, budget) -> List.of();
		OAuthIdentityAssertionPolicy.Builder builder = OAuthIdentityAssertionPolicy.withAuthorizer(f.authorizer).addressResolver(resolver).maximumAssertionLifetime(Duration.ofHours(1)).maximumCachedKeySets(4096).maximumConcurrentFetches(64);
		for (Duration bad : List.of(Duration.ZERO, Duration.ofSeconds(59), Duration.ofHours(1).plusNanos(1))) assertThrows(IllegalArgumentException.class, () -> builder.maximumAssertionLifetime(bad));
		for (int bad : new int[] {-1, 0, 4097}) assertThrows(IllegalArgumentException.class, () -> builder.maximumCachedKeySets(bad));
		for (int bad : new int[] {-1, 0, 65}) assertThrows(IllegalArgumentException.class, () -> builder.maximumConcurrentFetches(bad));
		OAuthIdentityAssertionPolicy policy = builder.build();
		assertEquals(Optional.of(resolver), policy.getAddressResolver()); assertEquals(Duration.ofHours(1), policy.getMaximumAssertionLifetime()); assertEquals(4096, policy.getMaximumCachedKeySets()); assertEquals(64, policy.getMaximumConcurrentFetches());
		policy = builder.addressResolver(null).maximumAssertionLifetime(null).maximumCachedKeySets(null).maximumConcurrentFetches(null).build();
		assertEquals(Optional.empty(), policy.getAddressResolver()); assertEquals(Duration.ofMinutes(10), policy.getMaximumAssertionLifetime()); assertEquals(256, policy.getMaximumCachedKeySets()); assertEquals(8, policy.getMaximumConcurrentFetches());
		assertEquals("OAuthIdentityAssertionPolicy{enabled=true, configuration=redacted}", policy.toString());
	}
	@Test void trustedIssuerHasSafeDefaults() {
		JwksSource keys = ClientAssertionFixture.keys(); OAuthIdentityAssertionIssuer issuer = OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId("https://idp.example", "acme");
		assertEquals("https://idp.example", issuer.getIssuer()); assertEquals("acme", issuer.getConnectionId()); assertEquals(Optional.empty(), issuer.getTenant()); assertEquals(Optional.empty(), issuer.getAudienceTenant()); assertEquals(Optional.empty(), issuer.getJwksSource());
		assertEquals(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256), issuer.getAllowedAlgorithms());
		OAuthIdentityAssertionIssuer.Builder builder = OAuthIdentityAssertionIssuer.withIssuer("https://idp.example").connectionId("acme").tenant("t").audienceTenant("a").jwksSource(keys).allowedAlgorithms(Set.of(JwsAlgorithm.ES384));
		issuer = builder.build(); assertEquals(Optional.of("t"), issuer.getTenant()); assertEquals(Optional.of("a"), issuer.getAudienceTenant()); assertEquals(Optional.of(keys), issuer.getJwksSource()); assertEquals(Set.of(JwsAlgorithm.ES384), issuer.getAllowedAlgorithms());
		assertEquals("OAuthIdentityAssertionIssuer{<redacted>}", issuer.toString());
		issuer = builder.tenant(null).audienceTenant(null).jwksSource(null).allowedAlgorithms(null).build(); assertEquals(Optional.empty(), issuer.getTenant()); assertEquals(Optional.empty(), issuer.getAudienceTenant());
		assertEquals(Optional.empty(), issuer.getJwksSource()); assertEquals(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256), issuer.getAllowedAlgorithms());
		// An empty tenant would look like a tenant check without being one.
		for (String bad : List.of("", "x".repeat(4097))) {
			assertThrows(IllegalArgumentException.class, () -> builder.tenant(bad)); assertThrows(IllegalArgumentException.class, () -> builder.audienceTenant(bad)); assertThrows(IllegalArgumentException.class, () -> builder.connectionId(bad)); assertThrows(IllegalArgumentException.class, () -> OAuthIdentityAssertionIssuer.withIssuer(bad));
		}
		assertThrows(IllegalArgumentException.class, () -> builder.allowedAlgorithms(Set.of()));
		assertThrows(IllegalStateException.class, () -> OAuthIdentityAssertionIssuer.withIssuer("https://idp.example").build()); assertThrows(IllegalStateException.class, () -> builder.connectionId(null).build());
	}
	/** The check before the question of trust knows every algorithm that a trusted issuer can allow, and no other. */
	@Test void everyAlgorithmThatCanBeAllowedIsKnown() {
		assertEquals(Arrays.stream(JwsAlgorithm.values()).filter(algorithm -> {
			try { var unused = OAuthIdentityAssertionIssuer.withIssuer("x").allowedAlgorithms(Set.of(algorithm)); return true; } catch (IllegalArgumentException refused) { return false; }
		}).collect(Collectors.toSet()), OAuthIdentityAssertionVerifier.POSSIBLE_ALGORITHMS);
	}

	/** Clients with a document can prove themselves only with a key, so without that setting each of them would be refused. */
	@Test void documentClientsNeedClientAssertions() {
		OAuthAuthorizationServer.Builder builder = f.builder().clientAssertionAlgorithms(null);
		assertEquals(List.of(ConfigurationDiagnostic.OAUTH_IDENTITY_ASSERTION_REQUIRES_CLIENT_ASSERTIONS), builder.configurationDiagnostics()); assertThrows(IllegalArgumentException.class, builder::build);
		assertEquals(List.of(), f.builder().clientAssertionAlgorithms(null).clientMetadataPolicy(null).configurationDiagnostics()); assertEquals(List.of(), f.builder().clientAssertionAlgorithms(null).identityAssertionPolicy(null).configurationDiagnostics());
		assertNotNull(f.builder().clientAssertionAlgorithms(null).clientMetadataPolicy(null).build());
	}
	/** Only an issuer that itself fetches keys needs a runtime with the TLS fix. */
	@Test void runtimeFloorAppliesOnlyWithAResolver() {
		Runtime.Version old = Runtime.Version.parse("17.0.2"), patched = Runtime.Version.parse("17.0.3");
		OAuthAuthorizationServer.Builder fetches = f.builder().clientMetadataPolicy(null).acknowledgeUnpatchedRuntime(false);
		assertEquals(List.of(ConfigurationDiagnostic.OAUTH_IDENTITY_ASSERTION_RUNTIME_INCOMPATIBLE), OAuthAuthorizationServerTests.diagnosticsForRuntime(fetches, old)); assertEquals(List.of(), OAuthAuthorizationServerTests.diagnosticsForRuntime(fetches, patched));
		assertEquals(List.of(), OAuthAuthorizationServerTests.diagnosticsForRuntime(fetches.acknowledgeUnpatchedRuntime(true), old));
		assertEquals(List.of(), OAuthAuthorizationServerTests.diagnosticsForRuntime(fetches.acknowledgeUnpatchedRuntime(false).identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(f.authorizer).build()), old));
	}

	/** An administrator types a resource at the identity provider. Two resources that could both be meant cannot be configured. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> resourcesThatDifferOnlyInSpellingAreRefused() {
		String base = "https://api.example.com/mcp";
		return Stream.of(Map.entry("https://API.example.com/mcp", false), Map.entry("https://api.example.com:443/mcp", false), Map.entry("HTTPS://api.example.com/mcp", false), Map.entry("https://api.example.com/MCP", true), Map.entry("https://api.example.com/mcp/", true),
				Map.entry("https://api.example.com:8443/mcp", true), Map.entry("https://api.example.com/mcp?x", true), Map.entry("https://api.example.com/", true)).map(row -> DynamicTest.dynamicTest(row.getKey(), () -> {
			Map<String, Set<String>> both = Map.of(base, Set.of("read"), row.getKey(), Set.of("read"));
			if (row.getValue()) { var unused = f.builder().resources(both); assertEquals(row.getKey(), OAuthServerConfiguration.equalResource(row.getKey(), both.keySet())); }
			else { assertThrows(IllegalArgumentException.class, () -> f.builder().resources(both)); assertEquals(base, OAuthServerConfiguration.equalResource(row.getKey(), Set.of(base))); }
		}));
	}
	@Test void registrationPermitsTheGrantOnlyWhenItSaysSo() {
		OAuthServerClientRegistration.Builder client = OAuthIdentityAssertionFixture.client("client"); assertTrue(client.build().isIdentityAssertionPermitted());
		assertFalse(client.identityAssertionPermitted(null).build().isIdentityAssertionPermitted());
	}
}
