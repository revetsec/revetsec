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

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oidc.BackendIdTokenResult;
import com.revetsec.oidc.BackendIdTokenValidator;
import com.revetsec.M6FuzzOracle;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.revetsec.oauth.ResourceProtocolRegressionTests.sample;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Replay small, enumerated wire contracts. The seed selects a valid fixture variant.
 * No arbitrary input is used as a URL, token, key or remote destination.
 */
public final class ProtocolContractFuzzTests {
	private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(1800000000L), ZoneOffset.UTC);

	private static int variant(byte @NonNull [] input) {
		return input.length == 0 ? 0 : input[0] & 3;
	}

	@FuzzTest
	public void challengeFields(byte @NonNull [] input) throws Exception {
		var fields = sample("discovery.headers").lines().toList();
		var formatted = switch (variant(input)) {
			case 1 -> List.of(String.join(", ", fields));
			case 2 -> List.of("," + fields.get(0), fields.get(1) + ",");
			case 3 -> List.of(String.join(", , ", fields));
			default -> fields;
		};
		var result = assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(formatted));
		assertEquals(List.of(ResourceChallenge.Scheme.BEARER, ResourceChallenge.Scheme.DPOP),
				result.getChallenges().stream().map(ResourceChallenge::getScheme).toList());
		for (var value : result.getChallenges())
			assertEquals(URI.create("https://api.example/.well-known/oauth-protected-resource/mcp"),
					value.getResourceMetadata().orElseThrow());
	}

	@FuzzTest
	public void stepUpRequirements(byte @NonNull [] input) throws Exception {
		var field = sample("step-up.headers");
		int selection = variant(input);
		if ((selection & 1) != 0) field = field.replace("DPoP", "Bearer");
		if ((selection & 2) != 0) field = field.replace("\"0\"", "\"60\"");
		var challenges = assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(List.of(field))).getChallenges();
		var requirements = challenges.get(0).getStepUpRequirements().orElseThrow();
		assertEquals(List.of("urn:example:login"), requirements.getAcrValues());
		assertEquals(Duration.ofSeconds(selection < 2 ? 0 : 60), requirements.getMaxAge().orElseThrow());
	}

	@FuzzTest
	public void resourceDocument(byte @NonNull [] input) throws Exception {
		int selection = variant(input);
		var json = sample("resource.json");
		var issuers = List.of("https://accounts.example", "https://second.example");
		if ((selection & 1) != 0) json = json.replace("[\"https://accounts.example\"]", "[\"" + String.join("\",\"", issuers) + "\"]");
		if ((selection & 2) != 0) json = json.replace("\n", " ");
		var parsed = assertInstanceOf(ProtectedResourceDocumentParseResult.Succeeded.class,
				ProtectedResourceDocument.fromJsonResult(URI.create("https://api.example/mcp"), json));
		assertEquals(issuers.subList(0, 1 + (selection & 1)), parsed.getDocument().getAuthorizationServers());
	}

	@FuzzTest
	public void nonceFields(byte @NonNull [] input) {
		int selection = variant(input);
		String name = (selection & 1) == 0 ? "DPoP-Nonce" : "dPoP-nOnCe";
		String value = (selection & 2) == 0 ? "nonce.1" : "test~2";
		assertEquals(value, DpopNonces.read(Map.of(name, List.of(value))));
		assertNull(DpopNonces.read(Map.of("WWW-Authenticate", List.of("DPoP"))));
	}

	@FuzzTest
	public void targetUri(byte @NonNull [] input) throws Exception {
		var targets = sample("targets.tsv").lines().toList();
		String[] row = targets.get(variant(input) % targets.size()).split("\t");
		assertEquals(row[1], DpopProofWriter.target(URI.create(row[0]), false));
	}

	@FuzzTest
	public void issuerProof(byte @NonNull [] input) {
		var random = new java.security.SecureRandom();
		var key = DpopKey.generate(random);
		int selection = variant(input);
		boolean resource = (selection & 1) != 0;
		var target = URI.create("https://api.example" + (resource ? "/mcp" : "/token") + (selection >= 2 ? "/v2" : ""));
		var policy = JoseHeaderPolicy.fromSettings(8192, Set.of(JwsAlgorithm.ES256), Set.of("dpop+jwt"), true);
		var compact = DpopProofWriter.write(key, "POST", target, false, null, resource ? "TEST-ONLY-access" : null,
				null, CLOCK, random, Deadline.fromNow(Duration.ofSeconds(3)));
		var parsed = DpopProof.fromCompact(compact, policy, resource);
		assertEquals(key.getThumbprint(), parsed.keyThumbprint());
		assertEquals(CLOCK.instant(), parsed.issuedAt());
		assertEquals("POST", parsed.method());
		assertEquals(target.toString(), parsed.uri());
	}

	@FuzzTest
	public void providerIdentity(byte @NonNull [] input) throws Exception {
		int selection = variant(input);
		String issuer = (selection & 1) == 0 ? "https://accounts.google.com" : "accounts.google.com";
		String audience = selection < 2 ? "\"web\"" : "[\"web\"]";
		String claims = "{\"iss\":\"" + issuer + "\",\"sub\":\"CaseSensitive\",\"aud\":" + audience
				+ ",\"nonce\":\"attempt\",\"iat\":1800000000,\"exp\":1800000300}";
		var json = M6FuzzOracle.jwks(null, JwsAlgorithm.RS256);
		var keys = assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(json)).getJwks();
		var validator = BackendIdTokenValidator.withGoogleWebClientId("web").clock(CLOCK)
				.googleJwksSources(StaticJwksSource.fromJwks(keys), StaticJwksSource.fromJwks(keys)).build();
		String token = M6FuzzOracle.sign(M6FuzzOracle.object(claims), JwsAlgorithm.RS256, false);
		var identity = assertInstanceOf(BackendIdTokenResult.Succeeded.class,
				validator.validateResult(token, "attempt", Duration.ofSeconds(2))).getIdentity();
		assertEquals("CaseSensitive", identity.getSubject());
		assertEquals(issuer, identity.getIssuer());
		assertEquals("https://accounts.google.com", identity.getAccountIssuer());
	}
}
