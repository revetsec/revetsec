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

import org.junit.jupiter.api.Test;
import org.jspecify.annotations.NonNull;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Independent saved wire examples shared by discovery, step-up and proof handling. */
final class ResourceProtocolRegressionTests {
	static @NonNull String sample(@NonNull String name) throws Exception {
		try (var stream = requireNonNull(ResourceProtocolRegressionTests.class.getResourceAsStream("resource-protocol/" + name))) {
			return new String(stream.readAllBytes(), StandardCharsets.UTF_8).stripTrailing();
		}
	}

	@Test void bothSchemesSelectTheSameLocation() throws Exception {
		var lines = sample("discovery.headers").lines().toList();
		for (var values : List.of(lines, List.of(String.join(", ", lines)))) {
			var parsed = assertInstanceOf(ResourceChallengeParseResult.Succeeded.class, ResourceChallenge.fromHeaderValuesResult(values));
			assertEquals(2, parsed.getChallenges().size());
			assertEquals(ResourceChallenge.Scheme.BEARER, parsed.getChallenges().get(0).getScheme());
			assertEquals(ResourceChallenge.Scheme.DPOP, parsed.getChallenges().get(1).getScheme());
			for (var challenge : parsed.getChallenges())
				assertEquals(URI.create("https://api.example/.well-known/oauth-protected-resource/mcp"),
						challenge.getResourceMetadata().orElseThrow());
		}
	}

	@Test void documentRequiresTheExpectedPath() throws Exception {
		var sample = sample("resource.json");
		var result = ProtectedResourceDocument.fromJsonResult(URI.create("https://api.example/mcp"), sample);
		var document = assertInstanceOf(ProtectedResourceDocumentParseResult.Succeeded.class, result).getDocument();
		assertEquals(List.of("https://accounts.example"), document.getAuthorizationServers());
		assertInstanceOf(ProtectedResourceDocumentParseResult.Rejected.class,
				ProtectedResourceDocument.fromJsonResult(URI.create("https://api.example/mcp/"), sample));
	}

	@Test void nonceAndStepUpRemainSeparate() throws Exception {
		var fields = sample("step-up.headers").lines().toList();
		var challenge = assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(fields)).getChallenges().get(0);
		assertEquals(0, challenge.getStepUpRequirements().orElseThrow().getMaxAge().orElseThrow().getSeconds());
		assertNull(DpopNonces.read(Map.of("WWW-Authenticate", fields)));
		assertEquals("opaque.test", DpopNonces.read(Map.of("DPoP-Nonce", List.of("opaque.test"))));
		assertEquals("", DpopNonces.read(Map.of("DPoP-Nonce", List.of("opaque.test", "opaque.test"))));
	}

	@Test void proofTargetPreservesRawPath() throws Exception {
		for (var entry : sample("targets.tsv").lines().toList()) {
			String[] row = entry.split("\t");
			assertEquals(row[1], DpopProofWriter.target(URI.create(row[0]), false));
		}
	}
}
