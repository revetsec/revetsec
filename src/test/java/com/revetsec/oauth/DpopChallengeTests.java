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

import com.revetsec.jose.JwsAlgorithm;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * DPoP challenges and the errors they carry. {@link BearerChallengeTests} covers the shared parameter rules.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class DpopChallengeTests {
	private static final URI METADATA = URI.create("https://rs.example/.well-known/oauth-protected-resource");
	private static final Set<JwsAlgorithm> ES256 = Set.of(JwsAlgorithm.ES256);

	@Test void challengesAlwaysListTheAlgorithms() {
		// RFC 9449 figures 15 and 16 have this order of parameters.
		assertEquals("DPoP algs=\"ES256\"", DpopChallenge.withAlgorithms(ES256).build().getHeaderValue());
		assertEquals("DPoP realm=\"WallyWorld\", algs=\"PS256 ES256\"",
				DpopChallenge.withAlgorithms(Set.of(JwsAlgorithm.ES256, JwsAlgorithm.PS256)).realm("WallyWorld").build().getHeaderValue());
		DpopChallenge full = DpopChallenge.withAlgorithms(ES256).realm("a\"b").error(DpopError.INVALID_TOKEN)
				.errorDescription("Invalid DPoP key binding").scopes(List.of("read", "write", "read")).resourceMetadata(METADATA).build();
		assertEquals("DPoP realm=\"a\\\"b\", error=\"invalid_token\", error_description=\"Invalid DPoP key binding\", algs=\"ES256\", "
				+ "scope=\"read write\", resource_metadata=\"" + METADATA + "\"", full.getHeaderValue());
		assertFalse(full.toString().contains("ES256"));
	}

	@Test void unsafeOrOversizedSettingsAreRefusedAndNullResets() {
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(Set.of()));
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(Set.of(JwsAlgorithm.HS256)));
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ES256).realm("a\r\nX: y"));
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ES256).scopes(List.of("a\"b")));
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ES256).errorDescription("text").build());
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ES256).resourceMetadata(URI.create("http://localhost/x")).build());
		// DPoP realm="...", algs="ES256" is 13 characters around the realm and 14 after it.
		int space = 1_024 - 27;
		assertEquals(1_024, DpopChallenge.withAlgorithms(ES256).maximumHeaderLength(1_024).realm("x".repeat(space)).build().getHeaderValue().length());
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ES256).maximumHeaderLength(1_024).realm("x".repeat(space + 1)).build());
		DpopChallenge reset = DpopChallenge.withAlgorithms(ES256).realm("x").error(DpopError.INVALID_REQUEST).errorDescription("x").scopes(List.of("x"))
				.resourceMetadata(URI.create("http://localhost/x")).allowInsecureLoopback(true).maximumHeaderLength(1_024)
				.realm(null).error(null).errorDescription(null).scopes(null).resourceMetadata(null).allowInsecureLoopback(null).maximumHeaderLength(null).build();
		assertEquals("DPoP algs=\"ES256\"", reset.getHeaderValue());
	}

	@Test void everyReasonHasOneErrorAndStatus() {
		for (AccessTokenValidationException.Reason reason : AccessTokenValidationException.Reason.values()) {
			DpopError expected = reason == AccessTokenValidationException.Reason.MALFORMED_REQUEST ? DpopError.INVALID_REQUEST
					: reason.name().startsWith("PROOF_") && reason != AccessTokenValidationException.Reason.PROOF_KEY_MISMATCH
							? DpopError.INVALID_DPOP_PROOF : DpopError.INVALID_TOKEN;
			assertEquals(expected, DpopError.fromReason(reason), reason.name());
		}
		assertEquals(List.of("invalid_request 400", "invalid_token 401", "invalid_dpop_proof 401", "insufficient_scope 403",
				"insufficient_user_authentication 401"),
				java.util.Arrays.stream(DpopError.values()).map(error -> error.getWireValue() + " " + error.getStatusCode()).toList());
	}
}
