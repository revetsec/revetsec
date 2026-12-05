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

import com.revetsec.internal.jose.RegisteredClaims;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link OidcLogoutSupport#token(String)}: the stored ID token hint's pre-parse is structural (D8). It reads the
 * hint's claims before the real validation, which checks the signature with the client's own algorithms, so it admits
 * every {@code JwsAlgorithm} name, the ML-DSA ones included, and still refuses names that are not one.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class OidcLogoutSupportTests {
	private static final String ISSUER = "https://issuer.example";
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");

	// An ML-DSA hint passes the pre-parse with its claims read, as an RS256 hint does; the family name, another case,
	// a HashML-DSA name and none fail it with the fixed message.
	@Test
	void anMlDsaIdTokenHintPassesTheStructuralPreParse() {
		for (String algorithm : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RS256")) {
			RegisteredClaims claims = OidcLogoutSupport.token(hint(algorithm));
			Assertions.assertEquals(ISSUER, claims.issuer(), algorithm);
			Assertions.assertEquals("subject", claims.subject(), algorithm);
			Assertions.assertEquals(List.of("client"), claims.audiences(), algorithm);
		}

		for (String algorithm : List.of("ML-DSA", "ml-dsa-65", "HashML-DSA-44", "ML-DSA-44-ES256", "none"))
			Assertions.assertEquals("Invalid OIDC logout value.", Assertions.assertThrows(IllegalArgumentException.class,
					() -> OidcLogoutSupport.token(hint(algorithm))).getMessage(), algorithm);
	}

	/**
	 * A hint with {@code alg}, the claims the pre-parse requires and a one-octet signature, which the pre-parse does
	 * not check.
	 */
	private static @NonNull String hint(@NonNull String algorithm) {
		Map<String, String> claims = new LinkedHashMap<>();
		claims.put("iss", JsonText.string(ISSUER));
		claims.put("sub", "\"subject\"");
		claims.put("aud", "\"client\"");
		claims.put("exp", Long.toString(NOW.plusSeconds(300).getEpochSecond()));
		claims.put("iat", Long.toString(NOW.getEpochSecond()));
		return TestJws.builder().alg(algorithm).typ("JWT").payload(JsonText.object(new ArrayList<>(claims.entrySet())))
				.withSignature(new byte[1]);
	}
}
