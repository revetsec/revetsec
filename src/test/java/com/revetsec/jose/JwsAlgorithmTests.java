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

package com.revetsec.jose;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

/**
 * {@link JwsAlgorithm}: the wire values of RFC 7518 section 3.1, RFC 8037 section 3.1, RFC 9864 and RFC 9964 section 5,
 * looked up exactly and case-sensitively (RFC 7515 section 4.1.1), with no {@code none}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class JwsAlgorithmTests {
	// Every constant's wire value is the registered alg name, and it finds its constant again.
	@Test
	void wireValuesAreTheRegisteredNamesAndRoundTrip() {
		Assertions.assertEquals(List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
				"Ed25519", "EdDSA", "HS256", "HS384", "HS512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"), List.of(
				JwsAlgorithm.values()).stream()
				.map(JwsAlgorithm::getWireValue).toList());
		for (JwsAlgorithm algorithm : JwsAlgorithm.values())
			Assertions.assertEquals(Optional.of(algorithm), JwsAlgorithm.findByWireValue(algorithm.getWireValue()));
	}

	// Lookup is exact: none in any case, other cases of real names, whitespace and unregistered names find nothing.
	@Test
	@SuppressWarnings("NullAway")
	void lookupIsExactAndKnowsNoNone() {
		for (String unknown : List.of("none", "None", "NONE", "nOnE", "rs256", "Rs256", "RS256 ", " RS256", "ed25519",
				"EDDSA", "eddsa", "ES256K", "ES521", "Ed448", "RSA-OAEP", "dir", "PBES2-HS256+A128KW", ""))
			Assertions.assertEquals(Optional.empty(), JwsAlgorithm.findByWireValue(unknown), unknown);
		Assertions.assertThrows(NullPointerException.class, () -> JwsAlgorithm.findByWireValue(null));
	}

	// RFC 9964 section 5: only the three exact ML-DSA names find a constant. Another case, the family name, a missing
	// hyphen, surrounding whitespace, a context suffix, a parameter set that does not exist, the HashML-DSA names and
	// composite names find nothing.
	@Test
	void mlDsaWireValuesAreExactAndCaseSensitive() {
		Assertions.assertEquals(Optional.of(JwsAlgorithm.ML_DSA_44), JwsAlgorithm.findByWireValue("ML-DSA-44"));
		Assertions.assertEquals(Optional.of(JwsAlgorithm.ML_DSA_65), JwsAlgorithm.findByWireValue("ML-DSA-65"));
		Assertions.assertEquals(Optional.of(JwsAlgorithm.ML_DSA_87), JwsAlgorithm.findByWireValue("ML-DSA-87"));

		for (String unknown : List.of("ml-dsa-65", "Ml-Dsa-65", "ML-dsa-65", "ML-DSA", "ml-dsa", "MLDSA65", "ML-DSA65",
				"MLDSA-65", "ML_DSA_65", "ML-DSA-65 ", " ML-DSA-65", "ML-DSA-65\t", "ML-DSA-44-ctx", "ML-DSA-128", "ML-DSA-0",
				"HashML-DSA-44", "HASH-ML-DSA-65", "HashML-DSA-87-SHA512", "ML-DSA-44-ES256", "ML-DSA-65-ES256",
				"ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-65-RSA3072-PSS", "ML-KEM-768",
				"SLH-DSA-SHA2-128s", "AKP"))
			Assertions.assertEquals(Optional.empty(), JwsAlgorithm.findByWireValue(unknown), unknown);
	}
}
