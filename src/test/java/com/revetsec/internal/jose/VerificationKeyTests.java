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

package com.revetsec.internal.jose;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.PublicKey;
import java.util.List;

/**
 * {@link VerificationKey}'s invariants (R-ALG-5; failure mode F3): an {@code AKP} key never exists without its
 * algorithm, so key selection never has to decide which ML-DSA parameter set such a key would serve.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class VerificationKeyTests {
	// R-ALG-5 and F3: the constructor refuses an AKP key without alg with a fixed message, and accepts it with any of
	// the three ML-DSA algorithms. Classical keys without alg stay as they were in 1.0.0.
	@Test
	void anAkpKeyNeedsAnAlgorithm() throws SkippedKeyException {
		PublicKey encoded = MlDsaTestKeys.encodedKey(MlDsaParameterSet.ML_DSA_44, MlDsaTestKeys.publicKey(
				MlDsaParameterSet.ML_DSA_44, MlDsaTestKeys.seed(0x31)));

		Assertions.assertEquals("An AKP key needs its algorithm.", Assertions.assertThrows(
				IllegalArgumentException.class, () -> akpKey(null, encoded)).getMessage());

		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87)) {
			VerificationKey key = akpKey(algorithm, encoded);
			Assertions.assertSame(algorithm, key.algorithm());
			Assertions.assertNull(key.curve());
			Assertions.assertEquals("VerificationKey{kty=AKP, alg=" + algorithm.getWireValue() + ", thumbprint=t}",
					key.toString());
		}

		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256, Fixture.ED25519)) {
			VerificationKey parsed = JwkParserTests.parse(TestJwk.withFixture(fixture).toJson());
			Assertions.assertNull(parsed.algorithm());
			Assertions.assertEquals(parsed, new VerificationKey(parsed.keyId(), parsed.keyType(), parsed.curve(), null,
					parsed.use(), parsed.issuer(), parsed.thumbprintSha256(), parsed.publicKey()));
		}
	}

	// The other required components are refused when null, before the AKP rule is considered.
	// Deliberate null inputs verify runtime rejection.
	@SuppressWarnings("NullAway")
	@Test
	void requiredComponentsAreNeverNull() {
		PublicKey encoded = MlDsaTestKeys.encodedKey(MlDsaParameterSet.ML_DSA_65, MlDsaTestKeys.publicKey(
				MlDsaParameterSet.ML_DSA_65, MlDsaTestKeys.seed(0x32)));
		String noText = nullValue();
		PublicKey noKey = nullValue();

		Assertions.assertThrows(NullPointerException.class, () -> new VerificationKey("k", noText, null,
				JwsAlgorithm.ML_DSA_65, "sig", null, "t", encoded));
		Assertions.assertThrows(NullPointerException.class, () -> new VerificationKey("k", Algorithms.AKP_KEY_TYPE,
				null, null, "sig", null, noText, encoded));
		Assertions.assertThrows(NullPointerException.class, () -> new VerificationKey("k", Algorithms.AKP_KEY_TYPE,
				null, null, "sig", null, "t", noKey));
	}

	private static @NonNull VerificationKey akpKey(@Nullable JwsAlgorithm algorithm,
																								 @NonNull PublicKey publicKey) {
		return new VerificationKey("kid-1", Algorithms.AKP_KEY_TYPE, null, algorithm, "sig", null, "t", publicKey);
	}

	/**
	 * Hides a {@code null} from NullAway, for the test that checks null handling.
	 */
	@SuppressWarnings({"NullAway", "TypeParameterUnusedInFormals"})
	private static <T> @Nullable T nullValue() {
		return null;
	}
}
