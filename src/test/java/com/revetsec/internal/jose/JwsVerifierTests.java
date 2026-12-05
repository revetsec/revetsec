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
import com.revetsec.internal.crypto.VerifyResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * {@link JwsVerifier} for ML-DSA (RFC 9964 section 5): a signature's shape is its parameter set's exact length,
 * decided with no key, and the RFC 9964 Appendix A.1 signatures verify through each algorithm's own engine. On a
 * runtime without ML-DSA the {@code VALID} path runs through Bouncy Castle's JCA provider, installed last for the test
 * alone, so both branches run on every JDK.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class JwsVerifierTests {
	private static final Map<JwsAlgorithm, Integer> SIGNATURE_LENGTHS = Map.of(JwsAlgorithm.ML_DSA_44, 2_420,
			JwsAlgorithm.ML_DSA_65, 3_309, JwsAlgorithm.ML_DSA_87, 4_627);

	// Exactly 2,420, 3,309 or 4,627 octets passes the shape check with no key; every other length, the other sets'
	// and the classical algorithms' lengths included, is WRONG_LENGTH. No ML-DSA length is a classical shape.
	@Test
	void mlDsaShapeIsDecidedWithoutAKey() {
		for (Map.Entry<JwsAlgorithm, Integer> entry : SIGNATURE_LENGTHS.entrySet()) {
			int length = entry.getValue();
			Assertions.assertEquals(Optional.empty(), JwsVerifier.findShapeFailure(entry.getKey(), new byte[length]));

			List<Integer> wrong = new ArrayList<>(List.of(0, 1, 32, 64, 96, 132, 256, 2_048, length - 1, length + 1,
					2 * length));
			for (int other : SIGNATURE_LENGTHS.values())
				if (other != length)
					wrong.add(other);
			for (int other : wrong)
				Assertions.assertEquals(Optional.of(VerifyResult.WRONG_LENGTH), JwsVerifier.findShapeFailure(
						entry.getKey(), new byte[other]), entry.getKey() + " " + other);

			for (JwsAlgorithm classical : List.of(JwsAlgorithm.RS256, JwsAlgorithm.PS512, JwsAlgorithm.ES256,
					JwsAlgorithm.ES512, JwsAlgorithm.ED25519, JwsAlgorithm.EDDSA, JwsAlgorithm.HS512))
				Assertions.assertEquals(Optional.of(VerifyResult.WRONG_LENGTH), JwsVerifier.findShapeFailure(classical,
						new byte[length]), classical + " " + length);
		}
	}

	// RFC 9964 Appendix A.1: each example signature verifies through JwsVerifier with its own algorithm and key. Under
	// another parameter set's algorithm it is WRONG_LENGTH, under an HMAC algorithm MISMATCH, and a changed signing
	// input never verifies. Without a provider of ML-DSA the same signature is PROVIDER_FAILURE, never VALID.
	@Test
	void theRfc9964ExamplesVerifyThroughTheirAlgorithmsEngine(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
			byte[] raw = Base64.getUrlDecoder().decode(publicKey(set));
			String[] parts = jws(set).split("\\.", -1);
			Assertions.assertEquals(3, parts.length);
			Assertions.assertTrue(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8).contains(
					"\"alg\":\"" + set.getStandardName() + "\""), set.name());
			byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
			byte[] signature = Base64.getUrlDecoder().decode(parts[2]);

			if (!provided)
				Assertions.assertEquals(VerifyResult.PROVIDER_FAILURE, JwsVerifier.verify(algorithm,
						MlDsaTestKeys.encodedKey(set, raw), signingInput, signature), set.name());

			try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
				PublicKey key = KeyFactory.getInstance(set.getStandardName()).generatePublic(new X509EncodedKeySpec(
						set.encode(raw)));
				Assertions.assertEquals(VerifyResult.VALID, JwsVerifier.verify(algorithm, key, signingInput, signature),
						set.name());
				Assertions.assertEquals(VerifyResult.VALID, JwsVerifier.verify(algorithm, MlDsaTestKeys.encodedKey(set,
						raw), signingInput, signature), set.name());

				for (MlDsaParameterSet other : MlDsaParameterSet.values())
					if (other != set)
						Assertions.assertEquals(VerifyResult.WRONG_LENGTH, JwsVerifier.verify(JwsAlgorithm.findByWireValue(
								other.getStandardName()).orElseThrow(), key, signingInput, signature), other.name());
				Assertions.assertEquals(VerifyResult.MISMATCH, JwsVerifier.verify(JwsAlgorithm.HS256, key, signingInput,
						signature));

				byte[] changed = signingInput.clone();
				changed[0] ^= 1;
				Assertions.assertNotEquals(VerifyResult.VALID, JwsVerifier.verify(algorithm, key, changed, signature),
						set.name());
			}
		}
	}

	private static @NonNull String publicKey(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY;
		};
	}

	private static @NonNull String jws(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_JWS;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_JWS;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_JWS;
		};
	}
}
