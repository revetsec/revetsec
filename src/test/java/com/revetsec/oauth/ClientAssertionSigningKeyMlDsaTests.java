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

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.PrivateKey;
import java.util.List;
import java.util.Optional;

/**
 * {@link ClientAssertionSigningKey} refuses ML-DSA signers (design §1.2 and D10). A server need not advertise its
 * assertion algorithms, so an ML-DSA assertion could reach one that never offered ML-DSA. The refusal is structural:
 * it reads only the signer's algorithm, so it holds on every Java runtime, with or without ML-DSA. The RSA, ES256,
 * ES384 and Ed25519 signers stay accepted.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ClientAssertionSigningKeyMlDsaTests {
	private static final @NonNull String REFUSAL = "Client assertions do not support ML-DSA signers.";

	// D10: each ML-DSA signer is refused when the builder is started, with one fixed message and no cause.
	@Test
	void mlDsaSignersAreRefused() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(new OpaqueKey(), MlDsaTestKeys.encodedKey(set,
					MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(0x78 + MlDsaTestKeys.number(set)))), algorithm);
			Assertions.assertEquals(algorithm, signer.getAlgorithm());

			IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class,
					() -> ClientAssertionSigningKey.withSigner(signer));
			Assertions.assertEquals(REFUSAL, failure.getMessage());
			Assertions.assertNull(failure.getCause());
		}
	}

	// The refusal is limited to ML-DSA: the RSA, ES256, ES384 and Ed25519 signers still build an assertion key that
	// holds the same signer.
	@Test
	void theOtherSignersAreAccepted() {
		TestJwk.Fixture rsa = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		TestJwk.Fixture p256 = TestJwk.Fixture.IDP_SIGNING_EC_P256;
		TestJwk.Fixture p384 = TestJwk.Fixture.IDP_SIGNING_EC_P384;
		TestJwk.Fixture ed25519 = TestJwk.Fixture.ED25519;
		List<JwsSigner> signers = List.of(
				JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(), JwsAlgorithm.RS256),
				JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(), JwsAlgorithm.PS256),
				JwsSigner.fromEcKeyPair(p256.getPrivateKey(), p256.getPublicKey(), JwsAlgorithm.ES256),
				JwsSigner.fromEcKeyPair(p384.getPrivateKey(), p384.getPublicKey(), JwsAlgorithm.ES384),
				JwsSigner.fromEd25519KeyPair(ed25519.getPrivateKey(), ed25519.getPublicKey()));

		for (JwsSigner signer : signers) {
			ClientAssertionSigningKey key = ClientAssertionSigningKey.withSigner(signer).keyId("assertion-key").build();
			Assertions.assertSame(signer, key.signer(), signer.getAlgorithm().getWireValue());
			Assertions.assertEquals(Optional.of("assertion-key"), key.getKeyId());
		}
	}

	/**
	 * An opaque private key that reports {@code ML-DSA} and no encoding. Nothing signs with it here.
	 */
	@SuppressWarnings("serial")
	private static final class OpaqueKey implements PrivateKey {
		@Override
		public @NonNull String getAlgorithm() {
			return MlDsaTestKeys.FAMILY_NAME;
		}

		@Override
		public @Nullable String getFormat() {
			return null;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			return null;
		}
	}
}
