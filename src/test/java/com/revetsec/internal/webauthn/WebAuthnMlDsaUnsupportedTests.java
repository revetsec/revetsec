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

package com.revetsec.internal.webauthn;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.Arrays;

/**
 * WebAuthn keeps its 1.0.0 COSE algorithms in 1.1.0: ES256 (-7), EdDSA (-8) and RS256 (-257). A credential public key
 * with an ML-DSA COSE algorithm, -48, -49 or -50 (ML-DSA-44, -65 and -87), is refused, whether it has the {@code AKP}
 * key type (7) and a public key of its parameter set's length, or an Ed25519 key's shape. Registration options and
 * responses are pinned to the same three algorithms in {@code WebAuthnRelyingPartyTests} and
 * {@code WebAuthnCloseoutResponseTests}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class WebAuthnMlDsaUnsupportedTests {
	@Test
	void mlDsaCoseKeysAreRefused() throws GeneralSecurityException, WebAuthnCborException {
		byte[] encoded = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic().getEncoded();
		byte[] x = Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
		Assertions.assertEquals(-8, WebAuthnCoseKey.parse(edwardsShape(-8, x)).algorithm());

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int algorithm = switch (set) {
				case ML_DSA_44 -> -48;
				case ML_DSA_65 -> -49;
				case ML_DSA_87 -> -50;
			};
			byte[] pub = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 1));
			byte[] akp = akp(algorithm, pub);
			byte[] edwards = edwardsShape(algorithm, x);

			Assertions.assertThrows(WebAuthnCborException.class, () -> WebAuthnCoseKey.parse(akp), set.name());
			Assertions.assertThrows(WebAuthnCborException.class, () -> WebAuthnCoseKey.parse(edwards), set.name());
		}
	}

	/**
	 * {@code {1: 7, 3: algorithm, -1: pub}}, the AKP key shape.
	 */
	private static byte @NonNull [] akp(int algorithm,
																			byte @NonNull [] pub) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(new byte[]{(byte) 0xa3, 1, 7, 3});
		negative(out, algorithm);
		out.write(0x20);
		out.write(0x59);
		out.write(pub.length >>> 8);
		out.write(pub.length & 0xFF);
		out.writeBytes(pub);
		return out.toByteArray();
	}

	/**
	 * {@code {1: 1, 3: algorithm, -1: 6, -2: x}}, an Ed25519 key's shape.
	 */
	private static byte @NonNull [] edwardsShape(int algorithm,
																							 byte @NonNull [] x) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(new byte[]{(byte) 0xa4, 1, 1, 3});
		negative(out, algorithm);
		out.writeBytes(new byte[]{0x20, 6, 0x21, 0x58, 0x20});
		out.writeBytes(x);
		return out.toByteArray();
	}

	/**
	 * A CBOR negative integer from -1 to -256.
	 */
	private static void negative(@NonNull ByteArrayOutputStream out,
															 int value) {
		int argument = -1 - value;
		if (argument < 24) {
			out.write(0x20 | argument);
		} else {
			out.write(0x38);
			out.write(argument);
		}
	}
}
