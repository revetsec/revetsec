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

import com.revetsec.internal.crypto.SignatureVerifier;

import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Seeded violations of verification-key-construction and ml-dsa-verification-caller (R-KEY-3), beside the exempt
 * JwkParser.java and JwsVerifier.java, because each exemption is the file's, not the package's: a VerificationKey built
 * by new, by a constructor reference and by its qualified name, and SignatureVerifier.verifyMlDsa called and referenced.
 * In controls(), another verifier method and a key's accessor are not reported.
 */
final class VerificationKeyFixture {
	void seeded(byte[] key) {
		VerificationKey built = new VerificationKey("seeded");
		Function<String, VerificationKey> factory = VerificationKey::new;
		Object qualified = new com.revetsec.internal.jose.VerificationKey("qualified");
		boolean verified = SignatureVerifier.verifyMlDsa(key);
		Predicate<byte[]> check = SignatureVerifier::verifyMlDsa;
	}

	void controls(VerificationKey parsed, byte[] key) {
		String keyId = parsed.keyId();
		boolean verified = SignatureVerifier.verifyEd25519(key);
		Predicate<byte[]> check = SignatureVerifier::verifyEd25519;
	}
}
