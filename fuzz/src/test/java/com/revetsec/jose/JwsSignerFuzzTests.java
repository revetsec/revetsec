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

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.revetsec.M6FuzzOracle;
import com.revetsec.json.JsonObject;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Duration;
import java.util.*;
import javax.annotation.concurrent.ThreadSafe;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Bounded signing grammar with independently verified signatures and unchanged payload bytes. ML-DSA signers sign
 * only where the Java runtime provides ML-DSA; elsewhere every grammar-valid operation within its budget is
 * {@code SIGNING_UNAVAILABLE}.
 */
@ThreadSafe
public class JwsSignerFuzzTests {
	// The first three are the RSA algorithms of the original seeds, whose first control byte is 0, 1 or 2.
	private static final @NonNull List<@NonNull JwsAlgorithm> ALGORITHMS = List.of(JwsAlgorithm.PS256, JwsAlgorithm.RS256, JwsAlgorithm.RS384, JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87);
	private static final int FIRST_ML_DSA = 3;
	private static final boolean ML_DSA_PROVIDED = providesMlDsa();
	// One key pair and one other pair per ML-DSA parameter set, in ALGORITHMS order: the runtime's own where it provides ML-DSA, and from Bouncy Castle's provider instance, which is never installed, elsewhere.
	private static final @NonNull List<@NonNull KeyPair> ML_DSA_KEYS = mlDsaKeys();
	private static final @NonNull List<@NonNull KeyPair> ML_DSA_OTHERS = mlDsaKeys();

	/** Control bytes select algorithms, invalid grammar, pair mismatch and exhausted budgets; tail supplies data. */
	@FuzzTest(maxDuration = "5m")
	public void signingMatchesIndependentGrammarAndSignature(byte @NonNull [] input) throws Exception {
		int selected = M6FuzzOracle.choice(input, 0, ALGORITHMS.size());
		JwsAlgorithm algorithm = ALGORITHMS.get(selected);
		boolean mlDsa = selected >= FIRST_ML_DSA;
		int typeCase = M6FuzzOracle.choice(input, 1, 5), kidCase = M6FuzzOracle.choice(input, 2, 5), digestCase = M6FuzzOracle.choice(input, 3, 4), payloadCase = M6FuzzOracle.choice(input, 4, 10);
		boolean mismatch = M6FuzzOracle.choice(input, 5, 2) == 1, exhausted = M6FuzzOracle.choice(input, 6, 2) == 1;
		// Where the runtime lacks ML-DSA, the signer is still built, and signing can only be unavailable.
		boolean unavailable = mlDsa && !ML_DSA_PROVIDED;
		String type = List.of("JWT", "client-authentication+jwt", "at+jwt", "jwt", "JWT\n").get(typeCase);
		@Nullable String kid = switch (kidCase) { case 0 -> null; case 1 -> "key"; case 2 -> ""; case 3 -> "k".repeat(257); default -> "\uD800"; };
		byte @Nullable [] digest = digestCase == 0 ? null : new byte[digestCase == 1 ? 32 : digestCase == 2 ? 31 : 33];
		String value = new String(Arrays.copyOfRange(input, Math.min(7, input.length), Math.min(2055, input.length)), StandardCharsets.ISO_8859_1);
		String payload = switch (payloadCase) {
			case 0 -> "{}";
			case 1 -> " \n{\"data\":" + JsonObject.builder().put("v", value).build().toJson().substring(5) + " \t";
			case 2 -> "{\"a\":1,\"a\":2}";
			case 3 -> "[]"; case 4 -> "{\"x\":NaN}"; case 5 -> "{\"x\":1}junk";
			case 6 -> "{\"x\":\"\\uD800\"}"; case 7 -> "{\"x\":\"" + "x".repeat(32760) + "\"}";
			case 8 -> "{\"x\":\"" + "x".repeat(32761) + "\"}";
			default -> "{\"x\":1,}";
		};
		byte[] bytes = payload.getBytes(StandardCharsets.UTF_8), original = bytes.clone();
		boolean grammar = typeCase < 3 && kidCase < 2 && digestCase < 2 && (payloadCase == 0 || payloadCase == 1 || payloadCase == 7);
		KeyPair pair = mlDsa ? ML_DSA_KEYS.get(selected - FIRST_ML_DSA) : M6FuzzOracle.KEY;
		PublicKey publicKey = (mismatch ? mlDsa ? ML_DSA_OTHERS.get(selected - FIRST_ML_DSA) : M6FuzzOracle.OTHER : pair).getPublic();
		JwsSigner signer = mlDsa ? JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), publicKey, algorithm) : JwsSigner.fromRsaKeyPair(pair.getPrivate(), publicKey, algorithm);
		try {
			String compact = signer.toCompactSerialization(type, kid, digest, bytes, exhausted ? Duration.ZERO : Duration.ofSeconds(10));
			assertTrue(grammar && !mismatch && !exhausted && !unavailable, "invalid grammar, key pairs, budgets or runtimes cannot sign");
			if (mlDsa) verifyMlDsa(compact, pair.getPublic(), algorithm); else M6FuzzOracle.verify(compact, pair.getPublic(), algorithm);
			String[] parts = compact.split("\\.", -1); assertArrayEquals(original, M6FuzzOracle.decode(parts[1]));
			assertTrue(M6FuzzOracle.decode(parts[0]).length <= 4096); assertTrue(compact.length() <= 65536);
			JsonObject header = M6FuzzOracle.object(new String(M6FuzzOracle.decode(parts[0]), StandardCharsets.UTF_8));
			assertEquals(type, header.find("typ").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow()); assertEquals(algorithm.getWireValue(), header.find("alg").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(Optional.ofNullable(kid), header.find("kid").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue));
			assertEquals(digest == null ? Optional.empty() : Optional.of(M6FuzzOracle.encode(digest)), header.find("x5t#S256").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue));
		} catch (IllegalArgumentException rejected) { assertFalse(grammar); }
		catch (JwsSigningException rejected) {
			assertTrue(!grammar || mismatch || exhausted || unavailable); assertNull(rejected.getCause());
			if (grammar && !exhausted) assertEquals(unavailable ? JwsSigningException.Reason.SIGNING_UNAVAILABLE : JwsSigningException.Reason.KEY_PAIR_MISMATCH, rejected.getReason());
		}
		assertArrayEquals(original, bytes, "signing must not alter caller payload bytes");
	}

	/** The runtime's own engine for the parameter set, named by its standard name, verifies the exact compact bytes under the original public key, and the signature has the set's exact length. */
	private static void verifyMlDsa(@NonNull String compact, @NonNull PublicKey key, @NonNull JwsAlgorithm algorithm) throws GeneralSecurityException {
		String[] parts = compact.split("\\.", -1); assertEquals(3, parts.length);
		byte[] signature = M6FuzzOracle.decode(parts[2]);
		assertEquals(algorithm == JwsAlgorithm.ML_DSA_44 ? 2420 : algorithm == JwsAlgorithm.ML_DSA_65 ? 3309 : 4627, signature.length);
		Signature verifier = Signature.getInstance(algorithm.getWireValue()); verifier.initVerify(key);
		verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
		assertTrue(verifier.verify(signature), "original JCA public key must verify the exact compact bytes");
	}

	/** Whether the runtime's own providers offer every ML-DSA parameter set's key factory and signature engine. */
	private static boolean providesMlDsa() {
		try {
			for (JwsAlgorithm algorithm : ALGORITHMS.subList(FIRST_ML_DSA, ALGORITHMS.size())) { KeyFactory.getInstance(algorithm.getWireValue()); Signature.getInstance(algorithm.getWireValue()); }
			return true;
		} catch (GeneralSecurityException absent) { return false; }
	}

	private static @NonNull List<@NonNull KeyPair> mlDsaKeys() {
		try {
			List<KeyPair> pairs = new ArrayList<>();
			for (JwsAlgorithm algorithm : ALGORITHMS.subList(FIRST_ML_DSA, ALGORITHMS.size()))
				pairs.add((ML_DSA_PROVIDED ? KeyPairGenerator.getInstance(algorithm.getWireValue()) : KeyPairGenerator.getInstance(algorithm.getWireValue(), new BouncyCastleProvider())).generateKeyPair());
			return List.copyOf(pairs);
		} catch (GeneralSecurityException failure) { throw new AssertionError(failure); }
	}
}
