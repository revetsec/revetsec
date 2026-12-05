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

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.internal.crypto.MlDsaPublicKeys;
import com.revetsec.internal.jose.Algorithms;
import com.revetsec.internal.jose.JwksParser;
import com.revetsec.internal.jose.ParsedJwks;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * ML-DSA across JCA providers (failure mode F8; design risk R4): main code names no provider, so the first installed
 * provider that offers ML-DSA decodes the keys and verifies the signatures. The JDK's provider and Bouncy Castle's
 * differ in what a malformed hint encoding does (the JDK throws, Bouncy Castle returns {@code false}) and in the
 * algorithm name their keys report ({@code ML-DSA} and the parameter set's name); main code gives one public outcome
 * for both, and both encode a key as the same canonical SubjectPublicKeyInfo.
 * <p>
 * Serialized, because it installs Bouncy Castle at the head or the end of the provider list.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class MlDsaProviderDifferenceTests {
	private static final @NonNull String KEY_ID = "ml-dsa";

	// R4: Bouncy Castle installed at the head of the list on a runtime with ML-DSA, or at its end on one without, is
	// the provider main code's provider-less lookups reach: the parser's KeyFactory returns its key for every
	// parameter set, a provider-less Signature initialized with that key is Bouncy Castle's, and a token signed by the
	// key verifies through JwtValidator.
	@Test
	void mainCodeVerifiesThroughBouncyCastleWhenItComesFirst(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		try (Installation ignored = provided ? Installation.first() : Installation.last()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] seed = seed(set);
				String keySet = keySet(set, seed);
				ParsedJwks parsed = JwksParser.parse(keySet, 65_536, 100);
				Assertions.assertEquals(List.of(), parsed.skips());
				PublicKey key = parsed.keys().get(0).publicKey();
				Assertions.assertTrue(key.getClass().getName().startsWith("org.bouncycastle."), key.getClass()::getName);

				Signature verifier = Signature.getInstance(set.getStandardName());
				verifier.initVerify(key);
				Assertions.assertEquals(BouncyCastleProvider.PROVIDER_NAME, verifier.getProvider().getName());

				JwsAlgorithm algorithm = algorithm(set);
				JwtValidator validator = JwtFixtures.validator(StaticJwksSource.fromJwks(JwtFixtures.assertParsedJwks(
						keySet))).allowedAlgorithms(Set.of(algorithm)).build();
				Assertions.assertEquals(algorithm, JwtFixtures.assertAccepted(validator, token(set, seed)).getAlgorithm());
			}
		}
	}

	// F8: a signature whose hint encoding is malformed (its last octet, a row's hint count, is larger than the
	// parameter set's maximum) makes the JDK's verifier throw and Bouncy Castle's return false. JwtValidator gives
	// SIGNATURE_MISMATCH either way, through the runtime's own provider where it is provided and through Bouncy Castle
	// at the head or the end of the provider list; the same token with its signature intact verifies.
	@Test
	void malformedHintsAreASignatureMismatchWhicheverProviderVerifies(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] seed = seed(set);
			byte[] raw = MlDsaTestKeys.publicKey(set, seed);
			String token = token(set, seed);
			String malformed = withMalformedHints(token);
			byte[] signingInput = signingInput(malformed);
			byte[] signature = signature(malformed);

			Signature bouncyCastle = Signature.getInstance(set.getStandardName(), new BouncyCastleProvider());
			bouncyCastle.initVerify(KeyFactory.getInstance(set.getStandardName(), new BouncyCastleProvider())
					.generatePublic(new X509EncodedKeySpec(set.encode(raw))));
			bouncyCastle.update(signingInput);
			Assertions.assertFalse(bouncyCastle.verify(signature));
			Assertions.assertFalse(MlDsaTestKeys.verify(set, raw, signingInput, signature));

			if (provided) {
				Signature runtime = Signature.getInstance(set.getStandardName());
				runtime.initVerify(KeyFactory.getInstance(set.getStandardName()).generatePublic(new X509EncodedKeySpec(
						set.encode(raw))));
				runtime.update(signingInput);
				Assertions.assertThrows(SignatureException.class, () -> runtime.verify(signature));
				Assertions.assertNotEquals(BouncyCastleProvider.PROVIDER_NAME, runtime.getProvider().getName());
				assertMismatch(set, seed, token, malformed);
			}

			try (Installation ignored = provided ? Installation.first() : Installation.last()) {
				assertMismatch(set, seed, token, malformed);
			}
		}
	}

	// D9: Bouncy Castle's keys report the parameter set's name (ML-DSA-44, ML-DSA-65 or ML-DSA-87), and the runtime's
	// own report the family name ML-DSA; main code's key-name rule accepts both for the key's own set and refuses
	// another set's name.
	@Test
	void bouncyCastleKeysReportTheirParameterSetsName(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] encoded = set.encode(MlDsaTestKeys.publicKey(set, seed(set)));
			String bouncyCastle = KeyFactory.getInstance(set.getStandardName(), new BouncyCastleProvider()).generatePublic(
					new X509EncodedKeySpec(encoded)).getAlgorithm();

			Assertions.assertEquals(set.getStandardName(), bouncyCastle);
			Assertions.assertTrue(Algorithms.isMlDsaKeyName(bouncyCastle, set));
			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				Assertions.assertEquals(other == set, Algorithms.isMlDsaKeyName(bouncyCastle, other));

			if (provided) {
				String runtime = KeyFactory.getInstance(set.getStandardName()).generatePublic(new X509EncodedKeySpec(
						encoded)).getAlgorithm();
				Assertions.assertEquals(MlDsaTestKeys.FAMILY_NAME, runtime);
				Assertions.assertTrue(Algorithms.isMlDsaKeyName(runtime, set));
			}
		}
	}

	// RFC 9881 and R-KEY-2: Bouncy Castle encodes a decoded key, and a key it generates, as exactly the canonical
	// SubjectPublicKeyInfo of its parameter set (the 22-octet prefix and the raw key), the same octets the runtime's
	// own provider gives where it is provided; so main code's exact re-encoding check accepts keys from either.
	@Test
	void bouncyCastleEncodingsAreTheCanonicalSpki(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, seed(set));
			byte[] canonical = set.encode(raw);
			PublicKey decoded = KeyFactory.getInstance(set.getStandardName(), new BouncyCastleProvider()).generatePublic(
					new X509EncodedKeySpec(canonical));

			Assertions.assertEquals("X.509", decoded.getFormat());
			Assertions.assertArrayEquals(canonical, decoded.getEncoded());
			Assertions.assertEquals(Optional.of(canonical.length), MlDsaPublicKeys.findEncoded(decoded).map(bytes ->
					bytes.length));

			KeyPairGenerator generator = KeyPairGenerator.getInstance(set.getStandardName(), new BouncyCastleProvider());
			PublicKey generated = generator.generateKeyPair().getPublic();
			Assertions.assertEquals(Optional.of(set), MlDsaParameterSet.findByEncoded(generated.getEncoded()));
			Assertions.assertTrue(MlDsaPublicKeys.isEncodedAs(set, generated));

			if (provided)
				Assertions.assertArrayEquals(canonical, KeyFactory.getInstance(set.getStandardName()).generatePublic(
						new X509EncodedKeySpec(canonical)).getEncoded());

			try (Installation ignored = provided ? Installation.first() : Installation.last()) {
				PublicKey parsed = MlDsaPublicKeys.fromRaw(set, raw);
				Assertions.assertTrue(parsed.getClass().getName().startsWith("org.bouncycastle."));
				Assertions.assertArrayEquals(canonical, parsed.getEncoded());
			}
		}
	}

	/**
	 * Asserts that a validator for {@code set}, over the key set of {@code seed}'s key, accepts {@code token} and gives
	 * {@code SIGNATURE_MISMATCH} for {@code malformed}.
	 */
	private static void assertMismatch(@NonNull MlDsaParameterSet set,
																		 byte @NonNull [] seed,
																		 @NonNull String token,
																		 @NonNull String malformed) {
		JwtValidator validator = JwtFixtures.validator(StaticJwksSource.fromJwks(JwtFixtures.assertParsedJwks(keySet(set,
				seed)))).allowedAlgorithms(Set.of(algorithm(set))).build();
		JwtFixtures.assertAccepted(validator, token);
		JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MISMATCH, validator, malformed);
	}

	/**
	 * {@code token} with the last octet of its signature, the final row's cumulative hint count, set to 255, which is
	 * more than any parameter set's maximum number of hints.
	 */
	private static @NonNull String withMalformedHints(@NonNull String token) {
		byte[] signature = signature(token);
		signature[signature.length - 1] = (byte) 0xff;
		return token.substring(0, token.lastIndexOf('.') + 1) + TestJws.base64Url(signature);
	}

	private static byte @NonNull [] signature(@NonNull String token) {
		return Base64.getUrlDecoder().decode(token.substring(token.lastIndexOf('.') + 1));
	}

	private static byte @NonNull [] signingInput(@NonNull String token) {
		return token.substring(0, token.lastIndexOf('.')).getBytes(StandardCharsets.US_ASCII);
	}

	private static @NonNull String keySet(@NonNull MlDsaParameterSet set,
																				byte @NonNull [] seed) {
		return TestJwk.keySet(List.of(TestJwk.withMlDsaPublicKey(set, MlDsaTestKeys.publicKey(set, seed)).kid(KEY_ID)
				.toJson()));
	}

	private static @NonNull String token(@NonNull MlDsaParameterSet set,
																			 byte @NonNull [] seed) {
		return MlDsaTestKeys.signedJws(set, seed, TestJws.builder().alg(set.getStandardName()).kid(KEY_ID).payload(
				JwtFixtures.claims().toJson()));
	}

	private static byte @NonNull [] seed(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.seed(0x50 + MlDsaTestKeys.number(set));
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	/**
	 * Bouncy Castle's JCA provider, installed at the head or the end of the provider list until closed.
	 */
	@ThreadSafe
	private static final class Installation implements AutoCloseable {
		private Installation(int position) {
			if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) != null)
				throw new IllegalStateException("Bouncy Castle is already installed.");
			if (position == 1)
				Security.insertProviderAt(new BouncyCastleProvider(), 1);
			else
				Security.addProvider(new BouncyCastleProvider());
		}

		private static @NonNull Installation first() {
			return new Installation(1);
		}

		private static @NonNull Installation last() {
			return new Installation(0);
		}

		@Override
		public void close() {
			Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
		}
	}
}
