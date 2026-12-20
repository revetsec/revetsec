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

import com.revetsec.internal.crypto.EntropySource;
import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.internal.jose.RfcMlDsaCertificates;
import com.revetsec.internal.jose.RfcMlDsaInconsistentKeys;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.function.ThrowingSupplier;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.management.ThreadMXBean;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.security.Security;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;

import static java.util.Objects.requireNonNull;

/**
 * {@link JwsSigner#fromMlDsaKeyPair(PrivateKey, PublicKey, JwsAlgorithm)} (RFC 9964 section 4; design §2.4 and
 * R-SIG): the exact checks of the key names and the public key, the degenerate-key rule included (R-KEY-3), no JCA
 * call at construction, the selected parameter set's own engine with the signer's own randomness source (passed to
 * every provider, revising R-SIG-4 step 2; signing is hedged where the provider uses it) and no parameters,
 * verification before anything is released, use from several threads, and the failure reasons.
 * <p>
 * Three kinds of provider sign here. A deterministic test provider, installed first, signs with Bouncy Castle's
 * lightweight API and records its lookups and engine calls, so the exact call sequence, the released bytes and the
 * failure paths are checked on every Java runtime. The runtime's own ML-DSA signs where it is provided, and Bouncy
 * Castle's JCA provider, installed last for the scenario, signs elsewhere; those tests publish their branch. Without
 * either, the signer reports {@link JwsSigningException.Reason#SIGNING_UNAVAILABLE}. Where a test must see the
 * signer's randomness source, a test-only SecureRandom provider, installed first, supplies the platform default
 * SecureRandoms that the entropy seam creates and records what it creates and what is drawn from them.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class JwsSignerMlDsaTests {
	private static final @NonNull List<@NonNull JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44,
			JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87);
	private static final @NonNull String INVALID = "The ML-DSA signing key or algorithm is invalid.";
	private static final @NonNull String FAMILY = MlDsaTestKeys.FAMILY_NAME;
	private static final @NonNull String X509 = "X.509";
	private static final @NonNull Duration BUDGET = Duration.ofSeconds(10);
	private static final @NonNull String KEY_ID = "ml-dsa-signer";
	private static final byte @NonNull [] CLAIMS = "{\"sub\":\"subject-1\"}".getBytes(StandardCharsets.UTF_8);
	// Bouncy Castle's JCA provider as an instance, for generating and decoding keys; this field is never installed.
	private static final @NonNull Provider BOUNCY_CASTLE = new BouncyCastleProvider();
	private static final @NonNull String SIGNING_PROVIDER = MlDsaRuntime.TEST_PROVIDER_PREFIX + "MlDsaSigning";
	private static final @NonNull String RANDOM_PROVIDER = MlDsaRuntime.TEST_PROVIDER_PREFIX + "MlDsaRandomness";
	private static final @NonNull String RANDOM_ALGORITHM = "RevetsecTestMlDsaRandomness";
	private static final byte @NonNull [] OTHER_SEED = MlDsaTestKeys.seed(0x7e);
	private static final @NonNull Duration SLOW_BUDGET = Duration.ofMillis(150);
	private static final long SLOW_SIGNING_MILLIS = 450;

	// Design §2.4: the factory takes exactly ML-DSA-44, ML-DSA-65 and ML-DSA-87, each with keys of its own parameter
	// set, and refuses every other algorithm with its one fixed message. The RSA and EC factories refuse the ML-DSA
	// algorithms, and no other factory takes an ML-DSA key pair. A null argument fails first.
	@Test
	@SuppressWarnings("NullAway") // Deliberate required-argument misuse.
	void onlyTheMlDsaFactoryAcceptsMlDsaAlgorithms() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			PublicKey publicKey = MlDsaTestKeys.encodedKey(set, raw(set));

			for (JwsAlgorithm algorithm : JwsAlgorithm.values()) {
				if (algorithm == algorithm(set))
					Assertions.assertEquals(algorithm, JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), publicKey,
							algorithm).getAlgorithm());
				else
					assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), publicKey, algorithm));
			}

			assertRefused("The RSA signing key or algorithm is invalid.", () -> JwsSigner.fromRsaKeyPair(
					new GuardedKey(FAMILY), publicKey, JwsAlgorithm.RS256));
			assertRefused("The EC signing key or algorithm is invalid.", () -> JwsSigner.fromEcKeyPair(
					new GuardedKey(FAMILY), publicKey, JwsAlgorithm.ES256));
			assertRefused("The Ed25519 signing key is invalid.", () -> JwsSigner.fromEd25519KeyPair(
					new GuardedKey(FAMILY), publicKey));
		}

		TestJwk.Fixture rsa = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		TestJwk.Fixture ec = TestJwk.Fixture.IDP_SIGNING_EC_P256;

		for (JwsAlgorithm algorithm : ML_DSA) {
			assertRefused("The RSA signing key or algorithm is invalid.", () -> JwsSigner.fromRsaKeyPair(
					rsa.getPrivateKey(), rsa.getPublicKey(), algorithm));
			assertRefused("The EC signing key or algorithm is invalid.", () -> JwsSigner.fromEcKeyPair(
					ec.getPrivateKey(), ec.getPublicKey(), algorithm));
		}

		PrivateKey privateKey = new GuardedKey(FAMILY);
		PublicKey publicKey = MlDsaTestKeys.encodedKey(MlDsaParameterSet.ML_DSA_44, raw(MlDsaParameterSet.ML_DSA_44));
		Assertions.assertThrows(NullPointerException.class, () -> JwsSigner.fromMlDsaKeyPair(null, publicKey,
				JwsAlgorithm.ML_DSA_44));
		Assertions.assertThrows(NullPointerException.class, () -> JwsSigner.fromMlDsaKeyPair(privateKey, null,
				JwsAlgorithm.ML_DSA_44));
		Assertions.assertThrows(NullPointerException.class, () -> JwsSigner.fromMlDsaKeyPair(privateKey, publicKey,
				null));
		// Every argument is checked for null before the algorithm.
		Assertions.assertThrows(NullPointerException.class, () -> JwsSigner.fromMlDsaKeyPair(null, publicKey,
				JwsAlgorithm.RS256));
	}

	// R-KEY-1 and R-KEY-2: the public key must report format X.509, exactly, and encode exactly the selected parameter
	// set's SubjectPublicKeyInfo, absent parameters and no unused bits included. Foreign keys, Bouncy Castle's keys and
	// the runtime's own keys qualify alike, and the projection keeps that encoding. Every structural variant, another
	// set's encoding, another key type, another format, a missing encoding and an accessor that throws are refused
	// with the one fixed message.
	@Test
	void publicKeysMustEncodeExactlyTheSelectedSet(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			byte[] raw = raw(set);
			byte[] encoded = set.encode(raw);
			Assertions.assertArrayEquals(encoded, spki(arc(set), false, 0, raw), "the DER helper's control");

			List<PublicKey> accepted = new ArrayList<>(List.of(MlDsaTestKeys.encodedKey(set, raw),
					MlDsaTestKeys.foreignKey(set.getStandardName(), X509, encoded),
					KeyFactory.getInstance(set.getStandardName(), BOUNCY_CASTLE).generatePublic(
							new X509EncodedKeySpec(encoded))));

			if (provided)
				accepted.add(KeyFactory.getInstance(set.getStandardName()).generatePublic(
						new X509EncodedKeySpec(encoded)));

			for (PublicKey key : accepted)
				Assertions.assertArrayEquals(encoded, JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), key, algorithm)
						.getPublicKey().getEncoded(), key.getClass().getName());

			MlDsaParameterSet next = MlDsaTestKeys.next(set);
			List<byte[]> encodings = List.of(
					spki(arc(set), true, 0, raw),
					spki(arc(set), false, 1, raw),
					spki(arc(set), false, 0, Arrays.copyOf(raw, raw.length - 1)),
					spki(arc(set), false, 0, Arrays.copyOf(raw, raw.length + 1)),
					concat(encoded, new byte[1]),
					Arrays.copyOf(encoded, encoded.length - 1),
					spki(arc(next), false, 0, raw),
					// 2.16.840.1.101.3.4.3.20 belongs to no ML-DSA parameter set.
					spki(0x14, false, 0, raw),
					new byte[0],
					next.encode(raw(next)));

			for (byte[] candidate : encodings)
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), MlDsaTestKeys.foreignKey(FAMILY,
						X509, candidate), algorithm));

			for (String format : Arrays.asList(null, "x.509", "X509", "X.509 ", "PKCS#8", "RAW"))
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), MlDsaTestKeys.foreignKey(FAMILY,
						format, encoded), algorithm));

			assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), MlDsaTestKeys.foreignKey(FAMILY, X509,
					null), algorithm));

			for (String accessor : List.of("algorithm", "format", "encoded"))
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), new StubPublicKey(FAMILY, X509,
						encoded, accessor), algorithm));

			for (TestJwk.Fixture fixture : List.of(TestJwk.Fixture.IDP_SIGNING_RSA_2048, TestJwk.Fixture.IDP_SIGNING_EC_P256,
					TestJwk.Fixture.ED25519)) {
				PublicKey classical = fixture.getPublicKey();
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), classical, algorithm));
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), MlDsaTestKeys.foreignKey(FAMILY,
						X509, classical.getEncoded()), algorithm));
			}
		}
	}

	// R-KEY-3: a public key with at least half of its t1 coefficients within 63 of 0, 512 or 1,023 is refused with the
	// one fixed message, whether a foreign key, Bouncy Castle or, where it provides ML-DSA, the runtime made it. The
	// refusal reads each public-key accessor once and invokes no JCA provider. The same key with one fewer such
	// coefficient is accepted.
	@Test
	void degenerateKeysAreRefused(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			int count = set.getRows() * 256;

			for (int value : List.of(0, 63, 449, 512, 575, 960, 1_023)) {
				byte[] weak = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2);
				byte[] accepted = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2 - 1);
				X509EncodedKeySpec specification = new X509EncodedKeySpec(set.encode(weak));
				List<PublicKey> keys = new ArrayList<>(List.of(MlDsaTestKeys.encodedKey(set, weak),
						KeyFactory.getInstance(set.getStandardName(), BOUNCY_CASTLE).generatePublic(specification)));
				if (provided)
					keys.add(KeyFactory.getInstance(set.getStandardName()).generatePublic(specification));

				for (PublicKey key : keys)
					assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), key, algorithm));

				Assertions.assertArrayEquals(set.encode(accepted), JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY),
						MlDsaTestKeys.encodedKey(set, accepted), algorithm).getPublicKey().getEncoded());
			}

			StubPublicKey zeros = new StubPublicKey(FAMILY, X509, set.encode(MlDsaTestKeys.publicKeyStartingWith(set, 0,
					count)), null);
			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new SeedKey(set, seed(set)), zeros, algorithm));
				Assertions.assertEquals(List.of(), recorder.lookups(), set.getStandardName());
				Assertions.assertEquals(List.of(), recorder.calls(), set.getStandardName());
			}
			Assertions.assertEquals(List.of(1, 1, 1), zeros.reads(), set.getStandardName());
		}
	}

	// D9: each key reports the family name ML-DSA or the selected parameter set's name, compared without regard to ASCII
	// case only. Another set's name, another algorithm, no name, a name that matches only under Unicode case rules (the
	// long s, U+017F, upper-cases to S) and near misses are refused, for either key.
	@Test
	void keyNamesMatchTheFamilyOrTheSetInAsciiCaseOnly() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			String name = set.getStandardName();
			byte[] encoded = set.encode(raw(set));
			List<String> accepted = List.of(FAMILY, "ml-dsa", "Ml-Dsa", name, name.toLowerCase(Locale.ROOT),
					"mL-dSa" + name.substring(FAMILY.length()));
			List<@Nullable String> refused = Arrays.asList(MlDsaTestKeys.next(set).getStandardName(), "Ed25519", "RSA",
					null, "", "ML-DſA", name.replace('S', 'ſ'), "ML-DSA ", " ML-DSA", "MLDSA", "ML_DSA", "ML-DSA-",
					name + "0", "ML-DSA-" + name.substring(FAMILY.length() + 1) + "-" + name.substring(FAMILY.length() + 1));

			for (String candidate : accepted) {
				Assertions.assertEquals(algorithm, JwsSigner.fromMlDsaKeyPair(new GuardedKey(candidate),
						new StubPublicKey(FAMILY, X509, encoded, null), algorithm).getAlgorithm(), candidate);
				Assertions.assertEquals(algorithm, JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY),
						new StubPublicKey(candidate, X509, encoded, null), algorithm).getAlgorithm(), candidate);
			}

			for (String candidate : refused) {
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(candidate), new StubPublicKey(FAMILY, X509,
						encoded, null), algorithm));
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), new StubPublicKey(candidate, X509,
						encoded, null), algorithm));
			}
		}
	}

	// R-KEY-1 and design §2.4: construction reads the private key's name and nothing else of it, and each public-key
	// accessor once, deciding on the copy it keeps, so changing the key's own array afterwards changes nothing. A
	// refusal reads no accessor twice either.
	@Test
	void constructionReadsOnlyNamesAndOneCopyOfThePublicEncoding() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] encoded = set.encode(raw(set));
			GuardedKey privateKey = new GuardedKey(FAMILY);
			StubPublicKey publicKey = new StubPublicKey(set.getStandardName(), X509, encoded.clone(), null);
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, algorithm(set));

			Assertions.assertEquals(1, privateKey.algorithmReads);
			Assertions.assertEquals(List.of(1, 1, 1), publicKey.reads());

			byte[] own = requireNonNull(publicKey.encoded);
			own[0] = 0;
			own[own.length - 1] = (byte) (own[own.length - 1] ^ 1);
			Assertions.assertArrayEquals(encoded, signer.getPublicKey().getEncoded());

			StubPublicKey lowerCase = new StubPublicKey(FAMILY, "x.509", encoded.clone(), null);
			assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), lowerCase, algorithm(set)));
			Assertions.assertEquals(List.of(1, 1, 0), lowerCase.reads());

			MlDsaParameterSet next = MlDsaTestKeys.next(set);
			StubPublicKey otherSet = new StubPublicKey(FAMILY, X509, next.encode(raw(next)), null);
			assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey(FAMILY), otherSet, algorithm(set)));
			Assertions.assertEquals(List.of(1, 1, 1), otherSet.reads());
		}
	}

	// D12 and R-RT-7: construction invokes no JCA provider, so it succeeds on a runtime without ML-DSA, and refusals
	// make no call either. A recording provider at the head of the list sees no lookup and no engine call during
	// construction; the control is warmUp, whose probe it does see.
	@Test
	void constructionInvokesNoJcaProvider(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();
			PrivateKey privateKey = new SeedKey(set, seed(set));
			PublicKey publicKey = MlDsaTestKeys.encodedKey(set, raw(set));
			MlDsaParameterSet next = MlDsaTestKeys.next(set);
			PublicKey otherSet = MlDsaTestKeys.encodedKey(next, raw(next));
			// Without any provider of the set on a runtime that lacks ML-DSA, construction still succeeds.
			Assertions.assertEquals(algorithm(set), JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, algorithm(set))
					.getAlgorithm());

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, algorithm(set));
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(privateKey, otherSet, algorithm(set)));
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(new GuardedKey("Ed25519"), publicKey, algorithm(set)));
				assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, algorithm(next)));
				Assertions.assertEquals(List.of(), recorder.lookups(), name);
				Assertions.assertEquals(List.of(), recorder.calls(), name);

				signer.warmUp(BUDGET);
				Assertions.assertEquals(Set.of("Signature." + name), new HashSet<>(recorder.lookups()), name);
				Assertions.assertEquals(4, recorder.calls().size(), name);
			}
		}
	}

	// R-SIG-1 to R-SIG-4: every operation looks up the selected parameter set's own Signature by its standard name,
	// with no provider argument; initializes it with a SecureRandom (R-SIG-4 step 2, revised) and no parameters; signs
	// the exact signing input; and verifies that signature against the checked public key before anything is
	// released. The released JWS is exactly the protected header, the claims and that signature, and the signature
	// array that the provider returned is zeroed afterwards. The typed method, the builder and the exact-byte method
	// sign the same bytes; the test provider ignores the randomness, so their signatures are equal.
	@Test
	void everyOperationSignsWithTheSetsOwnEngineAndVerifiesBeforeRelease() {
		byte[] digest = new byte[32];
		Arrays.fill(digest, (byte) 0x5a);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();
			JwsSigner signer = seedSigner(set);

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				String compact = signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET);
				assertExactlySigned(recorder, set, "{\"alg\":\"" + name + "\",\"typ\":\"JWT\",\"kid\":\"" + KEY_ID + "\"}",
						CLAIMS, compact);

				recorder.forget();
				String withDigest = signer.toCompactSerialization("at+jwt", null, digest, CLAIMS, BUDGET);
				assertExactlySigned(recorder, set, "{\"alg\":\"" + name + "\",\"typ\":\"at+jwt\",\"x5t#S256\":\""
						+ base64Url(digest) + "\"}", CLAIMS, withDigest);

				for (JwtType type : JwtType.values()) {
					JwtSigningHeader header = header(type);
					JwtClaimsSet claims = claims();
					byte[] claimsUtf8 = JsonCodec.toUtf8Bytes(claims.toJsonObject());
					String headerJson = "{\"alg\":\"" + name + "\",\"typ\":\"" + type.getWireValue() + "\",\"kid\":\""
							+ KEY_ID + "\"}";

					recorder.forget();
					String typed = signer.fromHeaderAndClaims(header, claims);
					assertExactlySigned(recorder, set, headerJson, claimsUtf8, typed);

					recorder.forget();
					Assertions.assertEquals(typed, signer.withHeaderAndClaims(header, claims).build());
					assertExactlySigned(recorder, set, headerJson, claimsUtf8, typed);

					recorder.forget();
					Assertions.assertEquals(typed, signer.withHeaderAndClaims(header, claims).remainingBudget(BUDGET)
							.build());
					assertExactlySigned(recorder, set, headerJson, claimsUtf8, typed);
				}

				recorder.forget();
				signer.warmUp(BUDGET);
				List<String> calls = recorder.calls();
				Assertions.assertEquals(4, calls.size(), calls::toString);
				String probeLength = calls.get(1).substring("sign ".length());
				Assertions.assertEquals(List.of(hedged(set), "sign " + probeLength, "initVerify " + name,
						"verify " + probeLength + " " + set.getSignatureLength()), calls);
				Assertions.assertEquals(Set.of("Signature." + name), new HashSet<>(recorder.lookups()));
				assertCleared(recorder, 1);
			}
		}
	}

	// R-SIG-4.4: a signature that fails verification against the checked public key is KEY_PAIR_MISMATCH. A provider
	// that returns no signature or one of the wrong length, throws while signing or verifying, or refuses the private
	// key gives SIGNING_UNAVAILABLE. Every operation fails the same way, without a cause or a suppressed exception;
	// nothing is released, and every signature array that the provider returned is zeroed.
	@Test
	void providerFailuresReleaseNothing() {
		Map<Mode, JwsSigningException.Reason> reasons = new LinkedHashMap<>();
		reasons.put(Mode.OTHER_KEY, JwsSigningException.Reason.KEY_PAIR_MISMATCH);
		reasons.put(Mode.SHORT, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.LONG, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.NULL_SIGNATURE, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.SIGN_EXCEPTION, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.SIGN_RUNTIME_FAILURE, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.VERIFY_EXCEPTION, JwsSigningException.Reason.SIGNING_UNAVAILABLE);
		reasons.put(Mode.REFUSING_KEY, JwsSigningException.Reason.SIGNING_UNAVAILABLE);

		for (Map.Entry<Mode, JwsSigningException.Reason> entry : reasons.entrySet()) {
			Mode mode = entry.getKey();
			// Only these modes return a signature of the right length, which then reaches the provider's verifier.
			boolean verified = mode == Mode.OTHER_KEY || mode == Mode.VERIFY_EXCEPTION;

			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				String name = set.getStandardName();
				JwsSigner signer = seedSigner(set);

				try (Recorder recorder = Recorder.installFirst(mode)) {
					for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet()) {
						String description = mode + ", " + name + ", " + operation.getKey();
						recorder.forget();
						assertFailure(entry.getValue(), operation.getValue(), description);

						List<String> calls = recorder.calls();
						Assertions.assertEquals(hedged(set), calls.get(0), description);
						Assertions.assertEquals(verified, calls.contains("initVerify " + name), description);
						Assertions.assertTrue(calls.stream().skip(1).noneMatch(call -> call.startsWith("initSign")
								|| call.startsWith("setParameter")), description);
						assertCleared(recorder, mode == Mode.OTHER_KEY || mode == Mode.VERIFY_EXCEPTION || mode == Mode.SHORT
								|| mode == Mode.LONG ? 1 : 0);
					}
				}
			}
		}
	}

	// R-SIG and the existing budget contract: an exhausted budget is BUDGET_EXHAUSTED. A zero or negative budget fails
	// before any lookup; a budget of one nanosecond expires before the provider signs; and a signature that arrives
	// after the budget expired is never verified or released, and its array is zeroed.
	@Test
	void anExhaustedBudgetSignsNothing() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsSigner signer = seedSigner(set);

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				for (Duration budget : List.of(Duration.ZERO, Duration.ofNanos(-1), Duration.ofSeconds(-1))) {
					for (Executable operation : budgetOperations(signer, budget)) {
						recorder.forget();
						assertFailure(JwsSigningException.Reason.BUDGET_EXHAUSTED, operation, budget.toString());
						Assertions.assertEquals(List.of(), recorder.lookups());
						Assertions.assertEquals(List.of(), recorder.calls());
					}
				}

				for (Executable operation : budgetOperations(signer, Duration.ofNanos(1))) {
					recorder.forget();
					assertFailure(JwsSigningException.Reason.BUDGET_EXHAUSTED, operation, "one nanosecond");
					Assertions.assertTrue(recorder.calls().stream().noneMatch(call -> call.startsWith("sign")
							|| call.startsWith("initVerify") || call.startsWith("verify")), recorder.calls()::toString);
					assertCleared(recorder, 0);
				}
			}
		}

		JwsSigner signer = seedSigner(MlDsaParameterSet.ML_DSA_87);

		try (Recorder recorder = Recorder.installFirst(Mode.SLOW)) {
			for (Executable operation : budgetOperations(signer, SLOW_BUDGET)) {
				recorder.forget();
				assertFailure(JwsSigningException.Reason.BUDGET_EXHAUSTED, operation, "a late signature");
				List<String> calls = recorder.calls();
				Assertions.assertTrue(calls.stream().noneMatch(call -> call.startsWith("initVerify")), calls::toString);
				// The provider normally signs before the budget expires; whatever it returned was zeroed.
				assertCleared(recorder, (int) calls.stream().filter(call -> call.startsWith("sign ")).count());
			}
		}
	}

	// R-DOS: the largest output of every parameter set stays within the 64 KiB compact limit. With 32 KiB of claims, a
	// 256-character identifier of control characters (6 octets each in JSON), a certificate digest and the longest type,
	// the header stays within its 4 KiB limit, and the compact form is exactly its three encoded parts and two dots.
	// Claims one octet longer are refused before any provider call.
	@Test
	void compactOutputStaysWithinTheLimits() {
		byte[] claims = ("{\"x\":\"" + "a".repeat(32_760) + "\"}").getBytes(StandardCharsets.UTF_8);
		byte[] oversized = ("{\"x\":\"" + "a".repeat(32_761) + "\"}").getBytes(StandardCharsets.UTF_8);
		Assertions.assertEquals(32_768, claims.length);
		String keyId = "\u001f".repeat(256);
		String type = "client-authentication+jwt";
		byte[] digest = new byte[32];
		Arrays.fill(digest, (byte) 0x5a);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsSigner signer = seedSigner(set);
			String header = "{\"alg\":\"" + set.getStandardName() + "\",\"typ\":\"" + type + "\",\"kid\":\""
					+ "\\u001f".repeat(256) + "\",\"x5t#S256\":\"" + base64Url(digest) + "\"}";
			int headerLength = encodedLength(header.getBytes(StandardCharsets.UTF_8).length);

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				String compact = signer.toCompactSerialization(type, keyId, digest, claims, BUDGET);
				Assertions.assertTrue(headerLength <= 4_096, set.getStandardName());
				Assertions.assertEquals(headerLength + 1 + encodedLength(claims.length) + 1
						+ encodedLength(set.getSignatureLength()), compact.length());
				Assertions.assertTrue(compact.length() <= 65_536, set.getStandardName());
				assertExactlySigned(recorder, set, header, claims, compact);

				recorder.forget();
				IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class,
						() -> signer.toCompactSerialization(type, keyId, digest, oversized, BUDGET));
				Assertions.assertEquals("The JWS signing input is invalid.", failure.getMessage());
				Assertions.assertEquals(List.of(), recorder.lookups());
				Assertions.assertEquals(List.of(), recorder.calls());
			}
		}
	}

	// R-RT-7 and D12: on a runtime without ML-DSA, a signer built from Bouncy Castle's keys reports SIGNING_UNAVAILABLE
	// from warmUp and from every signing method, and works once a provider appears (Bouncy Castle's, installed last).
	// On a runtime that provides the set, warmUp passes with the runtime's own keys, and the signer signs with them.
	@Test
	void warmUpReportsWhetherTheRuntimeProvidesTheSet(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			KeyPair pair = keyPair(set, provided);
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm(set));
			byte[] raw = set.rawPublicKey(pair.getPublic().getEncoded());

			if (provided) {
				signer.warmUp(BUDGET);
				assertVerifies(set, raw, signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET));
				continue;
			}

			for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet())
				assertFailure(JwsSigningException.Reason.SIGNING_UNAVAILABLE, operation.getValue(), operation.getKey());

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				signer.warmUp(BUDGET);
				assertVerifies(set, raw, signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET));
			}
		}
	}

	// R-SIG-4.4 and §2.4: the private key's bytes are never read, so a private key of another parameter set is found
	// only when the set's own engine refuses it, which is SIGNING_UNAVAILABLE. The test provider refuses it on every
	// runtime, and so does the runtime's own provider where it provides ML-DSA. Bouncy Castle's keys name their
	// parameter set, so construction refuses theirs earlier, by name.
	@Test
	void aPrivateKeyOfAnotherSetIsUnavailable(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			MlDsaParameterSet other = MlDsaTestKeys.next(set);
			PublicKey publicKey = MlDsaTestKeys.encodedKey(set, raw(set));
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(new SeedKey(other, seed(other)), publicKey, algorithm(set));

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet()) {
					recorder.forget();
					assertFailure(JwsSigningException.Reason.SIGNING_UNAVAILABLE, operation.getValue(), operation.getKey());
					Assertions.assertEquals(List.of(hedged(set)), recorder.calls());
				}
			}

			PrivateKey bouncyCastle = KeyPairGenerator.getInstance(other.getStandardName(), BOUNCY_CASTLE)
					.generateKeyPair().getPrivate();
			Assertions.assertEquals(other.getStandardName(), bouncyCastle.getAlgorithm());
			assertInvalid(() -> JwsSigner.fromMlDsaKeyPair(bouncyCastle, publicKey, algorithm(set)));

			if (provided) {
				KeyPair own = keyPair(set, true);
				PrivateKey foreign = keyPair(other, true).getPrivate();
				JwsSigner runtime = JwsSigner.fromMlDsaKeyPair(foreign, own.getPublic(), algorithm(set));

				for (Map.Entry<String, Executable> operation : failingOperations(runtime).entrySet())
					assertFailure(JwsSigningException.Reason.SIGNING_UNAVAILABLE, operation.getValue(), operation.getKey());
			}
		}
	}

	// R-SIG-4.4: two key pairs of the same parameter set mixed up are found by the verification before release. Every
	// operation is KEY_PAIR_MISMATCH and releases nothing, with the runtime's own keys where it provides ML-DSA and
	// Bouncy Castle's keys and provider elsewhere.
	@Test
	void aSameSetPairMismatchIsKeyPairMismatchAndReleasesNothing(@NonNull TestReporter reporter) throws Throwable {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				PrivateKey privateKey = keyPair(set, provided).getPrivate();
				PublicKey otherPublicKey = keyPair(set, provided).getPublic();
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(privateKey, otherPublicKey, algorithm(set));

				for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet())
					assertFailure(JwsSigningException.Reason.KEY_PAIR_MISMATCH, operation.getValue(), operation.getKey());
			}
		});
	}

	// RFC 9881 Appendix C.4, the second example: an expanded private key whose tr does not match the C.2 public key.
	// Its signatures fail under that key, so the verification before release finds it: every operation, repeated, is
	// KEY_PAIR_MISMATCH. The key is decoded by the runtime's own key factory where it provides ML-DSA and accepts it,
	// and otherwise built from its parts for Bouncy Castle's provider, whose key factory refuses this key.
	@Test
	void anInconsistentPrivateKeyWhoseSignaturesFailIsAPairMismatch(@NonNull TestReporter reporter)
			throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);
		PrivateKey privateKey = inconsistentKey(RfcMlDsaInconsistentKeys.ML_DSA_44_TR_MISMATCH, provided,
				"rfc9881-c4-2-decoder", reporter);
		JwsSigner signer = JwsSigner.fromMlDsaKeyPair(privateKey, rfcPublicKey(), JwsAlgorithm.ML_DSA_44);

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (int round = 0; round < 3; ++round)
				for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet())
					assertFailure(JwsSigningException.Reason.KEY_PAIR_MISMATCH, operation.getValue(), operation.getKey());
		}
	}

	// RFC 9881 Appendix C.4, the third example, the documented limit: its t0 does not match its s1 and s2, but its
	// signatures still verify under the C.2 public key, so the verification before release cannot detect it, and the
	// signer releases them. The key comes from the runtime's own key factory where it provides ML-DSA and accepts it,
	// and is otherwise built from its parts for Bouncy Castle's provider; the released token verifies independently and
	// through a validator holding the C.2 key.
	@Test
	void selfVerificationCannotDetectAnInconsistencyThatLeavesSignaturesValid(@NonNull TestReporter reporter)
			throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);
		PrivateKey privateKey = inconsistentKey(RfcMlDsaInconsistentKeys.ML_DSA_44_T0_MISMATCH, provided,
				"rfc9881-c4-3-decoder", reporter);
		PublicKey publicKey = rfcPublicKey();
		byte[] raw = MlDsaParameterSet.ML_DSA_44.rawPublicKey(publicKey.getEncoded());
		JwsSigner signer = JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, JwsAlgorithm.ML_DSA_44);

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			signer.warmUp(BUDGET);
			String compact = signer.fromHeaderAndClaims(header(JwtType.JWT), claims());
			assertVerifies(MlDsaParameterSet.ML_DSA_44, raw, compact);
			assertValidated(MlDsaParameterSet.ML_DSA_44, raw, JwtType.JWT, compact);
		}
	}

	// RFC 9964 sections 3 and 4: for each parameter set and token type, a signed JWT carries the set's exact alg, the
	// type and the key ID in that order, and a signature of the set's exact length. It verifies independently with
	// Bouncy Castle's lightweight API under the public key that the projection encodes, which is the supplied key's
	// encoding, and a JwtValidator allowing that set and type accepts it with an AKP key for the same public key.
	@Test
	void signedTokensVerifyIndependentlyAndThroughJwtValidator(@NonNull TestReporter reporter) throws Throwable {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				KeyPair pair = keyPair(set, provided);
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm(set));
				Assertions.assertArrayEquals(pair.getPublic().getEncoded(), signer.getPublicKey().getEncoded());
				byte[] raw = set.rawPublicKey(signer.getPublicKey().getEncoded());

				for (JwtType type : JwtType.values()) {
					String compact = signer.fromHeaderAndClaims(header(type), claims());
					Assertions.assertEquals("{\"alg\":\"" + set.getStandardName() + "\",\"typ\":\"" + type.getWireValue()
							+ "\",\"kid\":\"" + KEY_ID + "\"}", headerText(compact));
					assertVerifies(set, raw, compact);
					assertValidated(set, raw, type, compact);
				}
			}
		});
	}

	// R-SIG-4 step 2, revised: the signer passes its own SecureRandom to whichever provider signs
	// (everyOperationPassesTheSignersOwnSecureRandom checks that with a test provider), so signing is hedged wherever
	// the provider uses it. This test checks the two providers it can reach. Where the runtime provides ML-DSA, the
	// runtime's own provider signs; elsewhere Bouncy Castle's JCA provider, installed last, is the only ML-DSA provider,
	// and it signs deterministically when it is given no SecureRandom. On each, signing the same header and claims twice
	// gives two different signatures, and both verify. The exact-byte method, the typed method and the builder are each
	// checked for every parameter set. Other providers are not covered.
	@Test
	void twoSignaturesOfTheSameInputDifferOnTheRuntimeOrBouncyCastle(@NonNull TestReporter reporter) throws Throwable {
		boolean provided = MlDsaRuntime.publish(reporter);
		reporter.publishEntry("ml-dsa-signing-provider", provided ? "runtime" : "bouncy-castle");

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				String name = set.getStandardName();
				List<String> providers = Arrays.stream(requireNonNull(Security.getProviders("Signature." + name), name))
						.map(Provider::getName).toList();

				if (provided)
					Assertions.assertTrue(!providers.get(0).equals(BouncyCastleProvider.PROVIDER_NAME)
							&& !providers.get(0).startsWith(MlDsaRuntime.TEST_PROVIDER_PREFIX), providers::toString);
				else
					Assertions.assertEquals(List.of(BouncyCastleProvider.PROVIDER_NAME), providers, name);

				KeyPair pair = keyPair(set, provided);
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm(set));
				byte[] raw = set.rawPublicKey(pair.getPublic().getEncoded());
				JwtSigningHeader header = header(JwtType.JWT);
				JwtClaimsSet claims = claims();
				Map<String, ThrowingSupplier<String>> operations = new LinkedHashMap<>();
				operations.put("toCompactSerialization",
						() -> signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET));
				operations.put("fromHeaderAndClaims", () -> signer.fromHeaderAndClaims(header, claims));
				operations.put("withHeaderAndClaims",
						() -> signer.withHeaderAndClaims(header, claims).remainingBudget(BUDGET).build());

				for (Map.Entry<String, ThrowingSupplier<String>> operation : operations.entrySet()) {
					String description = name + ", " + operation.getKey();
					String first = operation.getValue().get();
					String second = operation.getValue().get();

					assertVerifies(set, raw, first);
					assertVerifies(set, raw, second);
					Assertions.assertEquals(first.substring(0, first.lastIndexOf('.')),
							second.substring(0, second.lastIndexOf('.')), description);
					Assertions.assertNotEquals(parts(first)[2], parts(second)[2], description);
				}
			}
		});
	}

	// Plan R6 and D12, with R-SIG-4 step 2 revised: every operation initializes the set's engine with a SecureRandom,
	// never without one. It is the signer's own: the platform default SecureRandom, created at the signer's first
	// operation and never at construction, then passed to every later operation. Another signer creates its own. The
	// test SecureRandom provider supplies the platform default here, so each SecureRandom the engine receives must come
	// from it, and it counts each one it creates.
	@Test
	void everyOperationPassesTheSignersOwnSecureRandom() throws Throwable {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT);
					 RandomSource source = RandomSource.installFirst(Randomness.WORKING)) {
				JwsSigner signer = seedSigner(set);
				JwsSigner other = seedSigner(set);
				Assertions.assertEquals(0, source.created(), name);
				@Nullable SecureRandom first = null;

				for (Map.Entry<String, Executable> operation : signingOperations(signer).entrySet()) {
					String description = name + ", " + operation.getKey();
					recorder.forget();
					operation.getValue().execute();

					Assertions.assertEquals(hedged(set), recorder.calls().get(0), description);
					Assertions.assertEquals(1, recorder.randoms().size(), description);
					SecureRandom random = recorder.randoms().get(0);
					Assertions.assertSame(source.provider(), random.getProvider(), description);
					Assertions.assertSame(first == null ? random : first, random, description);
					Assertions.assertEquals(1, source.created(), description);
					first = random;
				}

				recorder.forget();
				other.warmUp(BUDGET);
				Assertions.assertEquals(hedged(set), recorder.calls().get(0), name);
				Assertions.assertEquals(2, source.created(), name);
				SecureRandom another = recorder.randoms().get(0);
				Assertions.assertSame(source.provider(), another.getProvider(), name);
				Assertions.assertNotSame(first, another, name);
				Assertions.assertEquals(0, source.draws(), name);
			}
		}
	}

	// A SecureRandom that cannot be created is SIGNING_UNAVAILABLE from every operation, without a cause or a
	// suppressed exception, before the engine is initialized, so nothing is signed or released. No source is kept:
	// each operation tries again, and once the platform can create one, the next operation does and signs.
	@Test
	void aSourceThatCannotBeCreatedIsUnavailableAndNotKept() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();
			JwsSigner signer = seedSigner(set);

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				try (RandomSource source = RandomSource.installFirst(Randomness.UNCREATABLE)) {
					int attempt = 0;

					for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet()) {
						String description = name + ", " + operation.getKey();
						recorder.forget();
						assertFailure(JwsSigningException.Reason.SIGNING_UNAVAILABLE, operation.getValue(), description);

						Assertions.assertEquals(Set.of("Signature." + name), new HashSet<>(recorder.lookups()), description);
						Assertions.assertEquals(List.of(), recorder.calls(), description);
						Assertions.assertEquals(++attempt, source.attempts(), description);
						Assertions.assertEquals(0, source.created(), description);
					}
				}

				recorder.forget();
				String compact = signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET);
				assertExactlySigned(recorder, set, "{\"alg\":\"" + name + "\",\"typ\":\"JWT\",\"kid\":\"" + KEY_ID + "\"}",
						CLAIMS, compact);
				Assertions.assertNotNull(recorder.randoms().get(0).getProvider(), name);
				Assertions.assertNotEquals(RANDOM_PROVIDER, recorder.randoms().get(0).getProvider().getName(), name);
			}
		}
	}

	// The provider that signs draws each signature's randomness from the signer's own SecureRandom. When that source
	// fails to supply randomness, every operation is SIGNING_UNAVAILABLE without a cause or a suppressed exception, and
	// nothing is released. Only the SecureRandom created through the entropy seam fails; a provider drawing from any
	// other SecureRandom would sign. This runs on the runtime's own provider where it provides ML-DSA, and on Bouncy
	// Castle's, installed last, elsewhere; the keys are generated before the test provider is installed.
	@Test
	void theSigningProviderDrawsFromTheSignersOwnSource(@NonNull TestReporter reporter) throws Throwable {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				KeyPair pair = keyPair(set, provided);
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm(set));

				try (RandomSource source = RandomSource.installFirst(Randomness.FAILING)) {
					for (Map.Entry<String, Executable> operation : failingOperations(signer).entrySet()) {
						String description = set.getStandardName() + ", " + operation.getKey();
						int draws = source.draws();
						assertFailure(JwsSigningException.Reason.SIGNING_UNAVAILABLE, operation.getValue(), description);
						Assertions.assertTrue(source.draws() > draws, description);
					}

					Assertions.assertEquals(1, source.created(), set.getStandardName());
				}
			}
		});
	}

	// Plan R6: one signer serves concurrent requests. It creates its randomness source once, at its first operation,
	// under a lock that every operation releases. Two threads that start signing with one signer at the same moment
	// both finish; then this thread signs, and then one more thread. Each signature verifies, and the engine receives
	// the same SecureRandom in all four. A thread that waits for a lock held by a thread that has already finished
	// signing could never continue, so onThreads reports that at once instead of waiting for a timeout.
	@Test
	void oneSignerSignsFromSeveralThreads() throws Throwable {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();

			try (Recorder recorder = Recorder.installFirst(Mode.EXACT)) {
				JwsSigner signer = seedSigner(set);
				ThrowingSupplier<String> sign = () -> signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET);
				List<String> compacts = new ArrayList<>(onThreads(List.of(sign, sign)));
				compacts.add(sign.get());
				compacts.addAll(onThreads(List.of(sign)));

				Assertions.assertEquals(4, compacts.size(), name);
				for (String compact : compacts)
					assertVerifies(set, raw(set), compact);

				List<SecureRandom> randoms = recorder.randoms();
				Assertions.assertEquals(4, randoms.size(), name);
				for (SecureRandom random : randoms)
					Assertions.assertSame(randoms.get(0), random, name);
			}
		}
	}

	// Bouncy Castle's keys report their parameter set's name and are accepted. With Bouncy Castle's JCA provider
	// installed last they sign on every runtime: through the runtime's own provider where it provides ML-DSA and can
	// use them, and through Bouncy Castle's otherwise.
	@Test
	void bouncyCastleKeysSignOnEveryRuntime(@NonNull TestReporter reporter) throws GeneralSecurityException {
		MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			KeyPair pair = KeyPairGenerator.getInstance(set.getStandardName(), BOUNCY_CASTLE).generateKeyPair();
			Assertions.assertEquals(set.getStandardName(), pair.getPrivate().getAlgorithm());
			Assertions.assertEquals(set.getStandardName(), pair.getPublic().getAlgorithm());
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm(set));
			byte[] raw = set.rawPublicKey(pair.getPublic().getEncoded());

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				signer.warmUp(BUDGET);
				assertVerifies(set, raw, signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, BUDGET));
			}
		}
	}

	// §2.5 getPublicKey: the projection reports ML-DSA, whatever name the supplied key reported, and X.509. It returns
	// a new copy of the checked encoding on each call, which the caller cannot use to change it, is the same object on
	// every call, renders without key material, and serializes to a key with the same values.
	@Test
	void theProjectionIsAnImmutableCopyOfTheCheckedEncoding() throws IOException, ClassNotFoundException {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] encoded = set.encode(raw(set));
			JwsSigner signer = JwsSigner.fromMlDsaKeyPair(new GuardedKey(set.getStandardName()),
					MlDsaTestKeys.foreignKey(set.getStandardName(), X509, encoded), algorithm(set));
			PublicKey projection = signer.getPublicKey();

			Assertions.assertSame(projection, signer.getPublicKey());
			Assertions.assertEquals(FAMILY, projection.getAlgorithm());
			Assertions.assertEquals(X509, projection.getFormat());
			byte[] first = projection.getEncoded();
			Assertions.assertArrayEquals(encoded, first);
			Assertions.assertNotSame(first, projection.getEncoded());
			Arrays.fill(first, (byte) 0);
			Assertions.assertArrayEquals(encoded, projection.getEncoded());
			Assertions.assertEquals("MlDsaPublicKey{material=<redacted>}", projection.toString());
			Assertions.assertEquals("JwsSigner{key=<redacted>}", signer.toString());

			PublicKey copy = Assertions.assertInstanceOf(PublicKey.class, deserialize(serialize(projection)));
			Assertions.assertNotSame(projection, copy);
			Assertions.assertEquals(FAMILY, copy.getAlgorithm());
			Assertions.assertEquals(X509, copy.getFormat());
			Assertions.assertArrayEquals(encoded, copy.getEncoded());
			Assertions.assertEquals(projection.toString(), copy.toString());
		}
	}

	/**
	 * Asserts that {@code compact} is exactly the JWS of {@code header} and {@code claims} with the deterministic
	 * signature of its signing input under the set's test key; that one signing, initialized with a SecureRandom, and
	 * one verification on the set's own engine produced it, after lookups of that engine alone; and that the provider's
	 * signature array was zeroed.
	 */
	private static void assertExactlySigned(@NonNull Recorder recorder,
																					@NonNull MlDsaParameterSet set,
																					@NonNull String header,
																					byte @NonNull [] claims,
																					@NonNull String compact) {
		String name = set.getStandardName();
		String input = base64Url(header.getBytes(StandardCharsets.UTF_8)) + "." + base64Url(claims);
		byte[] signature = MlDsaTestKeys.sign(set, seed(set), input.getBytes(StandardCharsets.US_ASCII));

		Assertions.assertEquals(input + "." + base64Url(signature), compact, name);
		Assertions.assertEquals(List.of(hedged(set), "sign " + input.length(), "initVerify " + name,
				"verify " + input.length() + " " + set.getSignatureLength()), recorder.calls());
		Assertions.assertEquals(Set.of("Signature." + name), new HashSet<>(recorder.lookups()));
		assertCleared(recorder, 1);
	}

	/**
	 * Asserts that the provider returned {@code count} signature arrays and that each is now all zero.
	 */
	private static void assertCleared(@NonNull Recorder recorder,
																		int count) {
		List<byte[]> signatures = recorder.signatures();
		Assertions.assertEquals(count, signatures.size());

		for (byte[] signature : signatures)
			for (byte value : signature)
				Assertions.assertEquals(0, value, "a signature array the provider returned was not zeroed");
	}

	/**
	 * Asserts that {@code compact} has the set's exact signature length and that the signature verifies under
	 * {@code raw} with Bouncy Castle's lightweight API, independently of the JCA.
	 */
	private static void assertVerifies(@NonNull MlDsaParameterSet set,
																		 byte @NonNull [] raw,
																		 @NonNull String compact) {
		String[] parts = parts(compact);
		byte[] signature = Base64.getUrlDecoder().decode(parts[2]);

		Assertions.assertEquals(set.getSignatureLength(), signature.length);
		Assertions.assertTrue(MlDsaTestKeys.verify(set, raw, (parts[0] + "." + parts[1]).getBytes(
				StandardCharsets.US_ASCII), signature), set.getStandardName());
	}

	/**
	 * Asserts that a validator allowing only the set and {@code type}, over an {@code AKP} key for {@code raw} with the
	 * signer's key ID, accepts {@code compact} with its algorithm and claims.
	 */
	private static void assertValidated(@NonNull MlDsaParameterSet set,
																			byte @NonNull [] raw,
																			@NonNull JwtType type,
																			@NonNull String compact) {
		JwtValidator validator = JwtFixtures.validator(JwtFixtures.source(TestJwk.withMlDsaPublicKey(set, raw).kid(KEY_ID)
				.toJson())).allowedAlgorithms(Set.of(algorithm(set))).allowedTypes(Set.of(type.getWireValue()))
				.typeRequired(true).build();
		Jwt jwt = JwtFixtures.assertAccepted(validator, compact);

		Assertions.assertEquals(algorithm(set), jwt.getAlgorithm());
		Assertions.assertEquals(Optional.of("subject-1"), jwt.getClaims().getSubject());
		Assertions.assertEquals(Optional.of(JwtFixtures.NOW.plusSeconds(300)), jwt.getClaims().getExpiresAt());
	}

	/**
	 * Asserts that {@code operation} fails with {@code reason}, without a cause or a suppressed exception.
	 */
	private static void assertFailure(JwsSigningException.@NonNull Reason reason,
																		@NonNull Executable operation,
																		@NonNull String description) {
		JwsSigningException failure = Assertions.assertThrows(JwsSigningException.class, operation, description);

		Assertions.assertEquals(reason, failure.getReason(), description);
		Assertions.assertNull(failure.getCause(), description);
		Assertions.assertEquals(0, failure.getSuppressed().length, description);
	}

	private static void assertInvalid(@NonNull ThrowingSupplier<?> construction) {
		assertRefused(INVALID, construction);
	}

	private static void assertRefused(@NonNull String message,
																		@NonNull ThrowingSupplier<?> construction) {
		IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class, construction::get);

		Assertions.assertEquals(message, failure.getMessage());
		Assertions.assertNull(failure.getCause());
		Assertions.assertEquals(0, failure.getSuppressed().length);
	}

	/**
	 * The four signing operations, each expected to fail: the exact-byte method, the typed method, the typed builder
	 * with an explicit budget, and the noncredential probe. A released credential fails the test.
	 */
	private static @NonNull Map<@NonNull String, @NonNull Executable> failingOperations(@NonNull JwsSigner signer) {
		Map<String, Executable> operations = new LinkedHashMap<>();
		operations.put("toCompactSerialization", () -> released(signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS,
				BUDGET)));
		operations.put("fromHeaderAndClaims", () -> released(signer.fromHeaderAndClaims(header(JwtType.JWT), claims())));
		operations.put("withHeaderAndClaims", () -> released(signer.withHeaderAndClaims(header(JwtType.ACCESS_TOKEN),
				claims()).remainingBudget(BUDGET).build()));
		operations.put("warmUp", () -> signer.warmUp(BUDGET));
		return operations;
	}

	/**
	 * The three operations that take a budget: the exact-byte method, the typed builder and the probe, each expected to
	 * fail.
	 */
	private static @NonNull List<@NonNull Executable> budgetOperations(@NonNull JwsSigner signer,
																																			@NonNull Duration budget) {
		return List.of(
				() -> released(signer.toCompactSerialization("JWT", KEY_ID, null, CLAIMS, budget)),
				() -> released(signer.withHeaderAndClaims(header(JwtType.JWT), claims()).remainingBudget(budget).build()),
				() -> signer.warmUp(budget));
	}

	private static void released(@NonNull String compact) {
		throw new AssertionError("A credential of " + compact.length() + " characters was released.");
	}

	/**
	 * The four signing operations, each expected to succeed: the exact-byte method, the typed method, the typed builder
	 * with an explicit budget, and the noncredential probe. Each released credential must be a compact JWS.
	 */
	private static @NonNull Map<@NonNull String, @NonNull Executable> signingOperations(@NonNull JwsSigner signer) {
		Map<String, Executable> operations = new LinkedHashMap<>();
		operations.put("toCompactSerialization", () -> assertCompact(signer.toCompactSerialization("JWT", KEY_ID, null,
				CLAIMS, BUDGET)));
		operations.put("fromHeaderAndClaims", () -> assertCompact(signer.fromHeaderAndClaims(header(JwtType.JWT),
				claims())));
		operations.put("withHeaderAndClaims", () -> assertCompact(signer.withHeaderAndClaims(header(
				JwtType.ACCESS_TOKEN), claims()).remainingBudget(BUDGET).build()));
		operations.put("warmUp", () -> signer.warmUp(BUDGET));
		return operations;
	}

	/**
	 * Runs each task on its own daemon thread, all started together, and returns their results in order, or throws the
	 * first failure. A task thread that waits for a lock held by this thread, or by a task thread that has already
	 * finished, can never continue; that fails at once, while the thread is still waiting, rather than at a timeout.
	 */
	private static @NonNull List<@NonNull String> onThreads(
			@NonNull List<@NonNull ThrowingSupplier<@NonNull String>> tasks) throws Throwable {
		int count = tasks.size();
		CyclicBarrier start = new CyclicBarrier(count);
		@Nullable String[] results = new String[count];
		@Nullable Throwable[] failures = new Throwable[count];
		List<Thread> threads = new ArrayList<>();

		for (int index = 0; index < count; ++index) {
			int task = index;
			Thread thread = new Thread(() -> {
				try {
					start.await();
					results[task] = tasks.get(task).get();
				} catch (Throwable failure) {
					failures[task] = failure;
				}
			}, "ml-dsa-signer-" + index);
			thread.setDaemon(true);
			threads.add(thread);
		}

		threads.forEach(Thread::start);
		ThreadMXBean management = ManagementFactory.getThreadMXBean();
		long deadline = System.nanoTime() + Duration.ofMinutes(1).toNanos();

		while (threads.stream().anyMatch(Thread::isAlive)) {
			// This thread signs nothing while it waits here, so a lock that it or a finished task thread holds was left
			// behind by an operation that has returned.
			Set<Long> finished = new HashSet<>(Set.of(Thread.currentThread().getId()));
			for (Thread thread : threads)
				if (!thread.isAlive())
					finished.add(thread.getId());

			for (Thread thread : threads) {
				@Nullable ThreadInfo info = management.getThreadInfo(thread.getId());
				if (info != null && finished.contains(info.getLockOwnerId()))
					Assertions.fail(thread.getName() + " waits for " + info.getLockName() + ", which "
							+ info.getLockOwnerName() + " still holds after it finished signing");
			}

			Assertions.assertTrue(System.nanoTime() - deadline < 0, "the signing threads did not finish");
			Thread.sleep(1);
		}

		List<String> released = new ArrayList<>();
		for (int index = 0; index < count; ++index) {
			threads.get(index).join();
			@Nullable Throwable failure = failures[index];
			if (failure != null)
				throw failure;
			released.add(requireNonNull(results[index]));
		}
		return released;
	}

	private static void assertCompact(@NonNull String compact) {
		Assertions.assertEquals(3, parts(compact).length);
	}

	/**
	 * The test provider's record of an engine initialized for signing with {@code set} and a SecureRandom.
	 */
	private static @NonNull String hedged(@NonNull MlDsaParameterSet set) {
		return "initSign " + set.getStandardName() + " with a SecureRandom";
	}

	/**
	 * Runs {@code scenario} with ML-DSA available: the runtime's own where {@code provided}, otherwise Bouncy Castle's,
	 * installed last for the scenario.
	 */
	private static void withMlDsa(boolean provided,
																@NonNull Executable scenario) throws Throwable {
		if (provided) {
			scenario.execute();
			return;
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			scenario.execute();
		}
	}

	/**
	 * A key pair from the runtime's own generator where it provides ML-DSA, and from Bouncy Castle's otherwise.
	 */
	private static @NonNull KeyPair keyPair(@NonNull MlDsaParameterSet set,
																					boolean provided) throws GeneralSecurityException {
		return provided ? KeyPairGenerator.getInstance(set.getStandardName()).generateKeyPair()
				: KeyPairGenerator.getInstance(set.getStandardName(), BOUNCY_CASTLE).generateKeyPair();
	}

	/**
	 * Decodes an RFC 9881 Appendix C.4 private key with the runtime's own key factory where it provides ML-DSA-44 and
	 * accepts the key, and otherwise builds it for Bouncy Castle's provider, and publishes which one it was.
	 */
	private static @NonNull PrivateKey inconsistentKey(@NonNull String base64,
																										 boolean provided,
																										 @NonNull String entry,
																										 @NonNull TestReporter reporter) throws GeneralSecurityException {
		byte[] encoded = Base64.getDecoder().decode(base64);

		if (provided) {
			try {
				PrivateKey key = KeyFactory.getInstance(MlDsaParameterSet.ML_DSA_44.getStandardName()).generatePrivate(
						new PKCS8EncodedKeySpec(encoded));
				reporter.publishEntry(entry, "runtime");
				return key;
			} catch (InvalidKeySpecException refused) {
				reporter.publishEntry(entry, "bouncy-castle (the runtime refused the key)");
			}
		} else {
			reporter.publishEntry(entry, "bouncy-castle");
		}

		return bouncyCastleKey(encoded);
	}

	/**
	 * Returns the ML-DSA-44 private key of {@code encoded}, whose last 2,560 bytes are the expanded private key (rho,
	 * K, tr, s1, s2 and t0), as a key of Bouncy Castle's provider. It is built from those parts, because Bouncy
	 * Castle's key factory refuses an expanded key whose {@code tr} does not match. Its public half, which signing does
	 * not use, is that of the Appendix C.2 public key.
	 */
	private static @NonNull PrivateKey bouncyCastleKey(byte @NonNull [] encoded) {
		ByteBuffer expanded = ByteBuffer.wrap(encoded, encoded.length - 2_560, 2_560);
		byte[] publicKey = MlDsaParameterSet.ML_DSA_44.rawPublicKey(rfcPublicKey().getEncoded());
		return new BCMLDSAPrivateKey(new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, next(expanded, 32),
				next(expanded, 32), next(expanded, 64), next(expanded, 384), next(expanded, 384), next(expanded, 1_664),
				Arrays.copyOfRange(publicKey, 32, publicKey.length)));
	}

	private static byte @NonNull [] next(@NonNull ByteBuffer source,
																		 int length) {
		byte[] part = new byte[length];
		source.get(part);
		return part;
	}

	/**
	 * The ML-DSA-44 public key of RFC 9881 Appendix C.2, as a foreign key.
	 */
	private static @NonNull PublicKey rfcPublicKey() {
		return MlDsaTestKeys.foreignKey(FAMILY, X509, Base64.getDecoder().decode(RfcMlDsaCertificates.ML_DSA_44_PUBLIC_KEY));
	}

	/**
	 * A signer over this class's test key for {@code set}, whose private key only the test provider can use.
	 */
	private static @NonNull JwsSigner seedSigner(@NonNull MlDsaParameterSet set) {
		return JwsSigner.fromMlDsaKeyPair(new SeedKey(set, seed(set)), MlDsaTestKeys.encodedKey(set, raw(set)),
				algorithm(set));
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	/**
	 * The seed of this class's test key for {@code set}.
	 */
	private static byte @NonNull [] seed(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.seed(0x70 + MlDsaTestKeys.number(set));
	}

	/**
	 * The raw public key of this class's test key for {@code set}.
	 */
	private static byte @NonNull [] raw(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.publicKey(set, seed(set));
	}

	private static @NonNull JwtSigningHeader header(@NonNull JwtType type) {
		return JwtSigningHeader.withType(type).keyId(KEY_ID).build();
	}

	/**
	 * Claims that {@link JwtFixtures#validator(JwksSource)} accepts.
	 */
	private static @NonNull JwtClaimsSet claims() {
		return JwtClaimsSet.builder().issuer(JwtFixtures.ISSUER).subject("subject-1").audiences(List.of(
				JwtFixtures.AUDIENCE)).issuedAt(JwtFixtures.NOW).expiresAt(JwtFixtures.NOW.plusSeconds(300)).build();
	}

	private static @NonNull String @NonNull [] parts(@NonNull String compact) {
		String[] parts = compact.split("\\.", -1);
		Assertions.assertEquals(3, parts.length);
		return parts;
	}

	private static @NonNull String headerText(@NonNull String compact) {
		return new String(Base64.getUrlDecoder().decode(parts(compact)[0]), StandardCharsets.UTF_8);
	}

	private static @NonNull String base64Url(byte @NonNull [] value) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
	}

	/**
	 * The length of {@code octets} octets in unpadded base64url.
	 */
	private static int encodedLength(int octets) {
		return (4 * octets + 2) / 3;
	}

	/**
	 * The ML-DSA OID's last arc for {@code set}: 17, 18 or 19.
	 */
	private static int arc(@NonNull MlDsaParameterSet set) {
		return 0x11 + MlDsaTestKeys.number(set);
	}

	/**
	 * A SubjectPublicKeyInfo with the OID 2.16.840.1.101.3.4.3.{@code arc}, optionally NULL parameters, and a BIT STRING
	 * with {@code unusedBits} unused bits around {@code raw}, in DER.
	 */
	private static byte @NonNull [] spki(int arc,
																			 boolean nullParameters,
																			 int unusedBits,
																			 byte @NonNull [] raw) {
		byte[] oid = {0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) arc};
		byte[] algorithm = tlv(0x30, nullParameters ? concat(oid, new byte[] {0x05, 0x00}) : oid);
		byte[] bits = concat(new byte[] {(byte) unusedBits}, raw);
		return tlv(0x30, concat(algorithm, tlv(0x03, bits)));
	}

	private static byte @NonNull [] tlv(int tag,
																			byte @NonNull [] content) {
		int length = content.length;
		byte[] header = length < 0x80 ? new byte[] {(byte) tag, (byte) length}
				: length < 0x100 ? new byte[] {(byte) tag, (byte) 0x81, (byte) length}
				: new byte[] {(byte) tag, (byte) 0x82, (byte) (length >>> 8), (byte) length};
		return concat(header, content);
	}

	private static byte @NonNull [] concat(byte @NonNull [] first,
																				 byte @NonNull [] second) {
		byte[] joined = Arrays.copyOf(first, first.length + second.length);
		System.arraycopy(second, 0, joined, first.length, second.length);
		return joined;
	}

	private static byte @NonNull [] serialize(@NonNull Object value) throws IOException {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();

		try (ObjectOutputStream output = new ObjectOutputStream(bytes)) {
			output.writeObject(value);
		}

		return bytes.toByteArray();
	}

	private static @NonNull Object deserialize(byte @NonNull [] bytes) throws IOException, ClassNotFoundException {
		try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
			return requireNonNull(input.readObject());
		}
	}

	/**
	 * What the test provider's engines do.
	 */
	private enum Mode {
		/**
		 * Signs with the private key's own seed.
		 */
		EXACT,
		/**
		 * Signs with another key of the same parameter set.
		 */
		OTHER_KEY,
		/**
		 * Returns the signature without its last octet.
		 */
		SHORT,
		/**
		 * Returns the signature with one more octet.
		 */
		LONG,
		/**
		 * Returns {@code null} instead of a signature.
		 */
		NULL_SIGNATURE,
		/**
		 * Throws {@link SignatureException} while signing.
		 */
		SIGN_EXCEPTION,
		/**
		 * Throws {@link IllegalStateException} while signing.
		 */
		SIGN_RUNTIME_FAILURE,
		/**
		 * Throws {@link SignatureException} while verifying.
		 */
		VERIFY_EXCEPTION,
		/**
		 * Refuses every private key.
		 */
		REFUSING_KEY,
		/**
		 * Waits {@value #SLOW_SIGNING_MILLIS} milliseconds, then signs with the private key's own seed.
		 */
		SLOW
	}

	/**
	 * Installs the test provider first and records, on the installing thread, every service lookup it answers; records
	 * every engine call; and keeps every signature array its engines return, so tests can check that the signer zeroes
	 * them, and every SecureRandom its engines are initialized with. Closing it removes the provider.
	 */
	private static final class Recorder implements AutoCloseable {
		private final @NonNull Thread owner = Thread.currentThread();
		private final @NonNull Mode mode;
		private final @NonNull List<@NonNull String> lookups = new ArrayList<>();
		private final @NonNull List<@NonNull String> calls = new ArrayList<>();
		private final @NonNull List<byte @NonNull []> signatures = new ArrayList<>();
		private final @NonNull List<@NonNull SecureRandom> randoms = new ArrayList<>();

		private Recorder(@NonNull Mode mode) {
			this.mode = mode;
		}

		private static @NonNull Recorder installFirst(@NonNull Mode mode) {
			Assertions.assertNull(Security.getProvider(SIGNING_PROVIDER), "the test provider is already installed");
			Recorder recorder = new Recorder(mode);
			Assertions.assertEquals(1, Security.insertProviderAt(new SigningProvider(recorder), 1));
			return recorder;
		}

		@Override
		public void close() {
			Security.removeProvider(SIGNING_PROVIDER);
		}

		private synchronized void lookedUp(@NonNull String type,
																			 @NonNull String algorithm) {
			if (Thread.currentThread().equals(this.owner))
				this.lookups.add(type + "." + algorithm);
		}

		private synchronized void called(@NonNull String call) {
			this.calls.add(call);
		}

		private synchronized void returned(byte @NonNull [] signature) {
			this.signatures.add(signature);
		}

		private synchronized void received(@NonNull SecureRandom random) {
			this.randoms.add(random);
		}

		private synchronized @NonNull List<@NonNull String> lookups() {
			return List.copyOf(this.lookups);
		}

		private synchronized @NonNull List<@NonNull String> calls() {
			return List.copyOf(this.calls);
		}

		private synchronized @NonNull List<byte @NonNull []> signatures() {
			return List.copyOf(this.signatures);
		}

		private synchronized @NonNull List<@NonNull SecureRandom> randoms() {
			return List.copyOf(this.randoms);
		}

		private synchronized void forget() {
			this.lookups.clear();
			this.calls.clear();
			this.signatures.clear();
			this.randoms.clear();
		}
	}

	/**
	 * A test-only JCA provider whose {@code Signature} services, one for each parameter set's standard name, sign with
	 * Bouncy Castle's deterministic lightweight signer as the recorder's {@link Mode} says. Its name starts with
	 * {@link MlDsaRuntime#TEST_PROVIDER_PREFIX}, so it never counts as the runtime's own ML-DSA.
	 */
	@SuppressWarnings("serial")
	private static final class SigningProvider extends Provider {
		private final @NonNull Recorder recorder;

		private SigningProvider(@NonNull Recorder recorder) {
			super(SIGNING_PROVIDER, "1", "Revetsec test ML-DSA signing provider (TEST ONLY)");
			this.recorder = recorder;

			for (MlDsaParameterSet set : MlDsaParameterSet.values())
				putService(new EngineService(this, recorder, set));
		}

		@Override
		public @Nullable Service getService(@NonNull String type,
																				@NonNull String algorithm) {
			this.recorder.lookedUp(type, algorithm);
			return super.getService(type, algorithm);
		}
	}

	/**
	 * The {@code Signature} service of one parameter set, whose instances carry the recorder.
	 */
	private static final class EngineService extends Provider.Service {
		private final @NonNull Recorder recorder;
		private final @NonNull MlDsaParameterSet set;

		private EngineService(@NonNull Provider provider,
													@NonNull Recorder recorder,
													@NonNull MlDsaParameterSet set) {
			super(provider, "Signature", set.getStandardName(), Engine.class.getName(), null, null);
			this.recorder = recorder;
			this.set = set;
		}

		@Override
		public @NonNull Object newInstance(@Nullable Object constructorParameter) {
			return new Engine(this.recorder, this.set);
		}
	}

	/**
	 * The engine: accepts only a {@link SeedKey} of its own parameter set for signing and only its parameter set's
	 * exact encoding for verifying, and records each call.
	 */
	private static final class Engine extends SignatureSpi {
		private final @NonNull Recorder recorder;
		private final @NonNull MlDsaParameterSet set;
		private final @NonNull ByteArrayOutputStream message = new ByteArrayOutputStream();
		private @Nullable SeedKey signingKey;
		private byte @Nullable [] publicKey;

		private Engine(@NonNull Recorder recorder,
									 @NonNull MlDsaParameterSet set) {
			this.recorder = recorder;
			this.set = set;
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey key) throws InvalidKeyException {
			this.recorder.called("initSign " + this.set.getStandardName());
			initSign(key);
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey key,
																	@Nullable SecureRandom random) throws InvalidKeyException {
			this.recorder.called("initSign " + this.set.getStandardName() + (random == null ? " with a null SecureRandom"
					: " with a SecureRandom"));

			if (random != null)
				this.recorder.received(random);

			initSign(key);
		}

		@Override
		protected void engineInitVerify(@NonNull PublicKey key) throws InvalidKeyException {
			this.recorder.called("initVerify " + this.set.getStandardName());
			byte[] encoded = key.getEncoded();

			if (encoded == null || !this.set.isEncoding(encoded))
				throw new InvalidKeyException("Not this engine's public key.");

			this.signingKey = null;
			this.publicKey = this.set.rawPublicKey(encoded);
			this.message.reset();
		}

		@Override
		protected void engineUpdate(byte value) {
			this.message.write(value);
		}

		@Override
		protected void engineUpdate(byte @NonNull [] value,
																int offset,
																int length) {
			this.message.write(value, offset, length);
		}

		@Override
		protected byte @Nullable [] engineSign() throws SignatureException {
			byte[] input = this.message.toByteArray();
			this.recorder.called("sign " + input.length);
			Mode mode = this.recorder.mode;

			if (mode == Mode.NULL_SIGNATURE)
				return null;
			if (mode == Mode.SIGN_EXCEPTION)
				throw new SignatureException("The test provider failed to sign.");
			if (mode == Mode.SIGN_RUNTIME_FAILURE)
				throw new IllegalStateException("The test provider failed to sign.");
			if (mode == Mode.SLOW)
				pause();

			byte[] signature = MlDsaTestKeys.sign(this.set, mode == Mode.OTHER_KEY ? OTHER_SEED
					: requireNonNull(this.signingKey).seed, input);

			if (mode == Mode.SHORT || mode == Mode.LONG)
				signature = Arrays.copyOf(signature, signature.length + (mode == Mode.SHORT ? -1 : 1));

			this.recorder.returned(signature);
			return signature;
		}

		@Override
		protected boolean engineVerify(byte @NonNull [] signature) throws SignatureException {
			byte[] input = this.message.toByteArray();
			this.recorder.called("verify " + input.length + " " + signature.length);

			if (this.recorder.mode == Mode.VERIFY_EXCEPTION)
				throw new SignatureException("The test provider failed to verify.");

			return MlDsaTestKeys.verify(this.set, requireNonNull(this.publicKey), input, signature);
		}

		@Override
		protected void engineSetParameter(@NonNull AlgorithmParameterSpec parameters)
				throws InvalidAlgorithmParameterException {
			this.recorder.called("setParameter " + parameters.getClass().getName());
			throw new InvalidAlgorithmParameterException("No parameters.");
		}

		@Override
		@Deprecated
		protected void engineSetParameter(@NonNull String parameter,
																			@Nullable Object value) {
			this.recorder.called("setParameter " + parameter);
			throw new InvalidParameterException("No parameters.");
		}

		@Override
		@Deprecated
		protected @Nullable Object engineGetParameter(@NonNull String parameter) {
			throw new InvalidParameterException("No parameters.");
		}

		private void initSign(@NonNull PrivateKey key) throws InvalidKeyException {
			if (this.recorder.mode == Mode.REFUSING_KEY || !(key instanceof SeedKey seedKey) || seedKey.set != this.set)
				throw new InvalidKeyException("Not this engine's private key.");

			this.signingKey = seedKey;
			this.publicKey = null;
			this.message.reset();
		}

		private static void pause() throws SignatureException {
			try {
				Thread.sleep(SLOW_SIGNING_MILLIS);
			} catch (InterruptedException interrupted) {
				Thread.currentThread().interrupt();
				throw new SignatureException("Interrupted while signing.");
			}
		}
	}

	/**
	 * What the test SecureRandom provider does for a SecureRandom created through the entropy seam.
	 */
	private enum Randomness {
		/**
		 * Creates SecureRandoms that draw from a SecureRandom created before the provider was installed.
		 */
		WORKING,
		/**
		 * Refuses to create any SecureRandom.
		 */
		UNCREATABLE,
		/**
		 * Creates SecureRandoms that fail every draw.
		 */
		FAILING
	}

	/**
	 * Installs a test-only SecureRandom provider first, so that it supplies the platform default SecureRandom for the
	 * scenario. Only the SecureRandoms that the entropy seam ({@link EntropySource}) asks it to create on the installing
	 * thread follow the scenario's {@link Randomness}; it counts, on that thread, those requests, those it creates and
	 * every draw from them. Any other default SecureRandom created while the provider is installed, on any thread, such
	 * as one that a JDK provider creates on first use and caches for the rest of the run, is created as usual, is not
	 * counted and draws from a working SecureRandom, so the scenario never leaves a broken default behind or reaches
	 * another thread. Closing it removes the provider.
	 */
	private static final class RandomSource implements AutoCloseable {
		private final @NonNull Thread owner = Thread.currentThread();
		private final @NonNull Randomness randomness;
		// Created before the provider is installed, so it comes from the platform's own providers.
		private final @NonNull SecureRandom delegate = new SecureRandom();
		private final @NonNull Provider provider;
		private int attempts;
		private int created;
		private int draws;

		private RandomSource(@NonNull Randomness randomness) {
			this.randomness = randomness;
			this.provider = new RandomProvider(this);
		}

		private static @NonNull RandomSource installFirst(@NonNull Randomness randomness) {
			Assertions.assertNull(Security.getProvider(RANDOM_PROVIDER), "the test SecureRandom provider is installed");
			RandomSource source = new RandomSource(randomness);
			Assertions.assertEquals(1, Security.insertProviderAt(source.provider, 1));
			return source;
		}

		@Override
		public void close() {
			Security.removeProvider(RANDOM_PROVIDER);
		}

		private synchronized @NonNull SecureRandomSpi create() {
			if (!Thread.currentThread().equals(this.owner) || !StackWalker.getInstance().walk(frames -> frames.anyMatch(
					frame -> frame.getClassName().equals(EntropySource.class.getName()))))
				return new RandomEngine(this, false);

			++this.attempts;
			if (this.randomness == Randomness.UNCREATABLE)
				throw new ProviderException("The test SecureRandom provider creates nothing.");
			++this.created;

			return new RandomEngine(this, true);
		}

		private synchronized void draw(byte @NonNull [] bytes,
																	 boolean scripted) {
			if (scripted && Thread.currentThread().equals(this.owner))
				++this.draws;
			if (scripted && this.randomness == Randomness.FAILING)
				throw new ProviderException("The test SecureRandom failed to supply randomness.");

			this.delegate.nextBytes(bytes);
		}

		private @NonNull Provider provider() {
			return this.provider;
		}

		private synchronized int attempts() {
			return this.attempts;
		}

		private synchronized int created() {
			return this.created;
		}

		private synchronized int draws() {
			return this.draws;
		}
	}

	/**
	 * A test-only JCA provider with one {@code SecureRandom} service, so that it supplies the platform default
	 * SecureRandom while it is first in the list. Its name starts with {@link MlDsaRuntime#TEST_PROVIDER_PREFIX}.
	 */
	@SuppressWarnings("serial")
	private static final class RandomProvider extends Provider {
		private RandomProvider(@NonNull RandomSource source) {
			super(RANDOM_PROVIDER, "1", "Revetsec test SecureRandom provider (TEST ONLY)");
			putService(new RandomService(this, source));
		}
	}

	/**
	 * The {@code SecureRandom} service, whose instances draw through the {@link RandomSource}.
	 */
	private static final class RandomService extends Provider.Service {
		private final @NonNull RandomSource source;

		private RandomService(@NonNull Provider provider,
													@NonNull RandomSource source) {
			super(provider, "SecureRandom", RANDOM_ALGORITHM, RandomEngine.class.getName(), null, null);
			this.source = source;
		}

		@Override
		public @NonNull Object newInstance(@Nullable Object constructorParameter) {
			return this.source.create();
		}
	}

	/**
	 * A SecureRandom engine that draws through its {@link RandomSource}, following the scenario only if the entropy seam
	 * created it on the installing thread; it ignores seeds.
	 */
	@SuppressWarnings("serial")
	private static final class RandomEngine extends SecureRandomSpi {
		private final @NonNull RandomSource source;
		private final boolean scripted;

		private RandomEngine(@NonNull RandomSource source,
												 boolean scripted) {
			this.source = source;
			this.scripted = scripted;
		}

		@Override
		protected void engineSetSeed(byte @NonNull [] seed) {
			// A test source: seeds are ignored.
		}

		@Override
		protected void engineNextBytes(byte @NonNull [] bytes) {
			this.source.draw(bytes, this.scripted);
		}

		@Override
		protected byte @NonNull [] engineGenerateSeed(int length) {
			byte[] seed = new byte[length];
			this.source.draw(seed, this.scripted);
			return seed;
		}
	}

	/**
	 * An opaque private key that only the test provider can use: it reports {@code ML-DSA} and no encoding, and holds
	 * the seed that the test provider signs with.
	 */
	@SuppressWarnings("serial")
	private static final class SeedKey implements PrivateKey {
		private final @NonNull MlDsaParameterSet set;
		private final byte @NonNull [] seed;

		private SeedKey(@NonNull MlDsaParameterSet set,
										byte @NonNull [] seed) {
			this.set = set;
			this.seed = seed.clone();
		}

		@Override
		public @NonNull String getAlgorithm() {
			return FAMILY;
		}

		@Override
		public @Nullable String getFormat() {
			return null;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			return null;
		}

		@Override
		public @NonNull String toString() {
			return "SeedKey{" + this.set.getStandardName() + "}";
		}
	}

	/**
	 * A private key that reports a fixed name, counts how often it is read, and fails the test if anything else about
	 * it is read.
	 */
	@SuppressWarnings("serial")
	private static final class GuardedKey implements PrivateKey {
		private final @Nullable String algorithm;
		private int algorithmReads;

		private GuardedKey(@Nullable String algorithm) {
			this.algorithm = algorithm;
		}

		@Override
		public @Nullable String getAlgorithm() {
			++this.algorithmReads;
			return this.algorithm;
		}

		@Override
		public @Nullable String getFormat() {
			throw new AssertionError("The private key's format was read.");
		}

		@Override
		public byte @Nullable [] getEncoded() {
			throw new AssertionError("The private key's encoding was read.");
		}

		@Override
		public void destroy() {
			throw new AssertionError("The private key was destroyed.");
		}

		@Override
		public boolean isDestroyed() {
			throw new AssertionError("The private key's state was read.");
		}

		@Override
		public @NonNull String toString() {
			return "GuardedKey";
		}
	}

	/**
	 * A public key that reports fixed values, returns its own encoding array rather than a copy, counts each accessor's
	 * reads, and throws from the accessor that {@code failing} names.
	 */
	@SuppressWarnings("serial")
	private static final class StubPublicKey implements PublicKey {
		private final @Nullable String algorithm;
		private final @Nullable String format;
		private final byte @Nullable [] encoded;
		private final @Nullable String failing;
		private int algorithmReads;
		private int formatReads;
		private int encodedReads;

		private StubPublicKey(@Nullable String algorithm,
													@Nullable String format,
													byte @Nullable [] encoded,
													@Nullable String failing) {
			this.algorithm = algorithm;
			this.format = format;
			this.encoded = encoded;
			this.failing = failing;
		}

		@Override
		public @Nullable String getAlgorithm() {
			++this.algorithmReads;
			fail("algorithm");
			return this.algorithm;
		}

		@Override
		public @Nullable String getFormat() {
			++this.formatReads;
			fail("format");
			return this.format;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			++this.encodedReads;
			fail("encoded");
			return this.encoded;
		}

		@Override
		public @NonNull String toString() {
			return "StubPublicKey";
		}

		/**
		 * The read counts of the algorithm, format and encoding accessors, in that order.
		 */
		private @NonNull List<@NonNull Integer> reads() {
			return List.of(this.algorithmReads, this.formatReads, this.encodedReads);
		}

		private void fail(@NonNull String accessor) {
			if (accessor.equals(this.failing))
				throw new IllegalStateException("The key's " + accessor + " accessor failed.");
		}
	}
}
