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

package com.revetsec.internal.crypto;

import com.revetsec.internal.Limits;
import com.revetsec.internal.jose.JoseFailure;
import com.revetsec.internal.jose.JwksParser;
import com.revetsec.internal.jose.ParsedJwks;
import com.revetsec.jose.JwkSkipReason;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.PublishedJwk;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.MlDsaTestProvider;
import com.revetsec.testing.TestJwk;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.function.ThrowingSupplier;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The degenerate-key rule (design R-KEY-3 and Appendix A): an ML-DSA public key is refused as weak when at least half
 * of its packed {@code t1} coefficients lie within 63 of 0, 512 or 1,023. Keys of that shape include keys under which
 * a valid signature can be computed from the public key alone.
 * <p>
 * The tests build the key shapes of Appendix A (the canonical keys, the calibration families, keys with one nonzero
 * coefficient and keys within a small band of 0 or 1,023), keys whose coefficients sit at or next to 512, and keys at
 * the rule's boundaries. For each key they check only that Revetsec refuses it at every entry point:
 * {@link MlDsaPublicKeys}, the key-set parser ({@link JwkSkipReason#WEAK_KEY}, decided before any provider is asked),
 * {@link PublishedJwk} and {@link JwsSigner#fromMlDsaKeyPair(PrivateKey, PublicKey, JwsAlgorithm)}. They compute no
 * signature. The boundaries, distance 63 and 64 from 0, 512 and 1,023 and exactly half against one fewer, are checked
 * at every entry point, and 500 Bouncy Castle keys per parameter set pass every entry point. Every input comes from a
 * fixed seed.
 * <p>
 * The tests pin which keys the rule refuses. That the rule accepts a key says nothing here about the key's strength.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class MlDsaDegenerateKeyTests {
	private static final int SEED_LENGTH = 32;
	private static final int ROW_COEFFICIENTS = 256;
	private static final int LARGEST_COEFFICIENT = 1_023;
	private static final int MIDDLE = 512;
	private static final int NEAR_ZERO_DISTANCE = 64;
	private static final int FAMILY_KEYS = 4;
	private static final int HONEST_KEYS_PER_SET = 500;
	private static final @NonNull String PUBLISHER_REFUSAL = "The published public key is unsupported, malformed or weak.";
	private static final @NonNull String SIGNER_REFUSAL = "The ML-DSA signing key or algorithm is invalid.";
	// Bouncy Castle's JCA provider as an instance, for decoding keys; this field is never installed.
	private static final @NonNull Provider BOUNCY_CASTLE = new BouncyCastleProvider();

	// Appendix A.2: four keys per set whose t1 coefficients are all 0 or 1,023, with rho zero or pseudorandom:
	// rho0_t1zero, rhoRand_t1zero, rhoRand_t1allOnes (every t1 byte 0xff) and rhoRand_t1mixed0and1023 (1,023 where
	// 7,919 i is 0 mod 3). Revetsec refuses each of the twelve keys at every entry point. The test checks refusal only.
	@Test
	void canonicalKeysAreRefusedAtEveryEntryPoint(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		Random random = new Random(2);
		List<NamedKey> refused = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = coefficientCount(set);
			byte[] rho = new byte[SEED_LENGTH];
			random.nextBytes(rho);
			int[] zeros = new int[count];
			int[] maxima = new int[count];
			Arrays.fill(maxima, LARGEST_COEFFICIENT);
			int[] mixed = new int[count];
			for (int index = 0; index < count; ++index)
				mixed[index] = (7_919L * index) % 3 == 0 ? LARGEST_COEFFICIENT : 0;

			byte[] allOnes = MlDsaTestKeys.packedPublicKey(set, rho, maxima);
			for (int index = SEED_LENGTH; index < allOnes.length; ++index)
				Assertions.assertEquals((byte) 0xff, allOnes[index]);

			List<NamedKey> keys = List.of(
					new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, new byte[SEED_LENGTH], zeros), "rho0_t1zero"),
					new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, zeros), "rhoRand_t1zero"),
					new NamedKey(set, allOnes, "rhoRand_t1allOnes"),
					new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, mixed), "rhoRand_t1mixed0and1023"));

			for (NamedKey key : keys)
				Assertions.assertEquals(count, MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(set, key.getRaw())),
						key.getDescription());

			refused.addAll(keys);
		}

		Assertions.assertEquals(12, refused.size());
		assertRefusedEverywhere(refused, provided);
	}

	// Appendix A.3, calibration families S1 to S4: four keys per family and set from java.util.Random(7). S1 draws
	// every coefficient from {0, 1, 1,022, 1,023}, S2 from 0 to 7 and 1,016 to 1,023, S3 from 0 to 63 and 960 to 1,023,
	// and S4 sets one coefficient from 64 to 959 and the rest to 0. Revetsec refuses all 48 keys at every entry point.
	@Test
	void calibrationFamiliesAreRefused(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		Random random = new Random(7);
		List<NamedKey> refused = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = coefficientCount(set);

			for (Family family : Family.values()) {
				for (int index = 0; index < FAMILY_KEYS; ++index) {
					byte[] rho = new byte[SEED_LENGTH];
					random.nextBytes(rho);
					byte[] raw = MlDsaTestKeys.packedPublicKey(set, rho, familyCoefficients(family, count, random));
					String description = set.getStandardName() + " " + family + " key " + index;
					// Every coefficient lies within 63 of 0 or 1,023, apart from S4's one.
					Assertions.assertEquals(family == Family.S4 ? count - 1 : count, MlDsaTestKeys.nearZeroCount(
							MlDsaTestKeys.coefficients(set, raw)), description);
					refused.add(new NamedKey(set, raw, family + " key " + index));
				}
			}
		}

		Assertions.assertEquals(48, refused.size());
		assertRefusedEverywhere(refused, provided);
	}

	// Appendix A.5(a): every t1 coefficient is 0 except one, at distance 11, 12, 23 or 24 (ML-DSA-44) or 31, 32, 63 or
	// 64 (ML-DSA-65 and ML-DSA-87) from 0 or from 1,023, with java.util.Random(13) choosing rho and the position. The
	// zeros alone lie in the band, and the one coefficient does too below distance 64; Revetsec refuses all 24 keys at
	// every entry point.
	@Test
	void singleCoefficientKeysAreRefused(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		Random random = new Random(13);
		List<NamedKey> refused = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = coefficientCount(set);
			List<Integer> distances = set == MlDsaParameterSet.ML_DSA_44 ? List.of(11, 12, 23, 24)
					: List.of(31, 32, 63, 64);

			for (int distance : distances) {
				for (boolean nearMaximum : new boolean[] {false, true}) {
					byte[] rho = new byte[SEED_LENGTH];
					random.nextBytes(rho);
					int[] coefficients = new int[count];
					coefficients[random.nextInt(count)] = nearMaximum ? LARGEST_COEFFICIENT - distance : distance;
					byte[] raw = MlDsaTestKeys.packedPublicKey(set, rho, coefficients);
					String edge = "e=" + distance + (nearMaximum ? " from 1,023" : " from 0");
					Assertions.assertEquals(distance < NEAR_ZERO_DISTANCE ? count : count - 1, MlDsaTestKeys.inBandCount(
							MlDsaTestKeys.coefficients(set, raw)), set.getStandardName() + " " + edge);
					refused.add(new NamedKey(set, raw, edge));
				}
			}
		}

		Assertions.assertEquals(24, refused.size());
		assertRefusedEverywhere(refused, provided);
	}

	// Appendix A.5(b): every coefficient lies within a small band of 0 or 1,023, drawn as d from 0 to the band, then d
	// or 1,024 - d, from java.util.Random(11) with rho first. For bands 2, 3, 4 and 7 and every parameter set, Revetsec
	// refuses all twelve keys at every entry point.
	@Test
	void bandKeysAreRefused(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		List<NamedKey> refused = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			for (int band : List.of(2, 3, 4, 7)) {
				byte[] raw = bandKey(set, band);
				Assertions.assertEquals(coefficientCount(set), MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(set,
						raw)), set.getStandardName() + " band " + band);
				refused.add(new NamedKey(set, raw, "band " + band));
			}
		}

		Assertions.assertEquals(12, refused.size());
		assertRefusedEverywhere(refused, provided);
	}

	// The rule's boundaries at every entry point. Keys whose coefficients are all 63, 449, 575 or 960 are refused, and
	// all 64, 448, 576 or 959 accepted. A key with exactly half of its coefficients at 0, 63, 449, 512, 575, 960 or
	// 1,023 is refused, and the same key with one fewer accepted, its other coefficients lying from 64 to 448 or from
	// 576 to 959.
	@Test
	void theRuleRefusesFromDistance63AndFromHalfOfTheCoefficients(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		List<NamedKey> refused = new ArrayList<>();
		List<NamedKey> accepted = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = coefficientCount(set);

			for (int value : List.of(63, 449, 575, 960))
				refused.add(new NamedKey(set, MlDsaTestKeys.publicKeyStartingWith(set, value, count), "all " + value));
			for (int value : List.of(64, 448, 576, 959))
				accepted.add(new NamedKey(set, MlDsaTestKeys.publicKeyStartingWith(set, value, count), "all " + value));

			for (int value : List.of(0, 63, 449, 512, 575, 960, 1_023)) {
				byte[] half = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2);
				byte[] fewer = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2 - 1);
				Assertions.assertEquals(count / 2, MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(set, half)));
				Assertions.assertEquals(count / 2 - 1, MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(set, fewer)));
				refused.add(new NamedKey(set, half, "half at " + value));
				accepted.add(new NamedKey(set, fewer, "one fewer than half at " + value));
			}
		}

		for (NamedKey key : accepted)
			Assertions.assertTrue(MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(key.getSet(), key.getRaw()))
					< coefficientCount(key.getSet()) / 2, key.getDescription());

		assertRefusedEverywhere(refused, provided);
		assertAcceptedEverywhere(accepted);
	}

	// Keys whose t1 coefficients sit at or next to 512, alone or with 0, for every parameter set: every coefficient
	// 512; the first half 511 and the rest 512; one, two or three rows of 0 and the rest 512; and 0 at every 4th or
	// every 8th position with 512 elsewhere. Rho comes from java.util.Random(5). Every coefficient of each key lies in
	// the band, and Revetsec refuses all 21 keys at every entry point. This test checks refusal only.
	@Test
	void keysAtTheMiddleOfTheRangeAreRefused(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		byte[] rho = new byte[SEED_LENGTH];
		new Random(5).nextBytes(rho);
		List<NamedKey> refused = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = coefficientCount(set);
			List<NamedKey> keys = new ArrayList<>();

			int[] middles = new int[count];
			Arrays.fill(middles, MIDDLE);
			keys.add(new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, middles), "every coefficient 512"));

			int[] belowMiddle = new int[count];
			for (int index = 0; index < count; ++index)
				belowMiddle[index] = index < count / 2 ? MIDDLE - 1 : MIDDLE;
			keys.add(new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, belowMiddle),
					"the first half 511, the rest 512"));

			for (int zeroRows = 1; zeroRows <= 3; ++zeroRows) {
				int[] rows = new int[count];
				for (int index = 0; index < count; ++index)
					rows[index] = index < zeroRows * ROW_COEFFICIENTS ? 0 : MIDDLE;
				keys.add(new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, rows), zeroRows
						+ " rows of 0, the rest 512"));
			}

			for (int period : List.of(4, 8)) {
				int[] periodic = new int[count];
				for (int index = 0; index < count; ++index)
					periodic[index] = index % period == 0 ? 0 : MIDDLE;
				keys.add(new NamedKey(set, MlDsaTestKeys.packedPublicKey(set, rho, periodic), "0 at every " + period
						+ "th position, 512 elsewhere"));
			}

			for (NamedKey key : keys)
				Assertions.assertEquals(count, MlDsaTestKeys.inBandCount(MlDsaTestKeys.coefficients(set, key.getRaw())),
						key.getDescription());

			refused.addAll(keys);
		}

		Assertions.assertEquals(21, refused.size());
		assertRefusedEverywhere(refused, provided);
	}

	// Appendix A.7: 500 Bouncy Castle keys per parameter set, from distinct fixed seeds, pass every entry point, and
	// each has fewer than three eighths of its coefficients in the band (a quarter is typical).
	@Test
	void honestKeysPassEveryEntryPoint(@NonNull TestReporter reporter) throws Exception {
		List<NamedKey> accepted = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			double largestFraction = 0;

			for (int index = 0; index < HONEST_KEYS_PER_SET; ++index) {
				byte[] raw = MlDsaTestKeys.publicKey(set, honestSeed(set, index));
				largestFraction = Math.max(largestFraction, (double) MlDsaTestKeys.inBandCount(
						MlDsaTestKeys.coefficients(set, raw)) / coefficientCount(set));
				accepted.add(new NamedKey(set, raw, "honest key " + index));
			}

			Assertions.assertTrue(largestFraction < 0.375, set + " " + largestFraction);
			reporter.publishEntry("largest-in-band-fraction-" + set.getStandardName(), Double.toString(largestFraction));
		}

		assertAcceptedEverywhere(accepted);
	}

	/**
	 * Asserts that each of {@code keys} is refused at every entry point: {@link MlDsaPublicKeys} reports it degenerate
	 * and refuses it as {@code WEAK} without calling the decoder; the key-set parser skips it as {@code WEAK_KEY} on
	 * this runtime, with Bouncy Castle installed last and with a key factory that decodes every key installed first,
	 * and the public key-set parser yields no key; and {@link PublishedJwk} and {@link JwsSigner} refuse it with their
	 * fixed messages, whether a foreign key, Bouncy Castle or, where it provides ML-DSA, the runtime made the key
	 * object.
	 */
	private static void assertRefusedEverywhere(@NonNull List<@NonNull NamedKey> keys,
																							boolean provided) throws GeneralSecurityException, JoseFailure {
		for (NamedKey key : keys) {
			MlDsaParameterSet set = key.getSet();
			byte[] raw = key.getRaw();
			String description = key.getDescription();

			Assertions.assertTrue(MlDsaPublicKeys.isDegenerate(set, raw), description);
			assertWeak(() -> MlDsaPublicKeys.requireNotDegenerate(set, raw), description);
			CountingDecoder decoder = new CountingDecoder();
			assertWeak(() -> MlDsaPublicKeys.fromRaw(set, raw, decoder), description);
			Assertions.assertEquals(0, decoder.getCalls(), description);
			assertWeak(() -> MlDsaPublicKeys.fromRaw(set, raw), description);
			assertSkippedAsWeak(key);

			for (PublicKey publicKey : keyObjects(set, raw, provided)) {
				String keyDescription = description + ", " + publicKey.getClass().getName();
				assertRefused(PUBLISHER_REFUSAL, () -> PublishedJwk.withPublicKey(publicKey), keyDescription);
				assertRefused(PUBLISHER_REFUSAL, () -> PublishedJwk.fromPublicKey(publicKey), keyDescription);
				assertRefused(SIGNER_REFUSAL, () -> JwsSigner.fromMlDsaKeyPair(new NamedPrivateKey(), publicKey,
						algorithm(set)), keyDescription);
			}
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (NamedKey key : keys)
				assertSkippedAsWeak(key);
		}

		try (MlDsaTestProvider.Installation ignored = MlDsaTestProvider.installFirst(MlDsaTestProvider.Behavior.EXACT)) {
			for (NamedKey key : keys)
				assertSkippedAsWeak(key);
		}
	}

	/**
	 * Asserts that each of {@code keys} passes every entry point: {@link MlDsaPublicKeys} does not report it degenerate
	 * and decodes it through the decoder; {@link PublishedJwk} publishes its exact JWK and {@link JwsSigner} takes it;
	 * and, with Bouncy Castle installed last, the production decoder and the key-set parser yield it.
	 */
	private static void assertAcceptedEverywhere(@NonNull List<@NonNull NamedKey> keys)
			throws KeyRejectedException, JoseFailure {
		for (NamedKey key : keys) {
			MlDsaParameterSet set = key.getSet();
			byte[] raw = key.getRaw();
			String description = key.getDescription();

			Assertions.assertFalse(MlDsaPublicKeys.isDegenerate(set, raw), description);
			MlDsaPublicKeys.requireNotDegenerate(set, raw);
			CountingDecoder decoder = new CountingDecoder();
			Assertions.assertArrayEquals(set.encode(raw), MlDsaPublicKeys.fromRaw(set, raw, decoder).getEncoded(),
					description);
			Assertions.assertEquals(1, decoder.getCalls(), description);

			PublicKey publicKey = MlDsaTestKeys.encodedKey(set, raw);
			Assertions.assertEquals("{\"kty\":\"AKP\",\"pub\":\"" + Base64.getUrlEncoder().withoutPadding()
							.encodeToString(raw) + "\",\"use\":\"sig\",\"alg\":\"" + set.getStandardName() + "\"}",
					PublishedJwk.withPublicKey(publicKey).algorithm(algorithm(set)).build().toJson(), description);
			Assertions.assertArrayEquals(set.encode(raw), JwsSigner.fromMlDsaKeyPair(new NamedPrivateKey(), publicKey,
					algorithm(set)).getPublicKey().getEncoded(), description);
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (NamedKey key : keys) {
				MlDsaParameterSet set = key.getSet();
				byte[] encoded = set.encode(key.getRaw());
				Assertions.assertArrayEquals(encoded, MlDsaPublicKeys.fromRaw(set, key.getRaw()).getEncoded(),
						key.getDescription());

				ParsedJwks parsed = JwksParser.parse(keySet(key), Limits.JWKS_RESPONSE_BODY_SIZE.getDefaultIntValue(),
						Limits.JWKS_KEY_COUNT.getDefaultIntValue());
				Assertions.assertEquals(List.of(), parsed.skips(), key.getDescription());
				Assertions.assertEquals(1, parsed.keys().size(), key.getDescription());
				Assertions.assertArrayEquals(encoded, parsed.keys().get(0).publicKey().getEncoded(), key.getDescription());
			}
		}
	}

	/**
	 * Asserts that the internal key-set parser skips the key as {@code WEAK_KEY} and nothing else, and that the public
	 * key-set parser accepts the document with no usable key.
	 */
	private static void assertSkippedAsWeak(@NonNull NamedKey key) throws JoseFailure {
		String document = keySet(key);
		ParsedJwks parsed = JwksParser.parse(document, Limits.JWKS_RESPONSE_BODY_SIZE.getDefaultIntValue(),
				Limits.JWKS_KEY_COUNT.getDefaultIntValue());
		Assertions.assertEquals(List.of(), parsed.keys(), key.getDescription());
		Assertions.assertEquals(List.of(new ParsedJwks.Skip(0, JwkSkipReason.WEAK_KEY)), parsed.skips(),
				key.getDescription());

		JwksParseResult.Succeeded result = Assertions.assertInstanceOf(JwksParseResult.Succeeded.class,
				Jwks.fromJsonResult(document), key.getDescription());
		Assertions.assertEquals(List.of(), result.getJwks().getKeys(), key.getDescription());
	}

	/**
	 * The key objects that callers may hold for {@code raw}: a foreign key, Bouncy Castle's and, where it provides
	 * ML-DSA, the runtime's own.
	 */
	private static @NonNull List<@NonNull PublicKey> keyObjects(@NonNull MlDsaParameterSet set,
																															byte @NonNull [] raw,
																															boolean provided) throws GeneralSecurityException {
		X509EncodedKeySpec specification = new X509EncodedKeySpec(set.encode(raw));
		List<PublicKey> keys = new ArrayList<>(List.of(MlDsaTestKeys.encodedKey(set, raw),
				KeyFactory.getInstance(set.getStandardName(), BOUNCY_CASTLE).generatePublic(specification)));

		if (provided)
			keys.add(KeyFactory.getInstance(set.getStandardName()).generatePublic(specification));

		return keys;
	}

	private static void assertWeak(@NonNull Executable call,
																 @NonNull String description) {
		Assertions.assertEquals(KeyRejectedException.Kind.WEAK, Assertions.assertThrows(KeyRejectedException.class, call,
				description).getKind(), description);
	}

	/**
	 * Asserts that {@code call} throws an {@link IllegalArgumentException} with exactly {@code message}, without a
	 * cause or a suppressed exception.
	 */
	private static void assertRefused(@NonNull String message,
																		@NonNull ThrowingSupplier<?> call,
																		@NonNull String description) {
		IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class, call::get,
				description);

		Assertions.assertEquals(message, failure.getMessage(), description);
		Assertions.assertNull(failure.getCause(), description);
		Assertions.assertEquals(0, failure.getSuppressed().length, description);
	}

	/**
	 * A key set holding only {@code key}'s JWK, with its {@code alg}.
	 */
	private static @NonNull String keySet(@NonNull NamedKey key) {
		return TestJwk.keySet(List.of(TestJwk.withMlDsaPublicKey(key.getSet(), key.getRaw()).toJson()));
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	private static int coefficientCount(@NonNull MlDsaParameterSet set) {
		return set.getRows() * ROW_COEFFICIENTS;
	}

	/**
	 * Draws one key's {@code t1} coefficients of {@code family} from {@code random}.
	 */
	private static int @NonNull [] familyCoefficients(@NonNull Family family,
																										int count,
																										@NonNull Random random) {
		int[] coefficients = new int[count];

		if (family.getWidth() == 0) {
			coefficients[random.nextInt(count)] = NEAR_ZERO_DISTANCE + random.nextInt(LARGEST_COEFFICIENT + 1
					- 2 * NEAR_ZERO_DISTANCE);
			return coefficients;
		}

		for (int index = 0; index < count; ++index) {
			// A draw below the width is the distance from 0; the others count down from 1,023.
			int draw = random.nextInt(2 * family.getWidth());
			coefficients[index] = draw < family.getWidth() ? draw : LARGEST_COEFFICIENT + 1 - 2 * family.getWidth() + draw;
		}

		return coefficients;
	}

	/**
	 * A key of {@code set} from java.util.Random(11): rho, then each coefficient as d from 0 to {@code band}, kept as d
	 * or turned into 1,024 - d (0 for d = 0).
	 */
	private static byte @NonNull [] bandKey(@NonNull MlDsaParameterSet set,
																					int band) {
		Random random = new Random(11);
		byte[] rho = new byte[SEED_LENGTH];
		random.nextBytes(rho);
		int[] coefficients = new int[coefficientCount(set)];

		for (int index = 0; index < coefficients.length; ++index) {
			int distance = random.nextInt(band + 1);
			coefficients[index] = random.nextBoolean() ? distance : (LARGEST_COEFFICIENT + 1 - distance)
					% (LARGEST_COEFFICIENT + 1);
		}

		return MlDsaTestKeys.packedPublicKey(set, rho, coefficients);
	}

	/**
	 * A distinct fixed seed for the {@code index}th honest key of {@code set}.
	 */
	private static byte @NonNull [] honestSeed(@NonNull MlDsaParameterSet set,
																						 int index) {
		byte[] seed = new byte[SEED_LENGTH];
		seed[0] = (byte) (0x30 + MlDsaTestKeys.number(set));
		seed[1] = (byte) (index >>> 8);
		seed[2] = (byte) index;
		seed[31] = (byte) 0x3c;
		return seed;
	}

	/**
	 * The calibration families of Appendix A.3, by the width of the bands at 0 and at 1,023 that each coefficient is
	 * drawn from.
	 */
	private enum Family {
		/**
		 * Every coefficient from {0, 1, 1,022, 1,023}.
		 */
		S1(2),
		/**
		 * Every coefficient from 0 to 7 or 1,016 to 1,023.
		 */
		S2(8),
		/**
		 * Every coefficient from 0 to 63 or 960 to 1,023.
		 */
		S3(64),
		/**
		 * One coefficient from 64 to 959, the others 0.
		 */
		S4(0);

		private final int width;

		Family(int width) {
			this.width = width;
		}

		private int getWidth() {
			return this.width;
		}
	}

	/**
	 * A raw public key of a parameter set, with a description for assertion messages.
	 */
	private static final class NamedKey {
		private final @NonNull MlDsaParameterSet set;
		private final byte @NonNull [] raw;
		private final @NonNull String description;

		private NamedKey(@NonNull MlDsaParameterSet set,
										 byte @NonNull [] raw,
										 @NonNull String description) {
			this.set = set;
			this.raw = raw.clone();
			this.description = set.getStandardName() + " " + description;
		}

		private @NonNull MlDsaParameterSet getSet() {
			return this.set;
		}

		private byte @NonNull [] getRaw() {
			return this.raw.clone();
		}

		private @NonNull String getDescription() {
			return this.description;
		}
	}

	/**
	 * A decoder that counts its calls and returns a foreign key with exactly the encoding it is given.
	 */
	private static final class CountingDecoder implements MlDsaPublicKeys.PublicKeyDecoder {
		private final @NonNull AtomicInteger calls = new AtomicInteger();

		@Override
		public @NonNull PublicKey decode(@NonNull String standardName,
																		 byte @NonNull [] encoded) {
			this.calls.incrementAndGet();
			return MlDsaTestKeys.foreignKey(standardName, "X.509", encoded);
		}

		private int getCalls() {
			return this.calls.get();
		}
	}

	/**
	 * A private key that reports the family name and nothing else; the signer's factory reads only its name.
	 */
	@SuppressWarnings("serial")
	private static final class NamedPrivateKey implements PrivateKey {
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
