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

import com.revetsec.internal.jose.RfcMlDsaCertificates;
import com.revetsec.internal.jose.RfcMlDsaExamples;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk.Fixture;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@link MlDsaPublicKeys} (RFC 9881 section 4, RFC 9964): a key is used for a parameter set only when it reports
 * format {@code X.509} and its encoding is byte for byte that set's SubjectPublicKeyInfo; a key-set member's raw key
 * must have exactly its set's length, pass the degenerate-key rule, which refuses keys with at least half of their
 * {@code t1} coefficients within 63 of 0, 512 or 1,023 before any decoding, and decode, through the set's own
 * {@code KeyFactory}, to exactly the same encoding, else the runtime cannot use it. The key's reported algorithm is
 * never consulted, and accessor exceptions propagate from the checks that report them and mean "not the same key"
 * where a comparison is asked.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class MlDsaPublicKeysTests {
	private static final @NonNull Provider BOUNCY_CASTLE = new BouncyCastleProvider();
	private static final int SEED_LENGTH = 32;
	// At least 193 away from every part of the degenerate-key rule's band (0 to 63, 449 to 575 and 960 to 1,023).
	private static final int FAR_FROM_THE_BAND = 256;
	private static final int HONEST_KEYS_PER_SET = 500;
	private static final @NonNull List<@NonNull BandEdge> BAND_EDGES = List.of(new BandEdge(63, 64),
			new BandEdge(449, 448), new BandEdge(575, 576), new BandEdge(960, 959));

	// The exact encoding of each set is recognized whatever algorithm the key reports; another set's encoding, a
	// changed length, a changed prefix and every format but X.509 are not.
	@Test
	void onlyAnExactX509EncodingOfTheSetIsRecognized() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 1));
			byte[] encoded = set.encode(raw);

			for (String algorithm : List.of("ML-DSA", set.getStandardName(), "RSA", "anything"))
				Assertions.assertTrue(MlDsaPublicKeys.isEncodedAs(set, MlDsaTestKeys.foreignKey(algorithm, "X.509",
						encoded)), set + " " + algorithm);

			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(other, MlDsaTestKeys.encodedKey(set, raw)),
							set + " as " + other);

			byte[] prefixChanged = encoded.clone();
			prefixChanged[3] ^= 1;
			for (byte[] wrong : List.of(Arrays.copyOf(encoded, encoded.length - 1), Arrays.copyOf(encoded,
					encoded.length + 1), prefixChanged, raw, new byte[0]))
				Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, MlDsaTestKeys.foreignKey("ML-DSA", "X.509",
						wrong)), set + " " + wrong.length);

			for (String format : List.of("RAW", "PKCS#8", "x.509", "X.509 ", "X509", ""))
				Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, MlDsaTestKeys.foreignKey("ML-DSA", format,
						encoded)), set + " " + format);
			Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, MlDsaTestKeys.foreignKey("ML-DSA", null, encoded)));
			Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, MlDsaTestKeys.foreignKey("ML-DSA", "X.509", null)));
		}
	}

	// RSA, EC and Ed25519 keys from the JDK are never an ML-DSA encoding.
	@Test
	void classicalKeysAreNeverAnMlDsaEncoding() {
		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256,
				Fixture.IDP_SIGNING_EC_P521, Fixture.ED25519)) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values())
				Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, fixture.getPublicKey()), fixture + " " + set);
			Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(fixture.getPublicKey()),
					fixture.name());
		}
	}

	// A key whose format is not X.509 is refused without reading its encoding; each accessor is read once otherwise,
	// and whatever an accessor throws propagates unchanged.
	@Test
	void accessorsAreReadOnceAndTheirExceptionsPropagate() {
		MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
		byte[] encoded = set.encode(MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(9)));

		CountingKey raw = new CountingKey("RAW", encoded, null, null);
		Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, raw));
		Assertions.assertEquals(List.of(1, 0), raw.getReads());

		CountingKey exact = new CountingKey("X.509", encoded, null, null);
		Assertions.assertTrue(MlDsaPublicKeys.isEncodedAs(set, exact));
		Assertions.assertEquals(List.of(1, 1), exact.getReads());

		IllegalStateException formatFailure = new IllegalStateException("format");
		Assertions.assertSame(formatFailure, Assertions.assertThrows(IllegalStateException.class,
				() -> MlDsaPublicKeys.isEncodedAs(set, new CountingKey("X.509", encoded, formatFailure, null))));
		UnsupportedOperationException encodingFailure = new UnsupportedOperationException("encoding");
		Assertions.assertSame(encodingFailure, Assertions.assertThrows(UnsupportedOperationException.class,
				() -> MlDsaPublicKeys.isEncodedAs(set, new CountingKey("X.509", encoded, null, encodingFailure))));
	}

	// Every raw length but the set's own is MALFORMED before any decoding: empty, one short, one long and the other
	// sets' lengths, through the seam and through the JCA.
	@Test
	void fromRawRefusesEveryLengthButTheSetsOwn() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			RecordingDecoder decoder = RecordingDecoder.returning(null);
			List<Integer> lengths = new ArrayList<>(List.of(0, set.getPublicKeyLength() - 1,
					set.getPublicKeyLength() + 1, set.getEncodedLength()));
			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					lengths.add(other.getPublicKeyLength());

			for (int length : lengths) {
				byte[] raw = new byte[length];
				assertRejected(KeyRejectedException.Kind.MALFORMED, () -> MlDsaPublicKeys.fromRaw(set, raw, decoder));
				assertRejected(KeyRejectedException.Kind.MALFORMED, () -> MlDsaPublicKeys.fromRaw(set, raw));
				assertRejected(KeyRejectedException.Kind.MALFORMED, () -> MlDsaPublicKeys.requireNotDegenerate(set,
						raw));
			}

			Assertions.assertEquals(0, decoder.getCalls(), set.name());
		}
	}

	// The decoder gets exactly the set's standard name and SubjectPublicKeyInfo. Every refusal or failure it reports,
	// and a null key, means the runtime cannot use the key: UNAVAILABLE, never MALFORMED, because every exact-length
	// encoding is a valid ML-DSA public key.
	@Test
	void decoderRefusalsAreUnavailable() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 20));

			for (Exception failure : List.of(new NoSuchAlgorithmException("absent"), new InvalidKeySpecException(
					"refused"), new GeneralSecurityException("other"), new IllegalStateException("runtime"),
					new ArrayIndexOutOfBoundsException(3))) {
				RecordingDecoder decoder = RecordingDecoder.throwing(failure);
				assertRejected(KeyRejectedException.Kind.UNAVAILABLE, () -> MlDsaPublicKeys.fromRaw(set, raw, decoder));
				Assertions.assertEquals(1, decoder.getCalls());
				Assertions.assertEquals(set.getStandardName(), decoder.getLastName());
				Assertions.assertArrayEquals(set.encode(raw), decoder.getLastEncoding());
			}

			RecordingDecoder nothing = RecordingDecoder.returning(null);
			assertRejected(KeyRejectedException.Kind.UNAVAILABLE, () -> MlDsaPublicKeys.fromRaw(set, raw, nothing));
			Assertions.assertEquals(1, nothing.getCalls());
		}
	}

	// A decoded key must report X.509 and re-encode byte for byte: another encoding, another set's encoding, the
	// input's raw key, a null or other format, a null encoding and throwing accessors are all UNAVAILABLE.
	@Test
	void decodedKeysMustReencodeExactly() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 30));
			byte[] encoded = set.encode(raw);
			byte[] changed = encoded.clone();
			changed[changed.length - 1] ^= 1;
			MlDsaParameterSet other = MlDsaTestKeys.next(set);

			List<PublicKey> keys = List.of(
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", changed),
					MlDsaTestKeys.encodedKey(other, MlDsaTestKeys.publicKey(other, MlDsaTestKeys.seed(1))),
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", raw),
					MlDsaTestKeys.foreignKey("ML-DSA", null, encoded),
					MlDsaTestKeys.foreignKey("ML-DSA", "RAW", encoded),
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", null),
					new CountingKey("X.509", encoded, null, new IllegalStateException("encoding")),
					new CountingKey("X.509", encoded, new IllegalStateException("format"), null));

			for (PublicKey key : keys)
				assertRejected(KeyRejectedException.Kind.UNAVAILABLE, () -> MlDsaPublicKeys.fromRaw(set, raw,
						RecordingDecoder.returning(key)));

			// The reported algorithm is not consulted: an exact encoding is accepted whatever the key calls itself.
			PublicKey misnamed = MlDsaTestKeys.foreignKey("RSA", "X.509", encoded);
			Assertions.assertSame(misnamed, fromRaw(set, raw, RecordingDecoder.returning(misnamed)));
		}
	}

	// Bouncy Castle's KeyFactory decodes every set to the exact encoding on every runtime. The production decoder,
	// which names no provider, does the same where the runtime provides ML-DSA, and gives UNAVAILABLE where it does
	// not.
	@Test
	@ResourceLock("java.security.Security")
	void decodingSucceedsThroughAnyProviderThatReencodesExactly(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 40));
			PublicKey bouncyCastle = fromRaw(set, raw, MlDsaPublicKeysTests::decodeWithBouncyCastle);
			Assertions.assertArrayEquals(set.encode(raw), bouncyCastle.getEncoded());
			Assertions.assertEquals(set.getStandardName(), bouncyCastle.getAlgorithm());

			for (byte[] rfcRaw : List.of(rfc9881Key(set), rfc9964Key(set)))
				Assertions.assertArrayEquals(set.encode(rfcRaw), fromRaw(set, rfcRaw,
						MlDsaPublicKeysTests::decodeWithBouncyCastle).getEncoded());

			if (provided) {
				PublicKey jdk = fromRaw(set, raw, null);
				Assertions.assertArrayEquals(set.encode(raw), jdk.getEncoded());
				Assertions.assertEquals("X.509", jdk.getFormat());
			} else {
				assertRejected(KeyRejectedException.Kind.UNAVAILABLE, () -> MlDsaPublicKeys.fromRaw(set, raw));
			}
		}
	}

	// findEncoded returns a copy of exactly an ML-DSA SubjectPublicKeyInfo, decided on that copy, and is empty for
	// every other format or encoding: no format, PKCS#8, RAW, no encoding, explicit NULL parameters, an unused bit, a
	// trailing byte, a short encoding and a raw key.
	@Test
	void findEncodedReturnsOnlyAnExactCopy() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 50));
			byte[] encoded = set.encode(raw);

			byte[] found = MlDsaPublicKeys.findEncoded(MlDsaTestKeys.foreignKey(set.getStandardName(), "X.509",
					encoded)).orElseThrow();
			Assertions.assertArrayEquals(encoded, found);
			Assertions.assertEquals(Optional.of(set), MlDsaParameterSet.findByEncoded(found));

			for (String format : List.of("PKCS#8", "RAW", "x.509", ""))
				Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(MlDsaTestKeys.foreignKey("ML-DSA",
						format, encoded)), format);
			Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(MlDsaTestKeys.foreignKey("ML-DSA",
					null, encoded)));
			Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(MlDsaTestKeys.foreignKey("ML-DSA",
					"X.509", null)));

			byte[] unusedBit = encoded.clone();
			unusedBit[21] = 1;
			for (byte[] wrong : List.of(withNullParameters(encoded), unusedBit, Arrays.copyOf(encoded,
					encoded.length + 1), Arrays.copyOf(encoded, encoded.length - 1), raw))
				Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(MlDsaTestKeys.foreignKey("ML-DSA",
						"X.509", wrong)), set + " " + wrong.length);
		}
	}

	// Each accessor is read once, a non-X.509 format leaves the encoding unread, exceptions propagate unchanged, and
	// the copy that findEncoded returns does not change when the key's own array does.
	@Test
	void findEncodedReadsOnceAndCopies() {
		MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_44;
		byte[] encoded = set.encode(MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(60)));

		CountingKey pkcs8 = new CountingKey("PKCS#8", encoded, null, null);
		Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(pkcs8));
		Assertions.assertEquals(List.of(1, 0), pkcs8.getReads());

		CountingKey exact = new CountingKey("X.509", encoded, null, null);
		Assertions.assertTrue(MlDsaPublicKeys.findEncoded(exact).isPresent());
		Assertions.assertEquals(List.of(1, 1), exact.getReads());

		IllegalStateException formatFailure = new IllegalStateException("format");
		Assertions.assertSame(formatFailure, Assertions.assertThrows(IllegalStateException.class,
				() -> MlDsaPublicKeys.findEncoded(new CountingKey("X.509", encoded, formatFailure, null))));
		UnsupportedOperationException encodingFailure = new UnsupportedOperationException("encoding");
		Assertions.assertSame(encodingFailure, Assertions.assertThrows(UnsupportedOperationException.class,
				() -> MlDsaPublicKeys.findEncoded(new CountingKey("X.509", encoded, null, encodingFailure))));

		SharingKey sharing = new SharingKey(encoded.clone());
		byte[] copy = MlDsaPublicKeys.findEncoded(sharing).orElseThrow();
		Assertions.assertNotSame(sharing.getEncoded(), copy);
		sharing.getEncoded()[encoded.length - 1] ^= 1;
		Assertions.assertArrayEquals(encoded, copy);
	}

	// requireNotDegenerate is MALFORMED for a wrong length and WEAK for a degenerate key, and passes an honest key.
	@Test
	void requireNotDegenerateChecksTheLengthThenTheRule() throws KeyRejectedException {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			assertRejected(KeyRejectedException.Kind.MALFORMED, () -> MlDsaPublicKeys.requireNotDegenerate(set,
					new byte[set.getPublicKeyLength() + 1]));
			assertRejected(KeyRejectedException.Kind.WEAK, () -> MlDsaPublicKeys.requireNotDegenerate(set,
					pack(set, new int[set.getRows() * 256])));
			MlDsaPublicKeys.requireNotDegenerate(set, MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(70)));
		}
	}

	// R-KEY-3 and R-AKP-6: fromRaw applies the degenerate-key rule after the length and before the runtime, so a
	// degenerate key is WEAK whether or not the runtime could decode it. A decoder that would return an exact key is
	// never called, and the production decoder gives WEAK on every runtime. With one coefficient fewer in the band, the
	// same decoder is called once and its key returned.
	@Test
	void fromRawRefusesADegenerateKeyAsWeakBeforeDecoding() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = set.getRows() * 256;

			for (byte[] raw : List.of(pack(set, new int[count]), MlDsaTestKeys.publicKeyStartingWith(set, 1_023,
					count / 2))) {
				RecordingDecoder decoder = RecordingDecoder.returning(MlDsaTestKeys.encodedKey(set, raw));
				assertRejected(KeyRejectedException.Kind.WEAK, () -> MlDsaPublicKeys.fromRaw(set, raw, decoder));
				Assertions.assertEquals(0, decoder.getCalls(), set.name());
				assertRejected(KeyRejectedException.Kind.WEAK, () -> MlDsaPublicKeys.fromRaw(set, raw));
			}

			byte[] accepted = MlDsaTestKeys.publicKeyStartingWith(set, 1_023, count / 2 - 1);
			PublicKey exact = MlDsaTestKeys.encodedKey(set, accepted);
			RecordingDecoder decoder = RecordingDecoder.returning(exact);
			Assertions.assertSame(exact, fromRaw(set, accepted, decoder));
			Assertions.assertEquals(1, decoder.getCalls(), set.name());
		}
	}

	// INV-J5: a key is degenerate exactly when at least half of its k * 256 t1 coefficients lie within 63 of 0, 512 or
	// 1,023. Half of the coefficients at 0, 1, 63, 449, 450, 511, 512, 513, 574, 575, 960, 1,022 or 1,023 make a key
	// degenerate, and half at 64, 65, 447, 448, 576, 577, 958 or 959 do not; exactly half is degenerate and one fewer
	// is not, wherever the coefficients sit in the packing. All-zero, all-512, all-1,023 and alternating keys are
	// degenerate, as are keys of 511 and 512 only or of 0 and 512 only, which put every coefficient in the band. The
	// RFC 9964 and RFC 9881 example keys are not, nor are 500 Bouncy Castle keys per set, each with fewer than three
	// eighths of their coefficients in the band. An independent bit-by-bit count confirms every constructed key.
	@Test
	void degenerateKeysAreRefusedAtTheMajorityBoundary(@NonNull TestReporter reporter) {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = set.getRows() * 256;

			for (int value : List.of(0, 1, 63, 449, 450, 511, 512, 513, 574, 575, 960, 1_022, 1_023))
				assertDegenerate(true, set, firstHalf(count, value), count / 2);
			for (int value : List.of(64, 65, 447, 448, 576, 577, 958, 959))
				assertDegenerate(false, set, firstHalf(count, value), 0);

			int[] alternating = new int[count];
			for (int index = 0; index < count; ++index)
				alternating[index] = index % 2 == 0 ? 0 : FAR_FROM_THE_BAND;
			assertDegenerate(true, set, alternating, count / 2);
			alternating[count - 2] = FAR_FROM_THE_BAND;
			assertDegenerate(false, set, alternating, count / 2 - 1);
			alternating[count - 1] = 1_023;
			assertDegenerate(true, set, alternating, count / 2);

			int[] lastHalf = new int[count];
			for (int index = 0; index < count; ++index)
				lastHalf[index] = index < count / 2 ? FAR_FROM_THE_BAND : 1_023;
			assertDegenerate(true, set, lastHalf, count / 2);
			lastHalf[count / 2] = 959;
			assertDegenerate(false, set, lastHalf, count / 2 - 1);
			lastHalf[0] = 960;
			assertDegenerate(true, set, lastHalf, count / 2);

			int[] zeros = new int[count];
			assertDegenerate(true, set, zeros, count);
			int[] middles = new int[count];
			Arrays.fill(middles, 512);
			assertDegenerate(true, set, middles, count);
			int[] belowMiddles = new int[count];
			for (int index = 0; index < count; ++index)
				belowMiddles[index] = index < count / 2 ? 511 : 512;
			assertDegenerate(true, set, belowMiddles, count);
			int[] zerosAndMiddles = new int[count];
			for (int index = 0; index < count; ++index)
				zerosAndMiddles[index] = index % 2 == 0 ? 0 : 512;
			zerosAndMiddles[count - 2] = 512;
			assertDegenerate(true, set, zerosAndMiddles, count);
			int[] maxima = new int[count];
			Arrays.fill(maxima, 1_023);
			assertDegenerate(true, set, maxima, count);
			int[] extremes = new int[count];
			for (int index = 0; index < count; ++index)
				extremes[index] = index % 2 == 0 ? 0 : 1_023;
			assertDegenerate(true, set, extremes, count);

			Assertions.assertFalse(MlDsaPublicKeys.isDegenerate(set, rfc9964Key(set)));
			Assertions.assertFalse(MlDsaPublicKeys.isDegenerate(set, rfc9881Key(set)));

			double largestFraction = 0;
			for (int index = 0; index < HONEST_KEYS_PER_SET; ++index) {
				byte[] raw = MlDsaTestKeys.publicKey(set, honestSeed(set, index));
				Assertions.assertFalse(MlDsaPublicKeys.isDegenerate(set, raw), set + " key " + index);
				largestFraction = Math.max(largestFraction, (double) inBandCount(set, raw) / count);
			}
			Assertions.assertTrue(largestFraction < 0.375, set + " " + largestFraction);
			reporter.publishEntry("largest-in-band-fraction-" + set.getStandardName(), Double.toString(largestFraction));
		}
	}

	// Each edge of the band decides at exactly half of the coefficients: 63 and 64, 448 and 449, 575 and 576, and 959
	// and 960. With half of the coefficients at the value just inside the band a key is degenerate, with one fewer it
	// is not, and half or all of them at the value just outside it put none in the band. A key with one fewer than half
	// of its coefficients at 0 becomes degenerate when one more coefficient takes the inside value, and is not
	// degenerate when that coefficient takes the outside value instead.
	@Test
	void everyBandEdgeDecidesAtExactlyHalfOfTheCoefficients() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = set.getRows() * 256;

			for (BandEdge edge : BAND_EDGES) {
				assertDegenerate(true, set, leading(count, edge.inside(), count / 2), count / 2);
				assertDegenerate(false, set, leading(count, edge.inside(), count / 2 - 1), count / 2 - 1);
				assertDegenerate(false, set, leading(count, edge.outside(), count / 2), 0);
				assertDegenerate(false, set, leading(count, edge.outside(), count), 0);

				int[] tipping = leading(count, 0, count / 2 - 1);
				tipping[count - 1] = edge.inside();
				assertDegenerate(true, set, tipping, count / 2);
				tipping[count - 1] = edge.outside();
				assertDegenerate(false, set, tipping, count / 2 - 1);
			}
		}
	}

	// isDegenerate is defined only on keys of the set's length.
	@Test
	void isDegenerateNeedsTheSetsLength() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			Assertions.assertEquals("An ML-DSA public key must have its parameter set's length.", Assertions.assertThrows(
					IllegalArgumentException.class, () -> MlDsaPublicKeys.isDegenerate(set,
							new byte[set.getPublicKeyLength() - 1])).getMessage());
	}

	// Two keys are the same only when both are exact ML-DSA encodings with the same bytes, whoever made them: a JDK
	// key, a Bouncy Castle key and a foreign key with the same encoding are the same key. Another key, another set,
	// a non-X.509 key, a classical key, null and throwing accessors on either side are not.
	@Test
	@ResourceLock("java.security.Security")
	void isSameKeyComparesExactEncodings(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 80));
			byte[] encoded = set.encode(raw);
			PublicKey foreign = MlDsaTestKeys.foreignKey("ML-DSA", "X.509", encoded);
			PublicKey bouncyCastle = decodeWithBouncyCastle(set.getStandardName(), encoded);

			Assertions.assertTrue(MlDsaPublicKeys.isSameKey(foreign, bouncyCastle));
			Assertions.assertTrue(MlDsaPublicKeys.isSameKey(bouncyCastle, foreign));
			Assertions.assertTrue(MlDsaPublicKeys.isSameKey(foreign, MlDsaTestKeys.foreignKey("anything", "X.509",
					encoded)));
			if (provided) {
				PublicKey jdk = KeyFactory.getInstance(set.getStandardName()).generatePublic(
						new X509EncodedKeySpec(encoded));
				Assertions.assertTrue(MlDsaPublicKeys.isSameKey(jdk, bouncyCastle));
				Assertions.assertTrue(MlDsaPublicKeys.isSameKey(bouncyCastle, jdk));
			}

			MlDsaParameterSet other = MlDsaTestKeys.next(set);
			byte[] anotherSeed = MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 90);
			List<@Nullable PublicKey> different = new ArrayList<>(List.of(
					MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.publicKey(set, anotherSeed)),
					MlDsaTestKeys.encodedKey(other, MlDsaTestKeys.publicKey(other, MlDsaTestKeys.seed(1))),
					MlDsaTestKeys.foreignKey("ML-DSA", "RAW", encoded),
					MlDsaTestKeys.foreignKey("ML-DSA", null, encoded),
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", null),
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", withNullParameters(encoded)),
					Fixture.IDP_SIGNING_RSA_2048.getPublicKey(),
					Fixture.ED25519.getPublicKey(),
					new CountingKey("X.509", encoded, new IllegalStateException("format"), null),
					new CountingKey("X.509", encoded, null, new IllegalStateException("encoding"))));
			different.add(null);

			for (PublicKey key : different) {
				Assertions.assertFalse(MlDsaPublicKeys.isSameKey(foreign, key), String.valueOf(key));
				if (key != null)
					Assertions.assertFalse(MlDsaPublicKeys.isSameKey(key, foreign), String.valueOf(key));
			}
		}

		Assertions.assertFalse(MlDsaPublicKeys.isSameKey(Fixture.IDP_SIGNING_RSA_2048.getPublicKey(),
				Fixture.IDP_SIGNING_RSA_2048.getPublicKey()));
	}

	// Null arguments are programming errors.
	@SuppressWarnings("NullAway") // Deliberate required-argument misuse.
	@Test
	void nullArgumentsAreRefused() {
		MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_44;
		byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(1));
		PublicKey key = MlDsaTestKeys.encodedKey(set, raw);
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.isEncodedAs(nullValue(), key));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.isEncodedAs(set, nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.fromRaw(nullValue(), raw));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.fromRaw(set, nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.fromRaw(set, raw, nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.findEncoded(nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.requireNotDegenerate(nullValue(),
				raw));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.requireNotDegenerate(set,
				nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.isDegenerate(nullValue(), raw));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.isDegenerate(set, nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaPublicKeys.isSameKey(nullValue(), key));
	}

	/**
	 * The raw RFC 9964 Appendix A.1 example key of {@code set}.
	 */
	private static byte @NonNull [] rfc9964Key(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.base64Url(switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY;
		});
	}

	/**
	 * The raw key of the RFC 9881 Appendix C.2 example SubjectPublicKeyInfo of {@code set}.
	 */
	private static byte @NonNull [] rfc9881Key(@NonNull MlDsaParameterSet set) {
		return set.rawPublicKey(Base64.getDecoder().decode(switch (set) {
			case ML_DSA_44 -> RfcMlDsaCertificates.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaCertificates.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaCertificates.ML_DSA_87_PUBLIC_KEY;
		}));
	}

	/**
	 * Decodes through the seam, failing the test on a refusal; a {@code null} decoder means the production one.
	 */
	private static @NonNull PublicKey fromRaw(@NonNull MlDsaParameterSet set,
																						byte @NonNull [] raw,
																						MlDsaPublicKeys.@Nullable PublicKeyDecoder decoder) {
		try {
			return decoder == null ? MlDsaPublicKeys.fromRaw(set, raw) : MlDsaPublicKeys.fromRaw(set, raw, decoder);
		} catch (KeyRejectedException refused) {
			throw new AssertionError(set + " was refused: " + refused.getKind(), refused);
		}
	}

	private static @NonNull PublicKey decodeWithBouncyCastle(@NonNull String standardName,
																													 byte @NonNull [] encoded) throws GeneralSecurityException {
		return KeyFactory.getInstance(standardName, BOUNCY_CASTLE).generatePublic(new X509EncodedKeySpec(encoded));
	}

	private static void assertRejected(KeyRejectedException.@NonNull Kind kind,
																		 @NonNull Executable call) {
		Assertions.assertEquals(kind, Assertions.assertThrows(KeyRejectedException.class, call).getKind());
	}

	private static void assertDegenerate(boolean degenerate,
																			 @NonNull MlDsaParameterSet set,
																			 int @NonNull [] coefficients,
																			 int inBand) {
		byte[] raw = pack(set, coefficients);
		Assertions.assertEquals(inBand, inBandCount(set, raw), set + " independent count");
		Assertions.assertEquals(degenerate, MlDsaPublicKeys.isDegenerate(set, raw), set + " " + inBand);
	}

	/**
	 * The first half of the coefficients at {@code value}, the rest far from the band.
	 */
	private static int @NonNull [] firstHalf(int count,
																					 int value) {
		return leading(count, value, count / 2);
	}

	/**
	 * The first {@code leading} of {@code count} coefficients at {@code value}, the rest far from the band.
	 */
	private static int @NonNull [] leading(int count,
																				 int value,
																				 int leading) {
		int[] coefficients = new int[count];
		for (int index = 0; index < count; ++index)
			coefficients[index] = index < leading ? value : FAR_FROM_THE_BAND;
		return coefficients;
	}

	/**
	 * A raw public key of {@code set}: a fixed 32-byte seed rho, then each coefficient's 10 bits, least significant
	 * first, set one bit at a time.
	 */
	private static byte @NonNull [] pack(@NonNull MlDsaParameterSet set,
																			 int @NonNull [] coefficients) {
		Assertions.assertEquals(set.getRows() * 256, coefficients.length);
		byte[] raw = new byte[set.getPublicKeyLength()];
		Arrays.fill(raw, 0, SEED_LENGTH, (byte) 0x5a);

		for (int index = 0; index < coefficients.length; ++index)
			for (int bit = 0; bit < 10; ++bit)
				if ((coefficients[index] >>> bit & 1) != 0) {
					int position = index * 10 + bit;
					raw[SEED_LENGTH + position / 8] |= (byte) (1 << (position % 8));
				}

		return raw;
	}

	/**
	 * The number of coefficients below 64, from 449 to 575 or above 959, each read one bit at a time, independently of
	 * main code.
	 */
	private static int inBandCount(@NonNull MlDsaParameterSet set,
																 byte @NonNull [] raw) {
		int inBand = 0;

		for (int index = 0; index < set.getRows() * 256; ++index) {
			int value = 0;
			for (int bit = 0; bit < 10; ++bit) {
				int position = index * 10 + bit;
				value |= (raw[SEED_LENGTH + position / 8] >>> (position % 8) & 1) << bit;
			}
			if (value < 64 || (value > 448 && value < 576) || value > 959)
				++inBand;
		}

		return inBand;
	}

	/**
	 * A distinct fixed seed for the {@code index}th honest key of {@code set}.
	 */
	private static byte @NonNull [] honestSeed(@NonNull MlDsaParameterSet set,
																						 int index) {
		byte[] seed = new byte[SEED_LENGTH];
		seed[0] = (byte) MlDsaTestKeys.number(set);
		seed[1] = (byte) (index >>> 8);
		seed[2] = (byte) index;
		seed[31] = (byte) 0xa5;
		return seed;
	}

	/**
	 * The same key with the explicit NULL algorithm parameters RFC 9881 section 2 forbids.
	 */
	private static byte @NonNull [] withNullParameters(byte @NonNull [] encoded) {
		int outer = ((encoded[2] & 0xff) << 8 | (encoded[3] & 0xff)) + 2;
		byte[] changed = new byte[encoded.length + 2];
		changed[0] = 0x30;
		changed[1] = (byte) 0x82;
		changed[2] = (byte) (outer >>> 8);
		changed[3] = (byte) outer;
		changed[4] = 0x30;
		changed[5] = 0x0d;
		System.arraycopy(encoded, 6, changed, 6, 11);
		changed[17] = 0x05;
		changed[18] = 0x00;
		System.arraycopy(encoded, 17, changed, 19, encoded.length - 17);
		return changed;
	}

	/**
	 * Hides a {@code null} from NullAway, for the tests that check null handling.
	 */
	@SuppressWarnings({"NullAway", "TypeParameterUnusedInFormals"})
	private static <T> @Nullable T nullValue() {
		return null;
	}

	/**
	 * One edge of the degenerate-key rule's band: the coefficient value just inside the band and the adjacent value
	 * just outside it.
	 */
	private record BandEdge(int inside,
													int outside) {
	}

	/**
	 * A decoder that records its calls and returns a fixed key or throws a fixed exception.
	 */
	private static final class RecordingDecoder implements MlDsaPublicKeys.PublicKeyDecoder {
		private final @Nullable PublicKey key;
		private final @Nullable Exception failure;
		private final @NonNull AtomicInteger calls = new AtomicInteger();
		private volatile @Nullable String lastName;
		private volatile byte @Nullable [] lastEncoding;

		private RecordingDecoder(@Nullable PublicKey key,
														 @Nullable Exception failure) {
			this.key = key;
			this.failure = failure;
		}

		private static @NonNull RecordingDecoder returning(@Nullable PublicKey key) {
			return new RecordingDecoder(key, null);
		}

		private static @NonNull RecordingDecoder throwing(@NonNull Exception failure) {
			return new RecordingDecoder(null, failure);
		}

		@Override
		@SuppressWarnings("NullAway")
		public @NonNull PublicKey decode(@NonNull String standardName,
																		 byte @NonNull [] encoded) throws GeneralSecurityException {
			this.calls.incrementAndGet();
			this.lastName = standardName;
			this.lastEncoding = encoded.clone();
			Exception thrown = this.failure;
			if (thrown instanceof GeneralSecurityException security)
				throw security;
			if (thrown instanceof RuntimeException runtime)
				throw runtime;
			return this.key;
		}

		private int getCalls() {
			return this.calls.get();
		}

		private @Nullable String getLastName() {
			return this.lastName;
		}

		private byte @Nullable [] getLastEncoding() {
			return this.lastEncoding;
		}
	}

	/**
	 * A key whose {@code getEncoded()} returns its own array, so a caller that keeps it sees later changes.
	 */
	@SuppressWarnings("serial")
	private static final class SharingKey implements PublicKey {
		private final byte @NonNull [] encoded;

		private SharingKey(byte @NonNull [] encoded) {
			this.encoded = encoded;
		}

		@Override
		public @NonNull String getAlgorithm() {
			return "ML-DSA";
		}

		@Override
		public @NonNull String getFormat() {
			return "X.509";
		}

		@Override
		public byte @NonNull [] getEncoded() {
			return this.encoded;
		}
	}

	/**
	 * A key that counts reads of its format and encoding, and can throw from either.
	 */
	@SuppressWarnings("serial")
	private static final class CountingKey implements PublicKey {
		private final @NonNull String format;
		private final byte @NonNull [] encoded;
		private final @Nullable RuntimeException formatFailure;
		private final @Nullable RuntimeException encodingFailure;
		private final @NonNull AtomicInteger formatReads = new AtomicInteger();
		private final @NonNull AtomicInteger encodingReads = new AtomicInteger();

		private CountingKey(@NonNull String format,
												byte @NonNull [] encoded,
												@Nullable RuntimeException formatFailure,
												@Nullable RuntimeException encodingFailure) {
			this.format = format;
			this.encoded = encoded.clone();
			this.formatFailure = formatFailure;
			this.encodingFailure = encodingFailure;
		}

		@NonNull
		private List<@NonNull Integer> getReads() {
			return List.of(this.formatReads.get(), this.encodingReads.get());
		}

		@Override
		public @NonNull String getAlgorithm() {
			return "ML-DSA";
		}

		@Override
		public @NonNull String getFormat() {
			this.formatReads.incrementAndGet();
			RuntimeException failure = this.formatFailure;
			if (failure != null)
				throw failure;
			return this.format;
		}

		@Override
		public byte @NonNull [] getEncoded() {
			this.encodingReads.incrementAndGet();
			RuntimeException failure = this.encodingFailure;
			if (failure != null)
				throw failure;
			return this.encoded.clone();
		}

		@Override
		public @NonNull String toString() {
			return "CountingKey{format=" + this.format + "}";
		}
	}
}
