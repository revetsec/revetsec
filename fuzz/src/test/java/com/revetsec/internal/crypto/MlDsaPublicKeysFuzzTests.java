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

import com.code_intelligence.jazzer.junit.FuzzTest;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Coverage-guided checks for the ML-DSA public-key policy in {@link MlDsaPublicKeys} and the encodings in
 * {@link MlDsaParameterSet} (RFC 9881 section 4; RFC 9964 section 3), against an oracle written here:
 * <ul>
 *   <li>its own table of each parameter set's row count, raw public-key length and object identifier, and its own
 *   DER writer for the SubjectPublicKeyInfo (an AlgorithmIdentifier of the bare object identifier, without
 *   parameters, and the raw key as a BIT STRING with no unused bits);</li>
 *   <li>its own reading of the packed {@code t1} coefficients: the octets after the 32-octet seed as one
 *   little-endian {@link BigInteger}, coefficient {@code i} being bits {@code 10i} to {@code 10i + 9}, counted in the
 *   band when it lies from 0 to 63, from 449 to 575 or from 960 to 1,023, the key degenerate when at least half
 *   are;</li>
 *   <li>its own runtime check: the parameter set's {@code KeyFactory}, found with no provider argument, decodes the
 *   encoding to a key that reports format {@code X.509} and exactly that encoding.</li>
 * </ul>
 * {@code fromRaw} applies the degenerate rule after the length and before the runtime, as {@code JwkParser}'s weak-key
 * rule precedes its runtime rule, so a degenerate key is {@code WEAK} whether or not the runtime could decode it.
 * <p>
 * Seeds come from {@code com.revetsec.FuzzSeedGenerator}: keys that Bouncy Castle derives from fixed seeds, keys whose
 * {@code t1} sits on each side of the degenerate rule's boundaries (63 against 64, 449 against 448, 575 against 576
 * and 960 against 959; half the coefficients against one fewer), lengths one octet off, and SubjectPublicKeyInfo
 * encodings with another object identifier, algorithm parameters, unused bits or a missing octet.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public class MlDsaPublicKeysFuzzTests {
	private static final List<SetFacts> SETS = List.of(new SetFacts("ML-DSA-44", 4, 17),
			new SetFacts("ML-DSA-65", 6, 18), new SetFacts("ML-DSA-87", 8, 19));
	private static final String LENGTH_MESSAGE = "An ML-DSA public key must have its parameter set's length.";
	private static final String ENCODING_MESSAGE = "The encoding is not this ML-DSA parameter set's public key.";

	/**
	 * The input's first octet selects a parameter set (its value modulo 3, in the order ML-DSA-44, ML-DSA-65,
	 * ML-DSA-87); the rest is read twice:
	 * <ul>
	 *   <li>as that set's raw public key: {@code isDegenerate} agrees with the oracle or refuses a wrong length with
	 *   {@link IllegalArgumentException}; {@code requireNotDegenerate} refuses a wrong length as {@code MALFORMED} and a
	 *   degenerate key as {@code WEAK}; {@code encode} gives the oracle's SubjectPublicKeyInfo, which only this set
	 *   recognizes and whose raw key reads back; {@code fromRaw} refuses a wrong length as {@code MALFORMED} and a
	 *   degenerate key as {@code WEAK}, and otherwise returns a key with exactly that encoding where the oracle's runtime
	 *   check passes, and {@code UNAVAILABLE} where it fails;</li>
	 *   <li>as a candidate SubjectPublicKeyInfo: {@code findByEncoded}, {@code isEncoding} and {@code rawPublicKey}
	 *   agree with the oracle's exact length and prefix, and {@code findEncoded}, {@code isEncodedAs} and
	 *   {@code isSameKey} accept a key that reports it only when the format is {@code X.509} and the encoding is
	 *   exactly some set's.</li>
	 * </ul>
	 * No call modifies its input.
	 *
	 * @param input the fuzzed selector and key
	 */
	@FuzzTest(maxDuration = "5m")
	public void publicKeyChecksAgreeWithAnIndependentOracle(byte @NonNull [] input) {
		if (input.length == 0)
			return;

		int selector = (input[0] & 0xFF) % SETS.size();
		MlDsaParameterSet set = MlDsaParameterSet.values()[selector];
		SetFacts facts = SETS.get(selector);
		byte[] body = Arrays.copyOfRange(input, 1, input.length);
		byte[] original = body.clone();

		Assertions.assertEquals(facts.name, set.getStandardName(), "the parameter sets are in another order");
		requireRawKeyAgreement(set, facts, body);
		requireEncodingAgreement(body);
		Assertions.assertArrayEquals(original, body, "a check modified its input");
	}

	private static void requireRawKeyAgreement(@NonNull MlDsaParameterSet set,
																						 @NonNull SetFacts facts,
																						 byte @NonNull [] raw) {
		if (raw.length != facts.publicKeyLength()) {
			Assertions.assertEquals(LENGTH_MESSAGE, Assertions.assertThrows(IllegalArgumentException.class,
					() -> MlDsaPublicKeys.isDegenerate(set, raw)).getMessage(), "isDegenerate's length refusal");
			Assertions.assertThrows(IllegalArgumentException.class, () -> set.encode(raw), "encode took a wrong length");
			Assertions.assertEquals(KeyRejectedException.Kind.MALFORMED, Assertions.assertThrows(
					KeyRejectedException.class, () -> MlDsaPublicKeys.requireNotDegenerate(set, raw)).getKind(),
					"requireNotDegenerate's length refusal");
			Assertions.assertEquals(KeyRejectedException.Kind.MALFORMED, Assertions.assertThrows(
					KeyRejectedException.class, () -> MlDsaPublicKeys.fromRaw(set, raw)).getKind(),
					"fromRaw's length refusal");
			return;
		}

		boolean degenerate = facts.isDegenerate(raw);
		Assertions.assertEquals(degenerate, MlDsaPublicKeys.isDegenerate(set, raw), "the degenerate verdict");

		if (degenerate)
			Assertions.assertEquals(KeyRejectedException.Kind.WEAK, Assertions.assertThrows(KeyRejectedException.class,
					() -> MlDsaPublicKeys.requireNotDegenerate(set, raw)).getKind(), "a degenerate key was not WEAK");
		else
			Assertions.assertDoesNotThrow(() -> MlDsaPublicKeys.requireNotDegenerate(set, raw), "a sound key was refused");

		byte[] encoded = facts.subjectPublicKeyInfo(raw);
		Assertions.assertArrayEquals(encoded, set.encode(raw), "encode differs from the oracle's DER");
		Assertions.assertEquals(Optional.of(set), MlDsaParameterSet.findByEncoded(encoded), "findByEncoded");
		Assertions.assertArrayEquals(raw, set.rawPublicKey(encoded), "rawPublicKey");

		for (MlDsaParameterSet other : MlDsaParameterSet.values())
			Assertions.assertEquals(other == set, other.isEncoding(encoded), "isEncoding");

		if (degenerate) {
			Assertions.assertEquals(KeyRejectedException.Kind.WEAK, Assertions.assertThrows(KeyRejectedException.class,
					() -> MlDsaPublicKeys.fromRaw(set, raw)).getKind(), "fromRaw took a degenerate key");
			return;
		}

		PublicKey key;

		try {
			key = MlDsaPublicKeys.fromRaw(set, raw);
		} catch (KeyRejectedException e) {
			Assertions.assertEquals(KeyRejectedException.Kind.UNAVAILABLE, e.getKind(), "fromRaw's refusal");
			Assertions.assertFalse(runtimeDecodesExactly(facts.name, encoded), "fromRaw refused a key the runtime decodes");
			return;
		}

		Assertions.assertTrue(runtimeDecodesExactly(facts.name, encoded), "fromRaw accepted a key the runtime refuses");
		Assertions.assertEquals("X.509", key.getFormat(), "the decoded key's format");
		Assertions.assertArrayEquals(encoded, key.getEncoded(), "the decoded key's encoding");
		Assertions.assertTrue(MlDsaPublicKeys.isEncodedAs(set, key), "the decoded key is not its set's encoding");
		Assertions.assertTrue(MlDsaPublicKeys.isSameKey(key, new StubKey("X.509", encoded)),
				"the decoded key differs from its own encoding");
	}

	private static void requireEncodingAgreement(byte @NonNull [] encoded) {
		MlDsaParameterSet expected = null;

		for (int index = 0; index < SETS.size(); ++index)
			if (SETS.get(index).isEncoding(encoded))
				expected = MlDsaParameterSet.values()[index];

		Assertions.assertEquals(Optional.ofNullable(expected), MlDsaParameterSet.findByEncoded(encoded), "findByEncoded");

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			Assertions.assertEquals(set == expected, set.isEncoding(encoded), "isEncoding");

			if (set == expected)
				Assertions.assertArrayEquals(Arrays.copyOfRange(encoded, SetFacts.PREFIX_LENGTH, encoded.length),
						set.rawPublicKey(encoded), "rawPublicKey");
			else
				Assertions.assertEquals(ENCODING_MESSAGE, Assertions.assertThrows(IllegalArgumentException.class,
						() -> set.rawPublicKey(encoded)).getMessage(), "rawPublicKey took another set's encoding");

			Assertions.assertEquals(set == expected, MlDsaPublicKeys.isEncodedAs(set, new StubKey("X.509", encoded)),
					"isEncodedAs");
			Assertions.assertFalse(MlDsaPublicKeys.isEncodedAs(set, new StubKey("RAW", encoded)),
					"isEncodedAs took another format");
		}

		Optional<byte[]> found = MlDsaPublicKeys.findEncoded(new StubKey("X.509", encoded));
		Assertions.assertEquals(expected != null, found.isPresent(), "findEncoded");
		found.ifPresent(copy -> Assertions.assertArrayEquals(encoded, copy, "findEncoded's copy"));
		Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(new StubKey(null, encoded)),
				"findEncoded took a key without a format");
		Assertions.assertEquals(Optional.empty(), MlDsaPublicKeys.findEncoded(new StubKey("X.509", null)),
				"findEncoded took a key without an encoding");
		Assertions.assertEquals(expected != null, MlDsaPublicKeys.isSameKey(new StubKey("X.509", encoded),
				new StubKey("X.509", encoded.clone())), "isSameKey for equal encodings");
		Assertions.assertFalse(MlDsaPublicKeys.isSameKey(new StubKey("X.509", encoded), null), "isSameKey with null");
	}

	/**
	 * Whether the runtime's own {@code KeyFactory} for {@code name} decodes {@code encoded} to a key that reports
	 * format {@code X.509} and exactly that encoding.
	 */
	private static boolean runtimeDecodesExactly(@NonNull String name,
																							 byte @NonNull [] encoded) {
		try {
			PublicKey key = KeyFactory.getInstance(name).generatePublic(new X509EncodedKeySpec(encoded.clone()));
			return "X.509".equals(key.getFormat()) && Arrays.equals(encoded, key.getEncoded());
		} catch (GeneralSecurityException | RuntimeException e) {
			return false;
		}
	}

	/**
	 * One parameter set as the oracle knows it.
	 */
	@Immutable
	private static final class SetFacts {
		/**
		 * The length of every set's DER prefix: the SubjectPublicKeyInfo header, the AlgorithmIdentifier and the BIT
		 * STRING header with its unused-bits octet.
		 */
		private static final int PREFIX_LENGTH = 22;
		private static final int SEED_LENGTH = 32;
		private static final int COEFFICIENTS_PER_ROW = 256;
		// The band of the degenerate rule: from 0 to 63, from 449 to 575 and from 960 to 1,023.
		private static final int LOWER_BAND_LAST = 63;
		private static final int MIDDLE_BAND_FIRST = 449;
		private static final int MIDDLE_BAND_LAST = 575;
		private static final int UPPER_BAND_FIRST = 960;

		private final String name;
		private final int rows;
		private final byte[] prefix;

		private SetFacts(@NonNull String name,
										 int rows,
										 int lastArc) {
			this.name = name;
			this.rows = rows;
			byte[] algorithm = der(0x30, der(0x06, objectIdentifier(2, 16, 840, 1, 101, 3, 4, 3, lastArc)));
			int publicKeyLength = SEED_LENGTH + rows * COEFFICIENTS_PER_ROW * 10 / 8;
			byte[] encoded = der(0x30, concat(algorithm, der(0x03, new byte[1 + publicKeyLength])));
			this.prefix = Arrays.copyOf(encoded, encoded.length - publicKeyLength);
			Assertions.assertEquals(PREFIX_LENGTH, this.prefix.length, "the oracle's prefix length");
		}

		private int publicKeyLength() {
			return SEED_LENGTH + this.rows * COEFFICIENTS_PER_ROW * 10 / 8;
		}

		private byte @NonNull [] subjectPublicKeyInfo(byte @NonNull [] raw) {
			return concat(this.prefix, raw);
		}

		private boolean isEncoding(byte @NonNull [] encoded) {
			return encoded.length == PREFIX_LENGTH + publicKeyLength()
					&& Arrays.equals(this.prefix, Arrays.copyOf(encoded, PREFIX_LENGTH));
		}

		/**
		 * ML-DSA's public-key decoding ({@code pkDecode}), read bit by bit: {@code t1} is the octets after the seed as
		 * one little-endian integer, and coefficient {@code i} is its bits {@code 10i} to {@code 10i + 9}.
		 */
		private boolean isDegenerate(byte @NonNull [] raw) {
			byte[] bigEndian = new byte[raw.length - SEED_LENGTH];

			for (int index = 0; index < bigEndian.length; ++index)
				bigEndian[index] = raw[raw.length - 1 - index];

			BigInteger packed = new BigInteger(1, bigEndian);
			int coefficients = this.rows * COEFFICIENTS_PER_ROW;
			int inBand = 0;

			for (int index = 0; index < coefficients; ++index) {
				int coefficient = 0;

				for (int bit = 0; bit < 10; ++bit)
					if (packed.testBit(10 * index + bit))
						coefficient |= 1 << bit;

				if (coefficient <= LOWER_BAND_LAST || coefficient >= UPPER_BAND_FIRST
						|| (coefficient >= MIDDLE_BAND_FIRST && coefficient <= MIDDLE_BAND_LAST))
					++inBand;
			}

			return 2 * inBand >= coefficients;
		}

		/**
		 * X.690 section 8.19: the first two arcs in one subidentifier, then each arc in base 128, high bit set on every
		 * octet but the last.
		 */
		private static byte @NonNull [] objectIdentifier(int @NonNull ... arcs) {
			ByteArrayOutputStream octets = new ByteArrayOutputStream();

			for (int index = 1; index < arcs.length; ++index) {
				int subidentifier = index == 1 ? arcs[0] * 40 + arcs[1] : arcs[index];
				int shift = 28;

				while (shift > 0 && (subidentifier >>> shift) == 0)
					shift -= 7;

				for (; shift > 0; shift -= 7)
					octets.write(0x80 | ((subidentifier >>> shift) & 0x7F));

				octets.write(subidentifier & 0x7F);
			}

			return octets.toByteArray();
		}

		/**
		 * X.690 section 8.1: a tag, a definite length in the short or long form, then the content.
		 */
		private static byte @NonNull [] der(int tag,
																				byte @NonNull [] content) {
			ByteArrayOutputStream octets = new ByteArrayOutputStream();
			octets.write(tag);

			if (content.length < 0x80) {
				octets.write(content.length);
			} else {
				int lengthOctets = content.length < 0x100 ? 1 : content.length < 0x10000 ? 2 : 3;
				octets.write(0x80 | lengthOctets);

				for (int index = lengthOctets - 1; index >= 0; --index)
					octets.write((content.length >>> (8 * index)) & 0xFF);
			}

			octets.writeBytes(content);
			return octets.toByteArray();
		}

		private static byte @NonNull [] concat(byte @NonNull [] first,
																					 byte @NonNull [] second) {
			byte[] joined = Arrays.copyOf(first, first.length + second.length);
			System.arraycopy(second, 0, joined, first.length, second.length);
			return joined;
		}
	}

	/**
	 * A public key that reports a chosen format and encoding, as a key from another provider might.
	 */
	@Immutable
	private static final class StubKey implements PublicKey {
		private static final long serialVersionUID = 1L;

		private final String format;
		private final byte[] encoded;

		private StubKey(@Nullable String format,
										byte @Nullable [] encoded) {
			this.format = format;
			this.encoded = encoded == null ? null : encoded.clone();
		}

		@Override
		public @NonNull String getAlgorithm() {
			return "ML-DSA";
		}

		@Override
		public @Nullable String getFormat() {
			return this.format;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			return this.encoded == null ? null : this.encoded.clone();
		}
	}
}
