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

import com.revetsec.internal.jose.RfcMlDsaExamples;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * The ML-DSA parameter-set table and its exact encodings (NIST's ML-DSA standard section 4, table 2; RFC 9881
 * sections 2 and 4; RFC 9964 section 5).
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class MlDsaParameterSetTests {
	private record Row(@NonNull MlDsaParameterSet set, @NonNull String name, int rows, int publicKeyLength,
										 int publicKeyTextLength, int signatureLength, int encodedLength, @NonNull String prefix,
										 @NonNull String oid) {
	}

	// Written out from the standards, not computed from the constants under test.
	private static final List<Row> TABLE = List.of(
			new Row(MlDsaParameterSet.ML_DSA_44, "ML-DSA-44", 4, 1_312, 1_750, 2_420, 1_334,
					"30820532300b06096086480165030403110382052100", "2.16.840.1.101.3.4.3.17"),
			new Row(MlDsaParameterSet.ML_DSA_65, "ML-DSA-65", 6, 1_952, 2_603, 3_309, 1_974,
					"308207b2300b0609608648016503040312038207a100", "2.16.840.1.101.3.4.3.18"),
			new Row(MlDsaParameterSet.ML_DSA_87, "ML-DSA-87", 8, 2_592, 3_456, 4_627, 2_614,
					"30820a32300b060960864801650304031303820a2100", "2.16.840.1.101.3.4.3.19"));

	@Test
	void theConstantsAreTheStandardsTable() {
		Assertions.assertEquals(List.of(MlDsaParameterSet.values()), TABLE.stream().map(Row::set).toList());
		Assertions.assertEquals("ML-DSA", MlDsaParameterSet.FAMILY_NAME);

		for (Row row : TABLE) {
			MlDsaParameterSet set = row.set();
			Assertions.assertEquals(row.name(), set.getStandardName());
			Assertions.assertEquals(row.rows(), set.getRows());
			Assertions.assertEquals(row.publicKeyLength(), set.getPublicKeyLength());
			Assertions.assertEquals(row.publicKeyTextLength(), set.getPublicKeyTextLength());
			Assertions.assertEquals(row.signatureLength(), set.getSignatureLength());
			Assertions.assertEquals(row.encodedLength(), set.getEncodedLength());
			// The text length is that of unpadded base64url.
			Assertions.assertEquals(row.publicKeyTextLength(), java.util.Base64.getUrlEncoder().withoutPadding()
					.encodeToString(new byte[row.publicKeyLength()]).length());

			byte[] encoded = set.encode(new byte[row.publicKeyLength()]);
			Assertions.assertEquals(row.prefix(), HexFormat.of().formatHex(Arrays.copyOf(encoded, 22)));
		}
	}

	@Test
	void eachPrefixIsTheDerOfItsSubjectPublicKeyInfo() {
		for (Row row : TABLE) {
			byte[] encoded = row.set().encode(new byte[row.publicKeyLength()]);
			Der outer = Der.read(encoded, 0);
			Assertions.assertEquals(0x30, outer.tag(), row.name());
			Assertions.assertEquals(encoded.length, outer.end(), row.name());

			Der algorithm = Der.read(encoded, outer.contentStart());
			Assertions.assertEquals(0x30, algorithm.tag(), row.name());
			Der oid = Der.read(encoded, algorithm.contentStart());
			Assertions.assertEquals(0x06, oid.tag(), row.name());
			Assertions.assertEquals(row.oid(), Der.objectIdentifier(Arrays.copyOfRange(encoded, oid.contentStart(),
					oid.end())), row.name());
			// RFC 9881 section 2: the parameters are absent, so the identifier holds the OID alone.
			Assertions.assertEquals(algorithm.end(), oid.end(), row.name());

			Der bits = Der.read(encoded, algorithm.end());
			Assertions.assertEquals(0x03, bits.tag(), row.name());
			Assertions.assertEquals(encoded.length, bits.end(), row.name());
			Assertions.assertEquals(0, encoded[bits.contentStart()], row.name() + ": no unused bits");
			Assertions.assertEquals(row.publicKeyLength(), bits.end() - bits.contentStart() - 1, row.name());
			Assertions.assertEquals(22, bits.contentStart() + 1, row.name());
		}
	}

	@SuppressWarnings("NullAway") // Deliberate required-argument misuse.
	@Test
	void encodeAndRawPublicKeyAcceptOnlyTheExactLength() {
		for (Row row : TABLE) {
			MlDsaParameterSet set = row.set();

			for (int length = 0; length <= row.encodedLength() + 2; ++length) {
				int currentLength = length;

				if (length == row.publicKeyLength())
					Assertions.assertEquals(row.encodedLength(), set.encode(new byte[length]).length);
				else
					Assertions.assertThrows(IllegalArgumentException.class, () -> set.encode(new byte[currentLength]),
							row.name() + " raw length " + length);

				byte[] candidate = Arrays.copyOf(set.encode(new byte[row.publicKeyLength()]), length);

				if (length == row.encodedLength())
					Assertions.assertEquals(row.publicKeyLength(), set.rawPublicKey(candidate).length);
				else
					Assertions.assertThrows(IllegalArgumentException.class, () -> set.rawPublicKey(candidate),
							row.name() + " encoded length " + length);
			}
		}

		Assertions.assertThrows(NullPointerException.class, () -> MlDsaParameterSet.ML_DSA_44.encode(nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaParameterSet.ML_DSA_44.rawPublicKey(nullValue()));
		Assertions.assertThrows(NullPointerException.class, () -> MlDsaParameterSet.findByEncoded(nullValue()));
	}

	@Test
	void encodeAndRawPublicKeyRoundTripWithCopies() {
		byte[] raw = MlDsaTestKeys.base64Url(RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY);
		byte[] original = raw.clone();
		byte[] encoded = MlDsaParameterSet.ML_DSA_65.encode(raw);
		Assertions.assertArrayEquals(original, raw, "encode leaves its input unchanged");

		raw[0] ^= 1;
		Assertions.assertArrayEquals(original, Arrays.copyOfRange(encoded, 22, encoded.length), "encode copies");

		byte[] copy = MlDsaParameterSet.ML_DSA_65.rawPublicKey(encoded);
		Assertions.assertArrayEquals(original, copy);
		copy[0] ^= 1;
		Assertions.assertArrayEquals(original, MlDsaParameterSet.ML_DSA_65.rawPublicKey(encoded), "rawPublicKey copies");
		Assertions.assertEquals(Optional.of(MlDsaParameterSet.ML_DSA_65), MlDsaParameterSet.findByEncoded(encoded));
	}

	@Test
	void onlyExactEncodingsAreRecognized() {
		for (Row row : TABLE) {
			MlDsaParameterSet set = row.set();
			byte[] exact = set.encode(new byte[row.publicKeyLength()]);
			Assertions.assertTrue(set.isEncoding(exact));
			Assertions.assertEquals(Optional.of(set), MlDsaParameterSet.findByEncoded(exact));

			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					Assertions.assertFalse(other.isEncoding(exact), other + " on " + set);

			List<byte[]> refusals = List.of(
					Arrays.copyOf(exact, exact.length - 1),
					Arrays.copyOf(exact, exact.length + 1),
					withNullParameters(row),
					withUnusedBit(exact),
					new byte[exact.length]);

			for (byte[] refusal : refusals) {
				Assertions.assertFalse(set.isEncoding(refusal), row.name());
				Assertions.assertEquals(Optional.empty(), MlDsaParameterSet.findByEncoded(refusal), row.name());
			}
		}

		// A prefix of one set over a body of another set's length.
		byte[] mixed = concatenate(Arrays.copyOf(MlDsaParameterSet.ML_DSA_44.encode(new byte[1_312]), 22),
				new byte[1_952]);
		Assertions.assertEquals(Optional.empty(), MlDsaParameterSet.findByEncoded(mixed));
		Assertions.assertFalse(MlDsaParameterSet.ML_DSA_44.isEncoding(null));

		for (TestJwk.Fixture fixture : List.of(TestJwk.Fixture.IDP_SIGNING_RSA_2048, TestJwk.Fixture.IDP_SIGNING_EC_P256,
				TestJwk.Fixture.ED25519))
			Assertions.assertEquals(Optional.empty(), MlDsaParameterSet.findByEncoded(
					fixture.getPublicKey().getEncoded()), fixture.name());
	}

	private static byte @NonNull [] withNullParameters(@NonNull Row row) {
		// The same key, with the explicit NULL parameters RFC 9881 section 2 forbids.
		byte[] oid = HexFormat.of().parseHex(row.prefix().substring(12, 34));
		byte[] algorithm = Der.encode(0x30, concatenate(oid, new byte[] {0x05, 0x00}));
		byte[] bits = Der.encode(0x03, concatenate(new byte[] {0}, new byte[row.publicKeyLength()]));
		return Der.encode(0x30, concatenate(algorithm, bits));
	}

	private static byte @NonNull [] withUnusedBit(byte @NonNull [] exact) {
		byte[] copy = exact.clone();
		copy[21] = 1;
		return copy;
	}

	private static byte @NonNull [] concatenate(byte @NonNull [] first,
																							byte @NonNull [] second) {
		byte[] joined = Arrays.copyOf(first, first.length + second.length);
		System.arraycopy(second, 0, joined, first.length, second.length);
		return joined;
	}

	/**
	 * Hides a {@code null} from NullAway, for the tests that check null handling.
	 */
	@SuppressWarnings({"NullAway", "TypeParameterUnusedInFormals"})
	private static <T> @Nullable T nullValue() {
		return null;
	}

	/**
	 * One DER element's header: its tag, where its content starts and where it ends. Definite lengths only.
	 */
	private record Der(int tag, int contentStart, int end) {
		static @NonNull Der read(byte @NonNull [] input,
														 int offset) {
			int tag = input[offset] & 0xFF;
			int first = input[offset + 1] & 0xFF;

			if (first < 0x80)
				return new Der(tag, offset + 2, offset + 2 + first);

			int count = first & 0x7F;
			int length = 0;

			for (int index = 0; index < count; ++index)
				length = (length << 8) | (input[offset + 2 + index] & 0xFF);

			// Minimal DER length: the long form only from 128, without a leading zero octet.
			Assertions.assertTrue(length >= 0x80 && (input[offset + 2] & 0xFF) != 0);
			return new Der(tag, offset + 2 + count, offset + 2 + count + length);
		}

		static byte @NonNull [] encode(int tag,
																	 byte @NonNull [] content) {
			ByteArrayOutputStream output = new ByteArrayOutputStream();
			output.write(tag);

			if (content.length < 0x80) {
				output.write(content.length);
			} else {
				byte[] length = BigInteger.valueOf(content.length).toByteArray();
				int start = length[0] == 0 ? 1 : 0;
				output.write(0x80 | (length.length - start));
				output.write(length, start, length.length - start);
			}

			output.write(content, 0, content.length);
			return output.toByteArray();
		}

		static @NonNull String objectIdentifier(byte @NonNull [] content) {
			StringBuilder text = new StringBuilder();
			long value = 0;
			boolean first = true;

			for (byte octet : content) {
				value = (value << 7) | (octet & 0x7F);

				if ((octet & 0x80) == 0) {
					if (first) {
						text.append(value / 40).append('.').append(value % 40);
						first = false;
					} else {
						text.append('.').append(value);
					}

					value = 0;
				}
			}

			return text.toString();
		}
	}

	@Test
	void theRfcKeysAreExactlyTheirSetsLength() {
		Assertions.assertEquals(1_312, MlDsaTestKeys.base64Url(RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY).length);
		Assertions.assertEquals(1_952, MlDsaTestKeys.base64Url(RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY).length);
		Assertions.assertEquals(2_592, MlDsaTestKeys.base64Url(RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY).length);
	}
}
