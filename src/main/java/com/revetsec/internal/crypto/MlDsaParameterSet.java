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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * An ML-DSA parameter set (NIST's ML-DSA standard; RFC 9881; RFC 9964): its JCA standard name, its row count k, its
 * exact public-key and signature lengths and the DER prefix of its SubjectPublicKeyInfo (RFC 9881 section 4: the
 * algorithm identifier with absent parameters, then a BIT STRING with no unused bits). Revetsec implements no ML-DSA
 * arithmetic; these facts let it check encodings exactly before any JCA call.
 * <p>
 * Every ML-DSA lookup in the JCA uses {@link #getStandardName()}, the parameter set's own name. The family name
 * {@link #FAMILY_NAME} is only ever compared with the algorithm a key reports: an engine looked up by the family name
 * would accept a key of any parameter set.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Immutable
public enum MlDsaParameterSet {
	/**
	 * ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17): k = 4, a 1,312-byte public key and 2,420-byte signatures.
	 */
	ML_DSA_44("ML-DSA-44", 4, 2_420, "30820532300b06096086480165030403110382052100"),
	/**
	 * ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18): k = 6, a 1,952-byte public key and 3,309-byte signatures.
	 */
	ML_DSA_65("ML-DSA-65", 6, 3_309, "308207b2300b0609608648016503040312038207a100"),
	/**
	 * ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19): k = 8, a 2,592-byte public key and 4,627-byte signatures.
	 */
	ML_DSA_87("ML-DSA-87", 8, 4_627, "30820a32300b060960864801650304031303820a2100");

	/**
	 * The JCA key algorithm name that the JDK's ML-DSA keys report for every parameter set. It is never used to look
	 * up an engine.
	 */
	public static final @NonNull String FAMILY_NAME = "ML-DSA";

	/**
	 * The length of the seed rho that precedes the packed t1 rows in a public key.
	 */
	private static final int SEED_LENGTH = 32;

	/**
	 * The length of one packed t1 row: 256 coefficients of 10 bits each.
	 */
	private static final int PACKED_ROW_LENGTH = 320;

	@NonNull
	private final String standardName;
	private final int rows;
	private final int signatureLength;
	/**
	 * The 22-byte SubjectPublicKeyInfo prefix; never exposed or written after construction.
	 */
	@SuppressWarnings("ImmutableEnumChecker") // Private, never written after construction and never exposed.
	private final byte @NonNull [] prefix;

	MlDsaParameterSet(@NonNull String standardName,
										int rows,
										int signatureLength,
										@NonNull String prefix) {
		this.standardName = standardName;
		this.rows = rows;
		this.signatureLength = signatureLength;
		this.prefix = HexFormat.of().parseHex(prefix);
	}

	/**
	 * Returns the JCA standard name of this parameter set, the only name Revetsec looks up ML-DSA engines by.
	 *
	 * @return {@code ML-DSA-44}, {@code ML-DSA-65} or {@code ML-DSA-87}
	 */
	@NonNull
	public String getStandardName() {
		return this.standardName;
	}

	/**
	 * Returns the row count k of the public matrix, which fixes the public key's length.
	 *
	 * @return 4, 6 or 8
	 */
	public int getRows() {
		return this.rows;
	}

	/**
	 * Returns the exact length of a raw public key: the 32-byte seed rho, then k packed rows of 320 bytes.
	 *
	 * @return 1,312, 1,952 or 2,592
	 */
	public int getPublicKeyLength() {
		return SEED_LENGTH + PACKED_ROW_LENGTH * this.rows;
	}

	/**
	 * Returns the exact length of a raw public key in unpadded base64url, as a JWK {@code pub} member holds it.
	 *
	 * @return 1,750, 2,603 or 3,456
	 */
	public int getPublicKeyTextLength() {
		return (4 * getPublicKeyLength() + 2) / 3;
	}

	/**
	 * Returns the exact length of a signature.
	 *
	 * @return 2,420, 3,309 or 4,627
	 */
	public int getSignatureLength() {
		return this.signatureLength;
	}

	/**
	 * Returns the exact length of this parameter set's SubjectPublicKeyInfo.
	 *
	 * @return 1,334, 1,974 or 2,614
	 */
	public int getEncodedLength() {
		return this.prefix.length + getPublicKeyLength();
	}

	/**
	 * Encodes a raw public key as this parameter set's SubjectPublicKeyInfo.
	 *
	 * @param publicKey the raw public key; not modified
	 * @return the prefix followed by the key, as a new array
	 * @throws IllegalArgumentException unless {@code publicKey} has exactly this parameter set's length
	 */
	public byte @NonNull [] encode(byte @NonNull [] publicKey) {
		requireNonNull(publicKey);

		if (publicKey.length != getPublicKeyLength())
			throw new IllegalArgumentException("An ML-DSA public key must have its parameter set's length.");

		byte[] encoded = Arrays.copyOf(this.prefix, getEncodedLength());
		System.arraycopy(publicKey, 0, encoded, this.prefix.length, publicKey.length);
		return encoded;
	}

	/**
	 * Returns a copy of the raw public key that an encoding of this parameter set holds.
	 *
	 * @param encoded the SubjectPublicKeyInfo; not modified
	 * @return the raw public key, as a new array
	 * @throws IllegalArgumentException unless {@link #isEncoding(byte[])} holds for {@code encoded}
	 */
	public byte @NonNull [] rawPublicKey(byte @NonNull [] encoded) {
		requireNonNull(encoded);

		if (!isEncoding(encoded))
			throw new IllegalArgumentException("The encoding is not this ML-DSA parameter set's public key.");

		return Arrays.copyOfRange(encoded, this.prefix.length, encoded.length);
	}

	/**
	 * Returns whether {@code encoded} is exactly a SubjectPublicKeyInfo of this parameter set: exactly its length, and
	 * its prefix byte for byte, so absent algorithm parameters and a BIT STRING with no unused bits. The raw key itself
	 * is not examined.
	 *
	 * @param encoded the candidate encoding, or {@code null}; not modified
	 * @return {@code true} only for an exact encoding of this parameter set
	 */
	public boolean isEncoding(byte @Nullable [] encoded) {
		if (encoded == null || encoded.length != getEncodedLength())
			return false;

		// Compared on a copy of the prefix range, through the one constant-time comparison (R10).
		return ConstantTime.isEqual(this.prefix, Arrays.copyOf(encoded, this.prefix.length));
	}

	/**
	 * Returns the parameter set whose exact SubjectPublicKeyInfo {@code encoded} is.
	 *
	 * @param encoded the candidate encoding; not modified
	 * @return the parameter set, or empty if {@code encoded} is no parameter set's exact encoding
	 */
	@NonNull
	public static Optional<@NonNull MlDsaParameterSet> findByEncoded(byte @NonNull [] encoded) {
		requireNonNull(encoded);

		for (MlDsaParameterSet set : values())
			if (set.isEncoding(encoded))
				return Optional.of(set);

		return Optional.empty();
	}
}
