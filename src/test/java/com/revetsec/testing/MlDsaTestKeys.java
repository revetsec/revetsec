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

package com.revetsec.testing;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.Security;
import java.util.Base64;
import java.util.Random;

import static java.util.Objects.requireNonNull;

/**
 * ML-DSA keys and signatures for tests, from Bouncy Castle's lightweight API, which works on every JDK and does not go
 * through the JCA. Signing here is deterministic (no randomness is supplied), so the same seed and message always give
 * the same signature; tests of main code's signing compare by verification instead.
 * <p>
 * {@link #installBouncyCastleLast()} adds Bouncy Castle's JCA provider at the end of the provider list, for tests that
 * need main code's own JCA path on a runtime without ML-DSA. Such tests must be serialized with
 * {@code @ResourceLock("java.security.Security")}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class MlDsaTestKeys {
	/**
	 * The algorithm name the JDK's ML-DSA keys report.
	 */
	public static final @NonNull String FAMILY_NAME = "ML-DSA";

	private static final @NonNull String X509 = "X.509";
	private static final int SEED_LENGTH = 32;
	private static final int ROW_COEFFICIENTS = 256;
	private static final int COEFFICIENT_BITS = 10;
	private static final int LARGEST_COEFFICIENT = 1_023;
	private static final int NEAR_ZERO_DISTANCE = 64;
	// The degenerate-key rule's band, written out: from 0 to 63, from 449 to 575, and from 960 to 1,023.
	private static final int LOWER_BAND_LAST = 63;
	private static final int MIDDLE_BAND_FIRST = 449;
	private static final int MIDDLE_BAND_LAST = 575;
	private static final int UPPER_BAND_FIRST = 960;
	// The filler outside the band: the 385 values from 64 to 448, then the 384 from 576 to 959.
	private static final int LOWER_FILLER_VALUES = MIDDLE_BAND_FIRST - (LOWER_BAND_LAST + 1);
	private static final int FILLER_VALUES = LOWER_FILLER_VALUES + UPPER_BAND_FIRST - (MIDDLE_BAND_LAST + 1);
	private static final long FILLER_SEED = 0x7e57L;

	private MlDsaTestKeys() {
		// Static helpers only.
	}

	/**
	 * Returns a 32-byte seed whose every byte is {@code label}.
	 *
	 * @param label the byte
	 * @return a new seed
	 */
	public static byte @NonNull [] seed(int label) {
		byte[] seed = new byte[32];
		java.util.Arrays.fill(seed, (byte) label);
		return seed;
	}

	/**
	 * Returns a number fixed for each parameter set, 0 for {@code ML-DSA-44}, 1 for {@code ML-DSA-65} and 2 for
	 * {@code ML-DSA-87}, which tests add to a seed label so that each set gets its own key. It is written out, so it
	 * never follows the enum's declaration order.
	 *
	 * @param set the parameter set
	 * @return 0, 1 or 2
	 */
	public static int number(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> 0;
			case ML_DSA_65 -> 1;
			case ML_DSA_87 -> 2;
		};
	}

	/**
	 * Returns another parameter set: {@code ML-DSA-65} for {@code ML-DSA-44}, {@code ML-DSA-87} for {@code ML-DSA-65}
	 * and {@code ML-DSA-44} for {@code ML-DSA-87}.
	 *
	 * @param set the parameter set
	 * @return the next one in that cycle
	 */
	public static @NonNull MlDsaParameterSet next(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> MlDsaParameterSet.ML_DSA_65;
			case ML_DSA_65 -> MlDsaParameterSet.ML_DSA_87;
			case ML_DSA_87 -> MlDsaParameterSet.ML_DSA_44;
		};
	}

	/**
	 * Returns the raw public key of the key pair that {@code seed} generates.
	 *
	 * @param set  the parameter set
	 * @param seed the 32-byte seed
	 * @return the raw public key
	 */
	public static byte @NonNull [] publicKey(@NonNull MlDsaParameterSet set,
																				 byte @NonNull [] seed) {
		return privateKey(set, seed).getPublicKeyParameters().getEncoded();
	}

	/**
	 * Returns the raw public key of {@code set} that holds {@code rho} and then {@code coefficients}, the {@code k}
	 * &times; 256 packed {@code t1} coefficients, 10 bits each, least-significant bit first, each written one bit at a
	 * time. No private key is behind such a key unless the coefficients come from one.
	 *
	 * @param set          the parameter set
	 * @param rho          the 32-byte seed rho
	 * @param coefficients the {@code t1} coefficients, each from 0 to 1,023
	 * @return the raw public key
	 */
	public static byte @NonNull [] packedPublicKey(@NonNull MlDsaParameterSet set,
																							 byte @NonNull [] rho,
																							 int @NonNull [] coefficients) {
		requireNonNull(set);

		if (rho.length != SEED_LENGTH || coefficients.length != set.getRows() * ROW_COEFFICIENTS)
			throw new IllegalArgumentException("The seed or the coefficient count does not fit the parameter set.");

		byte[] raw = new byte[set.getPublicKeyLength()];
		System.arraycopy(rho, 0, raw, 0, SEED_LENGTH);

		for (int index = 0; index < coefficients.length; ++index) {
			if (coefficients[index] < 0 || coefficients[index] > LARGEST_COEFFICIENT)
				throw new IllegalArgumentException("A t1 coefficient lies outside 0 to 1,023.");

			for (int bit = 0; bit < COEFFICIENT_BITS; ++bit)
				if ((coefficients[index] >>> bit & 1) != 0) {
					int position = index * COEFFICIENT_BITS + bit;
					raw[SEED_LENGTH + position / 8] |= (byte) (1 << (position % 8));
				}
		}

		return raw;
	}

	/**
	 * Returns a raw public key of {@code set} whose first {@code count} packed {@code t1} coefficients are
	 * {@code value}. Its seed rho and its other coefficients are pseudorandom, from a fixed seed for each set, and those
	 * coefficients lie from 64 to 448 or from 576 to 959, outside the band of the degenerate-key rule. Every
	 * coefficient's draw is made whatever {@code count} is, so keys that differ only in {@code count} differ only in the
	 * coefficients between the two counts.
	 *
	 * @param set   the parameter set
	 * @param value the leading coefficients' value, from 0 to 1,023
	 * @param count how many leading coefficients have that value, from 0 to {@code k} &times; 256
	 * @return the raw public key
	 */
	public static byte @NonNull [] publicKeyStartingWith(@NonNull MlDsaParameterSet set,
																												 int value,
																												 int count) {
		int total = set.getRows() * ROW_COEFFICIENTS;

		if (count < 0 || count > total)
			throw new IllegalArgumentException("The count does not fit the parameter set.");

		Random random = new Random(FILLER_SEED + number(set));
		byte[] rho = new byte[SEED_LENGTH];
		random.nextBytes(rho);
		int[] coefficients = new int[total];

		for (int index = 0; index < total; ++index) {
			int draw = random.nextInt(FILLER_VALUES);
			int filler = draw < LOWER_FILLER_VALUES ? LOWER_BAND_LAST + 1 + draw
					: MIDDLE_BAND_LAST + 1 + draw - LOWER_FILLER_VALUES;
			coefficients[index] = index < count ? value : filler;
		}

		return packedPublicKey(set, rho, coefficients);
	}

	/**
	 * Returns the {@code k} &times; 256 packed {@code t1} coefficients of a raw public key, each read one bit at a time,
	 * independently of main code.
	 *
	 * @param set the parameter set
	 * @param raw the raw public key; not modified
	 * @return the coefficients, in packing order
	 */
	public static int @NonNull [] coefficients(@NonNull MlDsaParameterSet set,
																						byte @NonNull [] raw) {
		if (raw.length != set.getPublicKeyLength())
			throw new IllegalArgumentException("The key does not have its parameter set's length.");

		int[] coefficients = new int[set.getRows() * ROW_COEFFICIENTS];

		for (int index = 0; index < coefficients.length; ++index)
			for (int bit = 0; bit < COEFFICIENT_BITS; ++bit) {
				int position = index * COEFFICIENT_BITS + bit;
				coefficients[index] |= (raw[SEED_LENGTH + position / 8] >>> (position % 8) & 1) << bit;
			}

		return coefficients;
	}

	/**
	 * Returns the number of {@code coefficients} that lie within 63 of 0 or of 1,023, the outer two parts of the
	 * degenerate-key rule's band.
	 *
	 * @param coefficients the {@code t1} coefficients
	 * @return how many lie within 63 of 0 or of 1,023
	 */
	public static int nearZeroCount(int @NonNull [] coefficients) {
		int nearZero = 0;

		for (int coefficient : coefficients)
			if (coefficient < NEAR_ZERO_DISTANCE || coefficient > LARGEST_COEFFICIENT - NEAR_ZERO_DISTANCE)
				++nearZero;

		return nearZero;
	}

	/**
	 * Returns the number of {@code coefficients} in the band of the degenerate-key rule: within 63 of 0, 512 or 1,023,
	 * that is from 0 to 63, from 449 to 575, or from 960 to 1,023.
	 *
	 * @param coefficients the {@code t1} coefficients
	 * @return how many lie in the band
	 */
	public static int inBandCount(int @NonNull [] coefficients) {
		int inBand = 0;

		for (int coefficient : coefficients)
			if (coefficient <= LOWER_BAND_LAST || (coefficient >= MIDDLE_BAND_FIRST && coefficient <= MIDDLE_BAND_LAST)
					|| coefficient >= UPPER_BAND_FIRST)
				++inBand;

		return inBand;
	}

	/**
	 * Returns the deterministic pure ML-DSA signature, with an empty context, of {@code message} under the key pair
	 * that {@code seed} generates.
	 *
	 * @param set     the parameter set
	 * @param seed    the 32-byte seed
	 * @param message the message
	 * @return the signature
	 */
	public static byte @NonNull [] sign(@NonNull MlDsaParameterSet set,
																		byte @NonNull [] seed,
																		byte @NonNull [] message) {
		MLDSASigner signer = new MLDSASigner();
		signer.init(true, privateKey(set, seed));
		signer.update(message, 0, message.length);

		try {
			return signer.generateSignature();
		} catch (org.bouncycastle.crypto.CryptoException failure) {
			throw new AssertionError("Bouncy Castle could not sign.", failure);
		}
	}

	/**
	 * Returns {@code jws} as a compact JWS whose signature is the deterministic pure ML-DSA signature of its signing
	 * input under the key pair that {@code seed} generates. The header's {@code alg} is whatever {@code jws} says.
	 *
	 * @param set  the parameter set
	 * @param seed the 32-byte seed
	 * @param jws  the header and payload
	 * @return the compact JWS
	 */
	public static @NonNull String signedJws(@NonNull MlDsaParameterSet set,
																				byte @NonNull [] seed,
																				TestJws.@NonNull Builder jws) {
		return jws.withSignature(sign(set, seed, jws.signingInput().getBytes(StandardCharsets.US_ASCII)));
	}

	/**
	 * Verifies a pure ML-DSA signature with Bouncy Castle's lightweight API, independently of the JCA.
	 *
	 * @param set       the parameter set
	 * @param publicKey the raw public key
	 * @param message   the message
	 * @param signature the signature
	 * @return whether it verifies
	 */
	public static boolean verify(@NonNull MlDsaParameterSet set,
															 byte @NonNull [] publicKey,
															 byte @NonNull [] message,
															 byte @NonNull [] signature) {
		MLDSASigner verifier = new MLDSASigner();
		verifier.init(false, new MLDSAPublicKeyParameters(parameters(set), publicKey));
		verifier.update(message, 0, message.length);
		return verifier.verifySignature(signature);
	}

	/**
	 * Returns a foreign public key that reports exactly what it is given. Its accessors return what the arguments say
	 * and no JCA provider made it.
	 *
	 * @param algorithm the algorithm it reports
	 * @param format    the format it reports, or {@code null}
	 * @param encoded   the encoding it reports (a copy on each call), or {@code null}
	 * @return the key
	 */
	public static @NonNull PublicKey foreignKey(@NonNull String algorithm,
																						 @Nullable String format,
																						 byte @Nullable [] encoded) {
		requireNonNull(algorithm);
		byte[] copy = encoded == null ? null : encoded.clone();
		return new ForeignKey(algorithm, format, copy);
	}

	/**
	 * Returns a foreign public key that reports {@code ML-DSA}, format {@code X.509} and {@code set}'s exact
	 * SubjectPublicKeyInfo of {@code publicKey}.
	 *
	 * @param set       the parameter set
	 * @param publicKey the raw public key
	 * @return the key
	 */
	public static @NonNull PublicKey encodedKey(@NonNull MlDsaParameterSet set,
																						 byte @NonNull [] publicKey) {
		return foreignKey(FAMILY_NAME, X509, set.encode(publicKey));
	}

	/**
	 * Decodes an unpadded base64url value, such as a JWK {@code pub}.
	 *
	 * @param text the base64url text
	 * @return the bytes
	 */
	public static byte @NonNull [] base64Url(@NonNull String text) {
		return Base64.getUrlDecoder().decode(text);
	}

	/**
	 * Adds Bouncy Castle's JCA provider at the end of the provider list. Closing the handle removes it again, unless it
	 * was already installed.
	 *
	 * @return the handle
	 */
	public static @NonNull Installation installBouncyCastleLast() {
		boolean added = Security.addProvider(new BouncyCastleProvider()) != -1;
		return new Installation(added);
	}

	/**
	 * Removes Bouncy Castle's JCA provider on close, if {@link #installBouncyCastleLast()} added it.
	 */
	@ThreadSafe
	public static final class Installation implements AutoCloseable {
		private final boolean added;

		private Installation(boolean added) {
			this.added = added;
		}

		@Override
		public void close() {
			if (this.added)
				Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
		}
	}

	private static @NonNull MLDSAPrivateKeyParameters privateKey(@NonNull MlDsaParameterSet set,
																															 byte @NonNull [] seed) {
		if (seed.length != 32)
			throw new IllegalArgumentException("An ML-DSA seed is 32 bytes.");

		return new MLDSAPrivateKeyParameters(parameters(set), seed);
	}

	private static @NonNull MLDSAParameters parameters(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> MLDSAParameters.ml_dsa_44;
			case ML_DSA_65 -> MLDSAParameters.ml_dsa_65;
			case ML_DSA_87 -> MLDSAParameters.ml_dsa_87;
		};
	}

	/**
	 * A public key that no provider made, reporting fixed values.
	 */
	@ThreadSafe
	private static final class ForeignKey implements PublicKey {
		private static final long serialVersionUID = 1L;

		private final @NonNull String algorithm;
		private final @Nullable String format;
		private final byte @Nullable [] encoded;

		private ForeignKey(@NonNull String algorithm,
											 @Nullable String format,
											 byte @Nullable [] encoded) {
			this.algorithm = algorithm;
			this.format = format;
			this.encoded = encoded;
		}

		@Override
		public @NonNull String getAlgorithm() {
			return this.algorithm;
		}

		@Override
		public @Nullable String getFormat() {
			return this.format;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			return this.encoded == null ? null : this.encoded.clone();
		}

		@Override
		public @NonNull String toString() {
			return "ForeignKey{algorithm=" + this.algorithm + "}";
		}
	}
}
