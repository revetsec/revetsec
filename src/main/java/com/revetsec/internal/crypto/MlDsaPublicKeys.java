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
import javax.annotation.concurrent.ThreadSafe;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * The ML-DSA public-key policy that key-set parsing, signing and publication share (RFC 9881, RFC 9964): exact
 * encodings, the degenerate-key check, and decoding through the parameter set's own JCA {@code KeyFactory}. Revetsec
 * implements no ML-DSA arithmetic. It reads the packed {@code t1} coefficients only to find keys in which at least
 * half of them lie within 63 of 0, 512 or 1,023, a shape that includes keys under which signatures can be computed
 * from the public key alone.
 * <p>
 * The JDK's ML-DSA {@code KeyFactory} accepts encodings of the wrong length, NULL algorithm parameters and a nonzero
 * unused-bits count, and its verifier binds a key by the parameter set its encoding names, whatever algorithm the key
 * reports. So every length and prefix is checked here before the JCA sees a key, a decoded key must re-encode byte for
 * byte as the input, and a key is used for a parameter set only when it reports format {@code X.509} and its encoding
 * is byte for byte that parameter set's SubjectPublicKeyInfo ({@link MlDsaParameterSet#isEncoding(byte[])}).
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class MlDsaPublicKeys {
	/**
	 * A {@code t1} coefficient is in the band of the degenerate-key rule when its distance to the nearest of 0, 512 and
	 * 1,023 is below this distance: from 0 to 63, from 449 to 575, or from 960 to 1,023.
	 */
	static final int BAND_DISTANCE = 64;

	/**
	 * The middle of the {@code t1} coefficient range, the center of the rule's middle band.
	 */
	private static final int MIDDLE = 512;

	/**
	 * The length of the seed rho that precedes the packed {@code t1} coefficients in a public key.
	 */
	private static final int SEED_LENGTH = 32;

	/**
	 * The width of one packed {@code t1} coefficient, in bits.
	 */
	private static final int COEFFICIENT_BITS = 10;

	/**
	 * The largest {@code t1} coefficient, and the mask of one packed coefficient.
	 */
	private static final int COEFFICIENT_MASK = 0x3ff;

	/**
	 * The number of {@code t1} coefficients in one row.
	 */
	private static final int ROW_COEFFICIENTS = 256;

	/**
	 * The encoding format of a SubjectPublicKeyInfo ({@link java.security.Key#getFormat()}).
	 */
	private static final @NonNull String X509_FORMAT = "X.509";

	/**
	 * The production decoder.
	 */
	private static final @NonNull PublicKeyDecoder JCA_DECODER = new JcaDecoder();

	private MlDsaPublicKeys() {
		// Static helpers only.
	}

	/**
	 * The JCA decode of a SubjectPublicKeyInfo, a test seam.
	 */
	@ThreadSafe
	interface PublicKeyDecoder {
		/**
		 * Decodes {@code encoded} with the {@code KeyFactory} named {@code standardName}.
		 *
		 * @param standardName the parameter set's JCA standard name
		 * @param encoded      the exact SubjectPublicKeyInfo; the decoder may keep it
		 * @return the decoded key
		 * @throws GeneralSecurityException if the runtime does not provide the {@code KeyFactory} or refuses the
		 *                                  encoding
		 */
		@NonNull
		PublicKey decode(@NonNull String standardName,
										 byte @NonNull [] encoded) throws GeneralSecurityException;
	}

	/**
	 * The production decoder: {@code KeyFactory.getInstance} with no provider argument, as every JCA lookup in Revetsec
	 * makes it.
	 */
	@Immutable
	private static final class JcaDecoder implements PublicKeyDecoder {
		private JcaDecoder() {
			// The single instance is JCA_DECODER.
		}

		@Override
		@NonNull
		public PublicKey decode(@NonNull String standardName,
														byte @NonNull [] encoded) throws GeneralSecurityException {
			return KeyFactory.getInstance(standardName).generatePublic(new X509EncodedKeySpec(encoded));
		}
	}

	/**
	 * Builds the public key of a key-set member from its raw encoding, such as a JSON Web Key's decoded {@code pub}
	 * (RFC 9964 section 3). The checks run in this order:
	 * <ol>
	 *   <li>{@code raw} has exactly {@code set}'s public-key length, else
	 *   {@link KeyRejectedException.Kind#MALFORMED};</li>
	 *   <li>fewer than half of its packed {@code t1} coefficients lie within 63 of 0, 512 or 1,023, else
	 *   {@link KeyRejectedException.Kind#WEAK} ({@link #requireNotDegenerate(MlDsaParameterSet, byte[])}). This check
	 *   makes no JCA call, so it refuses a key alike on every runtime;</li>
	 *   <li>the Java runtime decodes {@code set}'s SubjectPublicKeyInfo of {@code raw} with the {@code KeyFactory} of
	 *   {@code set}'s own standard name, and the decoded key reports format {@code X.509} with exactly that encoding,
	 *   else {@link KeyRejectedException.Kind#UNAVAILABLE}. Every exact-length encoding is a valid ML-DSA public key,
	 *   so a refusal here means that the runtime cannot use the key, not that the key is malformed.</li>
	 * </ol>
	 *
	 * @param set the parameter set that the key's algorithm names
	 * @param raw the raw public key; not modified
	 * @return the decoded key
	 * @throws KeyRejectedException {@link KeyRejectedException.Kind#MALFORMED} for a wrong length,
	 *                              {@link KeyRejectedException.Kind#WEAK} for a degenerate key, and
	 *                              {@link KeyRejectedException.Kind#UNAVAILABLE} if the runtime cannot decode the key
	 *                              to exactly the same encoding
	 */
	@NonNull
	public static PublicKey fromRaw(@NonNull MlDsaParameterSet set,
																	byte @NonNull [] raw) throws KeyRejectedException {
		return fromRaw(set, raw, JCA_DECODER);
	}

	/**
	 * Builds a key-set member's public key through {@code decoder}.
	 *
	 * @param set     the parameter set that the key's algorithm names
	 * @param raw     the raw public key; not modified
	 * @param decoder the decoder
	 * @return the decoded key
	 * @throws KeyRejectedException as {@link #fromRaw(MlDsaParameterSet, byte[])} describes
	 */
	@NonNull
	static PublicKey fromRaw(@NonNull MlDsaParameterSet set,
													 byte @NonNull [] raw,
													 @NonNull PublicKeyDecoder decoder) throws KeyRejectedException {
		requireNonNull(set);
		requireNonNull(raw);
		requireNonNull(decoder);

		// MALFORMED for a wrong length, then WEAK, both before the decoder: a degenerate key is refused whether or not
		// the runtime could decode it.
		requireNotDegenerate(set, raw);

		byte[] encoded = set.encode(raw);

		try {
			// The decoder gets its own copy, so the comparison below is with the input whatever the decoder does.
			PublicKey key = requireNonNull(decoder.decode(set.getStandardName(), encoded.clone()));

			// Byte for byte the input, not merely some encoding of the set: a provider that decodes the key to another
			// key of the same parameter set must not stand in for it. constant-time-comparison bans String.equals in
			// internal.crypto; both overloads are false for null.
			if (!ConstantTime.isEqual(X509_FORMAT, key.getFormat()) || !ConstantTime.isEqual(encoded, key.getEncoded()))
				throw new KeyRejectedException(KeyRejectedException.Kind.UNAVAILABLE);

			return key;
		} catch (GeneralSecurityException | RuntimeException refused) {
			// Every exact-length encoding is a valid ML-DSA key, so a refusal means this runtime cannot use it.
			throw new KeyRejectedException(KeyRejectedException.Kind.UNAVAILABLE);
		}
	}

	/**
	 * Returns a copy of {@code key}'s encoding when the key reports format {@code X.509} and the encoding is exactly one
	 * parameter set's SubjectPublicKeyInfo. Each accessor is read once, and the decision is made on the copy that is
	 * returned, so later changes to the key's own array cannot affect it.
	 *
	 * @param key the key
	 * @return the encoding, as a new array, or empty if the key is not exactly an ML-DSA SubjectPublicKeyInfo
	 * @throws RuntimeException whatever the key's {@code getFormat()} or {@code getEncoded()} throws, unchanged
	 */
	@NonNull
	public static Optional<byte @NonNull []> findEncoded(@NonNull PublicKey key) {
		requireNonNull(key);

		// constant-time-comparison bans String.equals in internal.crypto; this overload is false for a null format.
		if (!ConstantTime.isEqual(X509_FORMAT, key.getFormat()))
			return Optional.empty();

		byte[] encoded = key.getEncoded();

		if (encoded == null)
			return Optional.empty();

		byte[] copy = encoded.clone();
		return MlDsaParameterSet.findByEncoded(copy).isPresent() ? Optional.of(copy) : Optional.empty();
	}

	/**
	 * Checks a raw public key's length and the degenerate-key rule: the key is refused when at least half of its
	 * {@code k} &times; 256 packed {@code t1} coefficients lie within 63 of 0, 512 or 1,023. Keys of that shape include
	 * those under which signatures can be computed from the public key alone. The check makes no JCA call.
	 *
	 * @param set the parameter set
	 * @param raw the raw public key; not modified
	 * @throws KeyRejectedException {@link KeyRejectedException.Kind#MALFORMED} unless {@code raw} has exactly
	 *                              {@code set}'s length, and {@link KeyRejectedException.Kind#WEAK} for a degenerate
	 *                              key
	 */
	public static void requireNotDegenerate(@NonNull MlDsaParameterSet set,
																					byte @NonNull [] raw) throws KeyRejectedException {
		requireNonNull(set);
		requireNonNull(raw);

		requireLength(set, raw);

		if (isDegenerate(set, raw))
			throw new KeyRejectedException(KeyRejectedException.Kind.WEAK);
	}

	/**
	 * Returns whether at least half of the {@code k} &times; 256 packed {@code t1} coefficients that follow the 32-byte
	 * seed lie within 63 of 0, 512 or 1,023, that is from 0 to 63, from 449 to 575, or from 960 to 1,023. Coefficients
	 * are 10 bits each, least-significant bit first. The public key is not secret, so the scan need not run in constant
	 * time.
	 *
	 * @param set the parameter set
	 * @param raw the raw public key; not modified
	 * @return {@code true} for a degenerate key
	 * @throws IllegalArgumentException unless {@code raw} has exactly {@code set}'s length
	 */
	static boolean isDegenerate(@NonNull MlDsaParameterSet set,
															byte @NonNull [] raw) {
		requireNonNull(set);
		requireNonNull(raw);

		if (raw.length != set.getPublicKeyLength())
			throw new IllegalArgumentException("An ML-DSA public key must have its parameter set's length.");

		int coefficients = set.getRows() * ROW_COEFFICIENTS;
		int inBand = 0;

		for (int index = 0; index < coefficients; ++index) {
			int bit = index * COEFFICIENT_BITS;
			// A coefficient spans at most two bytes, because its first bit is 0, 2, 4 or 6 within its first byte. The
			// last one reads the key's final two bytes, so the read never passes the end.
			int offset = SEED_LENGTH + (bit >>> 3);
			int word = (raw[offset] & 0xff) | (raw[offset + 1] & 0xff) << 8;
			int coefficient = (word >>> (bit & 7)) & COEFFICIENT_MASK;
			// The distance to the nearest of 0, 512 and 1,023.
			int distance = Math.min(Math.min(coefficient, COEFFICIENT_MASK - coefficient),
					Math.abs(coefficient - MIDDLE));

			if (distance < BAND_DISTANCE)
				++inBand;
		}

		return 2 * inBand >= coefficients;
	}

	/**
	 * Returns whether {@code key} reports format {@code X.509} and its encoding is exactly {@code set}'s
	 * SubjectPublicKeyInfo. The key's reported algorithm is not consulted.
	 *
	 * @param set the parameter set
	 * @param key the key
	 * @return {@code true} only for an exact encoding of {@code set}
	 * @throws RuntimeException whatever the key's {@code getFormat()} or {@code getEncoded()} throws, unchanged, so a
	 *                          caller can tell a faulty key from a key of another parameter set
	 */
	public static boolean isEncodedAs(@NonNull MlDsaParameterSet set,
																		@NonNull PublicKey key) {
		requireNonNull(set);
		requireNonNull(key);

		// constant-time-comparison bans String.equals in internal.crypto; this overload is false for a null format.
		return ConstantTime.isEqual(X509_FORMAT, key.getFormat()) && set.isEncoding(key.getEncoded());
	}

	/**
	 * Returns whether two keys are exact ML-DSA SubjectPublicKeyInfo encodings with the same bytes, such as a key-set
	 * member and the key of its {@code x5c} certificate. Each key's accessors are read once
	 * ({@link #findEncoded(PublicKey)}), and the encodings are compared in constant time.
	 *
	 * @param key   the key
	 * @param other the other key, or {@code null}
	 * @return {@code true} only when both are exact encodings of the same parameter set with the same bytes;
	 * {@code false} for {@code null}, for any other key, and when an accessor of either key throws
	 */
	public static boolean isSameKey(@NonNull PublicKey key,
																	@Nullable PublicKey other) {
		requireNonNull(key);

		if (other == null)
			return false;

		try {
			Optional<byte[]> encoded = findEncoded(key);
			Optional<byte[]> otherEncoded = findEncoded(other);

			return encoded.isPresent() && otherEncoded.isPresent()
					&& ConstantTime.isEqual(encoded.get(), otherEncoded.get());
		} catch (RuntimeException doubt) {
			// A key that cannot report its encoding is never the same key.
			return false;
		}
	}

	/**
	 * Refuses a raw public key of the wrong length.
	 *
	 * @param set the parameter set
	 * @param raw the raw public key
	 * @throws KeyRejectedException {@link KeyRejectedException.Kind#MALFORMED} unless {@code raw} has exactly
	 *                              {@code set}'s length
	 */
	private static void requireLength(@NonNull MlDsaParameterSet set,
																		byte @NonNull [] raw) throws KeyRejectedException {
		if (raw.length != set.getPublicKeyLength())
			throw new KeyRejectedException(KeyRejectedException.Kind.MALFORMED);
	}
}
