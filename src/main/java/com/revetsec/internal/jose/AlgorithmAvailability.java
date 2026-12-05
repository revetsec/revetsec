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

package com.revetsec.internal.jose;

import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Collections;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * The build-time check for algorithms that a Java runtime may not provide. It performs exactly the JCA lookups that
 * the operations later use, caches nothing and never substitutes an algorithm.
 * <p>
 * ML-DSA is looked up only by its parameter set's standard name ({@code ML-DSA-44}, {@code ML-DSA-65} or
 * {@code ML-DSA-87}), never by the family name, and never with a named provider. An ML-DSA ID token hash needs the
 * {@value #ML_DSA_ID_TOKEN_HASH} digest (OpenID Connect Token Hash Algorithm Implementer's Guide).
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class AlgorithmAvailability {
	/**
	 * The JCA digest for ML-DSA {@code at_hash} and {@code c_hash}: SHAKE256 with a 512-bit output.
	 */
	public static final @NonNull String ML_DSA_ID_TOKEN_HASH = "SHAKE256-512";

	/**
	 * The production lookups.
	 */
	private static final @NonNull Lookup JCA = new JcaLookup();

	private AlgorithmAvailability() {
		// Static checks only.
	}

	/**
	 * The three JCA lookups, a test seam. Each throws when the runtime does not provide the service.
	 */
	@ThreadSafe
	interface Lookup {
		/**
		 * Looks up a {@link KeyFactory}.
		 *
		 * @param name the JCA standard name
		 * @throws GeneralSecurityException if the runtime does not provide it
		 */
		void keyFactory(@NonNull String name) throws GeneralSecurityException;

		/**
		 * Looks up a {@link Signature}.
		 *
		 * @param name the JCA standard name
		 * @throws GeneralSecurityException if the runtime does not provide it
		 */
		void signature(@NonNull String name) throws GeneralSecurityException;

		/**
		 * Looks up a {@link MessageDigest}.
		 *
		 * @param name the JCA standard name
		 * @throws GeneralSecurityException if the runtime does not provide it
		 */
		void messageDigest(@NonNull String name) throws GeneralSecurityException;
	}

	/**
	 * The production lookups: {@code getInstance} with no provider argument, exactly as the operations look up their
	 * engines.
	 */
	@Immutable
	private static final class JcaLookup implements Lookup {
		private JcaLookup() {
			// The single instance is JCA.
		}

		@Override
		public void keyFactory(@NonNull String name) throws GeneralSecurityException {
			requireNonNull(KeyFactory.getInstance(name));
		}

		@Override
		public void signature(@NonNull String name) throws GeneralSecurityException {
			requireNonNull(Signature.getInstance(name));
		}

		@Override
		public void messageDigest(@NonNull String name) throws GeneralSecurityException {
			requireNonNull(MessageDigest.getInstance(name));
		}
	}

	/**
	 * Checks that this Java runtime provides a {@link KeyFactory} and a {@link Signature} for the parameter set of every
	 * ML-DSA algorithm in {@code algorithms}. Other algorithms are not examined.
	 *
	 * @param algorithms the allowed algorithms; not modified
	 * @throws IllegalStateException naming the first missing parameter set, in the order {@code ML-DSA-44},
	 *                               {@code ML-DSA-65}, {@code ML-DSA-87}
	 */
	public static void requireMlDsa(@NonNull Set<@NonNull JwsAlgorithm> algorithms) {
		requireMlDsa(algorithms, JCA);
	}

	/**
	 * Checks ML-DSA availability through {@code lookup}.
	 *
	 * @param algorithms the allowed algorithms; not modified
	 * @param lookup     the lookups
	 * @throws IllegalStateException naming the first missing parameter set
	 */
	static void requireMlDsa(@NonNull Set<@NonNull JwsAlgorithm> algorithms,
													 @NonNull Lookup lookup) {
		requireNonNull(algorithms);
		requireNonNull(lookup);

		for (JwsAlgorithm algorithm : Algorithms.ML_DSA_ALGORITHMS) {
			if (!algorithms.contains(algorithm))
				continue;

			String name = Algorithms.findMlDsaParameterSet(algorithm).orElseThrow().getStandardName();

			try {
				lookup.keyFactory(name);
				lookup.signature(name);
			} catch (GeneralSecurityException | RuntimeException unavailable) {
				throw new IllegalStateException("The Java runtime does not provide " + name + ".");
			}
		}
	}

	/**
	 * Checks that this Java runtime provides the {@value #ML_DSA_ID_TOKEN_HASH} digest when {@code algorithms} holds an
	 * ML-DSA algorithm. Other algorithms' ID token hashes use SHA-2 digests, which every Java runtime provides.
	 *
	 * @param algorithms the allowed ID token algorithms; not modified
	 * @throws IllegalStateException if {@code algorithms} holds an ML-DSA algorithm and the digest is missing
	 */
	public static void requireIdTokenHashes(@NonNull Set<@NonNull JwsAlgorithm> algorithms) {
		requireIdTokenHashes(algorithms, JCA);
	}

	/**
	 * Checks ID token hash availability through {@code lookup}.
	 *
	 * @param algorithms the allowed ID token algorithms; not modified
	 * @param lookup     the lookups
	 * @throws IllegalStateException if {@code algorithms} holds an ML-DSA algorithm and the digest is missing
	 */
	static void requireIdTokenHashes(@NonNull Set<@NonNull JwsAlgorithm> algorithms,
																	 @NonNull Lookup lookup) {
		requireNonNull(algorithms);
		requireNonNull(lookup);

		if (Collections.disjoint(algorithms, Algorithms.ML_DSA_ALGORITHMS))
			return;

		try {
			lookup.messageDigest(ML_DSA_ID_TOKEN_HASH);
		} catch (GeneralSecurityException | RuntimeException unavailable) {
			throw new IllegalStateException(
					"The Java runtime does not provide SHAKE256, which ML-DSA ID token hashes require.");
		}
	}
}
