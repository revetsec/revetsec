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

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import javax.annotation.concurrent.NotThreadSafe;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * {@link AlgorithmAvailability}: the build-time check makes exactly the JCA lookups that verification and ID token
 * hashing later make, by each parameter set's own name and in a fixed order. It names the first missing parameter set,
 * or the missing digest, in a fixed message, and makes no lookup at all for an algorithm set without ML-DSA, so an
 * RS256-only build never probes the runtime. The seam drives both branches on every runtime; the production lookups
 * are checked per runtime and with Bouncy Castle installed last.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class AlgorithmAvailabilityTests {
	private static final Set<JwsAlgorithm> CLASSICAL = EnumSet.of(JwsAlgorithm.RS256, JwsAlgorithm.RS384,
			JwsAlgorithm.RS512, JwsAlgorithm.PS256, JwsAlgorithm.PS384, JwsAlgorithm.PS512, JwsAlgorithm.ES256,
			JwsAlgorithm.ES384, JwsAlgorithm.ES512, JwsAlgorithm.ED25519, JwsAlgorithm.EDDSA, JwsAlgorithm.HS256,
			JwsAlgorithm.HS384, JwsAlgorithm.HS512);
	private static final Set<JwsAlgorithm> ML_DSA = EnumSet.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65,
			JwsAlgorithm.ML_DSA_87);
	private static final String DIGEST_MESSAGE =
			"The Java runtime does not provide SHAKE256, which ML-DSA ID token hashes require.";

	// The ID token hash is SHAKE256 with a 512-bit output, of which the left half is used.
	@Test
	void theIdTokenHashDigestIsShake256WithA512BitOutput() {
		Assertions.assertEquals("SHAKE256-512", AlgorithmAvailability.ML_DSA_ID_TOKEN_HASH);
	}

	// Every classical algorithm and every ML-DSA algorithm is one or the other, and the ML-DSA ones are exactly
	// Algorithms.ML_DSA_ALGORITHMS.
	@Test
	void theFixturesCoverEveryAlgorithm() {
		Set<JwsAlgorithm> all = EnumSet.copyOf(CLASSICAL);
		all.addAll(ML_DSA);
		Assertions.assertEquals(EnumSet.allOf(JwsAlgorithm.class), all);
		Assertions.assertEquals(ML_DSA, EnumSet.copyOf(Algorithms.ML_DSA_ALGORITHMS));
	}

	// Each allowed parameter set is looked up by its own name, KeyFactory and then Signature, in the order 44, 65, 87,
	// whatever the set's own iteration order; never by the family name and never as a digest.
	@Test
	void eachAllowedParameterSetIsLookedUpByItsOwnName() {
		RecordingLookup all = RecordingLookup.succeeding();
		Set<JwsAlgorithm> reversed = new LinkedHashSet<>(List.of(JwsAlgorithm.ML_DSA_87, JwsAlgorithm.RS256,
				JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_44));
		AlgorithmAvailability.requireMlDsa(reversed, all);
		Assertions.assertEquals(List.of("KeyFactory ML-DSA-44", "Signature ML-DSA-44", "KeyFactory ML-DSA-65",
				"Signature ML-DSA-65", "KeyFactory ML-DSA-87", "Signature ML-DSA-87"), all.getCalls());

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			RecordingLookup one = RecordingLookup.succeeding();
			AlgorithmAvailability.requireMlDsa(Set.of(algorithm(set)), one);
			Assertions.assertEquals(List.of("KeyFactory " + set.getStandardName(), "Signature " + set.getStandardName()),
					one.getCalls());
		}
	}

	// A failure of either lookup, checked or unchecked, gives the ISE naming that parameter set; a failed KeyFactory
	// lookup stops before the Signature lookup. A failed digest lookup gives the digest's ISE.
	@Test
	void eachLookupFailureGivesItsExactMessage() {
		List<Exception> failures = List.of(new NoSuchAlgorithmException("absent"), new InvalidKeyException("checked"),
				new ProviderException("unchecked"), new IllegalStateException("unchecked"));

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String name = set.getStandardName();
			for (String type : List.of("KeyFactory", "Signature")) {
				for (Exception failure : failures) {
					RecordingLookup lookup = RecordingLookup.failing(type + " " + name, failure);
					IllegalStateException thrown = Assertions.assertThrows(IllegalStateException.class,
							() -> AlgorithmAvailability.requireMlDsa(Set.of(algorithm(set)), lookup));
					Assertions.assertEquals("The Java runtime does not provide " + name + ".", thrown.getMessage());
					Assertions.assertEquals(type.equals("KeyFactory") ? List.of("KeyFactory " + name)
							: List.of("KeyFactory " + name, "Signature " + name), lookup.getCalls(), failure.toString());
				}
			}
		}

		for (Exception failure : failures) {
			for (JwsAlgorithm algorithm : ML_DSA) {
				RecordingLookup lookup = RecordingLookup.failing("MessageDigest SHAKE256-512", failure);
				IllegalStateException thrown = Assertions.assertThrows(IllegalStateException.class,
						() -> AlgorithmAvailability.requireIdTokenHashes(Set.of(algorithm), lookup));
				Assertions.assertEquals(DIGEST_MESSAGE, thrown.getMessage());
				Assertions.assertEquals(List.of("MessageDigest SHAKE256-512"), lookup.getCalls());
			}
		}
	}

	// With every set missing, the allowed set earliest in the order 44, 65, 87 is named. With only ML-DSA-87 missing,
	// the earlier sets are looked up first and pass.
	@Test
	void theFirstMissingParameterSetIsNamed() {
		Map<Set<JwsAlgorithm>, String> expected = Map.of(
				ML_DSA, "ML-DSA-44",
				EnumSet.of(JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87), "ML-DSA-65",
				EnumSet.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_87), "ML-DSA-44",
				EnumSet.of(JwsAlgorithm.ML_DSA_87, JwsAlgorithm.RS256), "ML-DSA-87");

		for (Map.Entry<Set<JwsAlgorithm>, String> entry : expected.entrySet()) {
			RecordingLookup lookup = RecordingLookup.failingEverything();
			Assertions.assertEquals("The Java runtime does not provide " + entry.getValue() + ".",
					Assertions.assertThrows(IllegalStateException.class, () -> AlgorithmAvailability.requireMlDsa(
							entry.getKey(), lookup)).getMessage());
			Assertions.assertEquals(List.of("KeyFactory " + entry.getValue()), lookup.getCalls());
		}

		RecordingLookup lastMissing = RecordingLookup.failing("Signature ML-DSA-87", new NoSuchAlgorithmException());
		Assertions.assertEquals("The Java runtime does not provide ML-DSA-87.", Assertions.assertThrows(
				IllegalStateException.class, () -> AlgorithmAvailability.requireMlDsa(ML_DSA, lastMissing)).getMessage());
		Assertions.assertEquals(List.of("KeyFactory ML-DSA-44", "Signature ML-DSA-44", "KeyFactory ML-DSA-65",
				"Signature ML-DSA-65", "KeyFactory ML-DSA-87", "Signature ML-DSA-87"), lastMissing.getCalls());
	}

	// A set without ML-DSA makes no lookup at all, even through a lookup that would fail every call: the empty set,
	// RS256 alone (every default and the OAuth issuer's profile), each classical algorithm alone and all fourteen.
	@Test
	void setsWithoutMlDsaMakeNoLookups() {
		List<Set<JwsAlgorithm>> sets = new ArrayList<>(List.of(Set.of(), Set.of(JwsAlgorithm.RS256), CLASSICAL));
		for (JwsAlgorithm algorithm : CLASSICAL)
			sets.add(Set.of(algorithm));

		for (Set<JwsAlgorithm> set : sets) {
			RecordingLookup lookup = RecordingLookup.failingEverything();
			AlgorithmAvailability.requireMlDsa(set, lookup);
			AlgorithmAvailability.requireIdTokenHashes(set, lookup);
			Assertions.assertEquals(List.of(), lookup.getCalls(), set.toString());
		}
	}

	// The digest is looked up only when the ID token algorithms hold ML-DSA, and then exactly once, never as a key
	// factory or a signature; the ML-DSA check never looks up a digest.
	@Test
	void theDigestIsLookedUpOnlyWithMlDsa() {
		for (JwsAlgorithm algorithm : ML_DSA) {
			RecordingLookup lookup = RecordingLookup.succeeding();
			AlgorithmAvailability.requireIdTokenHashes(EnumSet.of(JwsAlgorithm.RS256, algorithm), lookup);
			Assertions.assertEquals(List.of("MessageDigest SHAKE256-512"), lookup.getCalls(), algorithm.name());
		}

		RecordingLookup all = RecordingLookup.succeeding();
		AlgorithmAvailability.requireIdTokenHashes(EnumSet.allOf(JwsAlgorithm.class), all);
		Assertions.assertEquals(List.of("MessageDigest SHAKE256-512"), all.getCalls());

		RecordingLookup verification = RecordingLookup.succeeding();
		AlgorithmAvailability.requireMlDsa(EnumSet.allOf(JwsAlgorithm.class), verification);
		Assertions.assertTrue(verification.getCalls().stream().noneMatch(call -> call.startsWith("MessageDigest")));
	}

	// Null algorithm sets and lookups are programming errors.
	@Test
	@SuppressWarnings("NullAway")
	void nullArgumentsAreRefused() {
		RecordingLookup lookup = RecordingLookup.succeeding();
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireMlDsa(null));
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireMlDsa(null, lookup));
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireMlDsa(Set.of(), null));
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireIdTokenHashes(null));
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireIdTokenHashes(null,
				lookup));
		Assertions.assertThrows(NullPointerException.class, () -> AlgorithmAvailability.requireIdTokenHashes(Set.of(),
				null));
		Assertions.assertEquals(List.of(), lookup.getCalls());
	}

	// The production lookups follow the runtime: on the provided branch both checks pass; on the absent branch they
	// name ML-DSA-44 and the digest. Classical sets pass everywhere. With Bouncy Castle installed last, the same
	// lookups without a provider argument find its services on every runtime.
	@Test
	void theJcaLookupsFollowTheRuntime(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		boolean digestProvided = MlDsaRuntime.providesShake256();

		if (provided)
			AlgorithmAvailability.requireMlDsa(ML_DSA);
		else
			Assertions.assertEquals("The Java runtime does not provide ML-DSA-44.", Assertions.assertThrows(
					IllegalStateException.class, () -> AlgorithmAvailability.requireMlDsa(ML_DSA)).getMessage());

		if (digestProvided)
			AlgorithmAvailability.requireIdTokenHashes(ML_DSA);
		else
			Assertions.assertEquals(DIGEST_MESSAGE, Assertions.assertThrows(IllegalStateException.class,
					() -> AlgorithmAvailability.requireIdTokenHashes(ML_DSA)).getMessage());

		AlgorithmAvailability.requireMlDsa(CLASSICAL);
		AlgorithmAvailability.requireIdTokenHashes(CLASSICAL);

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			AlgorithmAvailability.requireMlDsa(ML_DSA);
			AlgorithmAvailability.requireIdTokenHashes(ML_DSA);
		}
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	/**
	 * A lookup that records each call as its service type and name, and throws its failure for the one call it names,
	 * or for every call.
	 */
	@NotThreadSafe
	private static final class RecordingLookup implements AlgorithmAvailability.Lookup {
		private static final @NonNull String EVERY_CALL = "*";

		private final @NonNull List<@NonNull String> calls = new ArrayList<>();
		private final @Nullable String failingCall;
		private final @Nullable Exception failure;

		private RecordingLookup(@Nullable String failingCall,
														@Nullable Exception failure) {
			this.failingCall = failingCall;
			this.failure = failure;
		}

		private static @NonNull RecordingLookup succeeding() {
			return new RecordingLookup(null, null);
		}

		private static @NonNull RecordingLookup failing(@NonNull String call,
																										@NonNull Exception failure) {
			return new RecordingLookup(call, failure);
		}

		private static @NonNull RecordingLookup failingEverything() {
			return new RecordingLookup(EVERY_CALL, new NoSuchAlgorithmException("absent"));
		}

		@NonNull
		private List<@NonNull String> getCalls() {
			return List.copyOf(this.calls);
		}

		@Override
		public void keyFactory(@NonNull String name) throws GeneralSecurityException {
			record("KeyFactory", name);
		}

		@Override
		public void signature(@NonNull String name) throws GeneralSecurityException {
			record("Signature", name);
		}

		@Override
		public void messageDigest(@NonNull String name) throws GeneralSecurityException {
			record("MessageDigest", name);
		}

		private void record(@NonNull String type,
												@NonNull String name) throws GeneralSecurityException {
			String call = type + " " + name;
			this.calls.add(call);
			Exception thrown = this.failure;

			if (thrown == null || !(EVERY_CALL.equals(this.failingCall) || call.equals(this.failingCall)))
				return;
			if (thrown instanceof GeneralSecurityException checked)
				throw checked;
			if (thrown instanceof RuntimeException unchecked)
				throw unchecked;
			throw new AssertionError("unexpected failure type", thrown);
		}
	}
}
