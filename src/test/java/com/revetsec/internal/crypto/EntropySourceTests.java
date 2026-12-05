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

import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * The entropy seam (plan R6): the length and uniqueness of random values, never the values themselves, and the
 * randomness an engine that draws its own receives.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class EntropySourceTests {
	@Test
	void returnsFreshArraysOfTheRequestedLength() {
		EntropySource entropySource = EntropySource.fromDefaults();

		Assertions.assertEquals(0, entropySource.nextBytes(0).length);
		Assertions.assertEquals(12, entropySource.nextBytes(12).length);
		Assertions.assertEquals(16, entropySource.nextBytes(16).length);
		Assertions.assertNotSame(entropySource.nextBytes(4), entropySource.nextBytes(4));
	}

	// 1,000 draws of 128 bits from two sources never repeat (a repeat is a 2^-108 event).
	@Test
	void neverRepeatsASixteenByteValueAcrossDrawsOrSources() {
		EntropySource first = EntropySource.fromDefaults();
		EntropySource second = EntropySource.fromDefaults();
		Set<String> seen = new HashSet<>();

		for (int index = 0; index < 500; ++index) {
			Assertions.assertTrue(seen.add(HexFormat.of().formatHex(first.nextBytes(16))));
			Assertions.assertTrue(seen.add(HexFormat.of().formatHex(second.nextBytes(16))));
		}
	}

	@Test
	void rejectsANegativeLength() {
		Assertions.assertThrows(IllegalArgumentException.class, () -> EntropySource.fromDefaults().nextBytes(-1));
	}

	// An engine that draws its own randomness, such as hedged ML-DSA signing, is initialized through its owner's source,
	// which hands it the key and the source's own SecureRandom: the same instance on every call, another for every other
	// source, from the platform's default constructor. An engine that refuses the key throws its own exception.
	@Test
	void initializesEachEngineWithTheSourcesOwnPlatformDefaultSecureRandom() throws InvalidKeyException {
		EntropySource first = EntropySource.fromDefaults();
		EntropySource second = EntropySource.fromDefaults();
		PrivateKey key = TestJwk.Fixture.ED25519.getPrivateKey();
		RecordingEngine firstEngine = new RecordingEngine(null);
		RecordingEngine againEngine = new RecordingEngine(null);
		RecordingEngine secondEngine = new RecordingEngine(null);

		first.initSign(firstEngine, key);
		first.initSign(againEngine, key);
		second.initSign(secondEngine, key);

		for (RecordingEngine engine : List.of(firstEngine, againEngine, secondEngine)) {
			Assertions.assertEquals(List.of("initSign with a SecureRandom"), engine.calls());
			Assertions.assertSame(key, engine.key());
		}
		SecureRandom random = requireNonNull(firstEngine.random());
		Assertions.assertSame(random, againEngine.random());
		Assertions.assertNotSame(random, secondEngine.random());
		Assertions.assertNotNull(secondEngine.random());
		Assertions.assertEquals(new SecureRandom().getAlgorithm(), random.getAlgorithm());

		InvalidKeyException refusal = new InvalidKeyException("refused");
		RecordingEngine refusing = new RecordingEngine(refusal);
		Assertions.assertSame(refusal, Assertions.assertThrows(InvalidKeyException.class,
				() -> first.initSign(refusing, key)));
		Assertions.assertSame(random, refusing.random());
	}

	/**
	 * A signature engine with no provider that records each signing initialization, with the key and randomness it
	 * receives, and refuses the key when given an exception to throw. It supports nothing else.
	 */
	private static final class RecordingEngine extends Signature {
		private final @Nullable InvalidKeyException refusal;
		private final @NonNull List<@NonNull String> calls = new ArrayList<>();
		private @Nullable PrivateKey key;
		private @Nullable SecureRandom random;

		private RecordingEngine(@Nullable InvalidKeyException refusal) {
			super("RevetsecTestEntropy");
			this.refusal = refusal;
		}

		private @NonNull List<@NonNull String> calls() {
			return List.copyOf(this.calls);
		}

		private @Nullable PrivateKey key() {
			return this.key;
		}

		private @Nullable SecureRandom random() {
			return this.random;
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey privateKey) throws InvalidKeyException {
			this.calls.add("initSign");
			this.key = privateKey;
			if (this.refusal != null) throw this.refusal;
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey privateKey,
				@Nullable SecureRandom secureRandom) throws InvalidKeyException {
			this.calls.add(secureRandom == null ? "initSign with a null SecureRandom" : "initSign with a SecureRandom");
			this.key = privateKey;
			this.random = secureRandom;
			if (this.refusal != null) throw this.refusal;
		}

		@Override
		protected void engineInitVerify(@NonNull PublicKey publicKey) {
			throw new UnsupportedOperationException();
		}

		@Override
		protected void engineUpdate(byte value) {
			throw new UnsupportedOperationException();
		}

		@Override
		protected void engineUpdate(byte @NonNull [] value, int offset, int length) {
			throw new UnsupportedOperationException();
		}

		@Override
		protected byte @NonNull [] engineSign() {
			throw new UnsupportedOperationException();
		}

		@Override
		protected boolean engineVerify(byte @NonNull [] signature) {
			throw new UnsupportedOperationException();
		}

		@Override
		@Deprecated
		protected void engineSetParameter(@NonNull String parameter, @Nullable Object value) {
			throw new UnsupportedOperationException();
		}

		@Override
		@Deprecated
		protected @Nullable Object engineGetParameter(@NonNull String parameter) {
			throw new UnsupportedOperationException();
		}
	}
}
