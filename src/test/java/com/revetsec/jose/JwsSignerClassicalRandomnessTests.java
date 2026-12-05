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

package com.revetsec.jose;

import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static java.util.Objects.requireNonNull;

/**
 * The RSA, EC and Ed25519 signers keep R-SIG-4 step 2 as designed: only ML-DSA signing passes a SecureRandom to the
 * engine, and every other algorithm initializes its engine for signing with the private key alone, leaving any
 * randomness (the PSS salt, the ECDSA nonce) to the provider. A serialized test-only provider, installed first,
 * delegates each classical signature algorithm to the JDK's own provider and records, on the installing thread, which
 * form of {@code initSign} each engine receives.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ResourceLock("java.security.Security")
final class JwsSignerClassicalRandomnessTests {
	private static final @NonNull String PROVIDER_NAME = MlDsaRuntime.TEST_PROVIDER_PREFIX + "ClassicalSigning";
	private static final @NonNull Duration BUDGET = Duration.ofSeconds(10);
	private static final byte @NonNull [] CLAIMS = "{\"sub\":\"subject-1\"}".getBytes(StandardCharsets.UTF_8);

	// Every classical algorithm, through each of the four operations, initializes exactly one signing engine, and it
	// does so with initSign(PrivateKey), never with a SecureRandom. The signatures still verify before release.
	@Test
	void classicalSigningPassesNoSecureRandom() throws Throwable {
		TestJwk.Fixture rsa = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		TestJwk.Fixture p256 = TestJwk.Fixture.IDP_SIGNING_EC_P256;
		TestJwk.Fixture p384 = TestJwk.Fixture.IDP_SIGNING_EC_P384;
		TestJwk.Fixture ed25519 = TestJwk.Fixture.ED25519;
		// Load the fixture keys before the provider becomes the highest-priority one.
		Map<String, JwsSigner> signers = new LinkedHashMap<>();
		signers.put("RSASSA-PSS PS256", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.PS256));
		signers.put("RSASSA-PSS PS384", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.PS384));
		signers.put("RSASSA-PSS PS512", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.PS512));
		signers.put("SHA256withRSA RS256", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.RS256));
		signers.put("SHA384withRSA RS384", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.RS384));
		signers.put("SHA512withRSA RS512", JwsSigner.fromRsaKeyPair(rsa.getPrivateKey(), rsa.getPublicKey(),
				JwsAlgorithm.RS512));
		signers.put("SHA256withECDSA ES256", JwsSigner.fromEcKeyPair(p256.getPrivateKey(), p256.getPublicKey(),
				JwsAlgorithm.ES256));
		signers.put("SHA384withECDSA ES384", JwsSigner.fromEcKeyPair(p384.getPrivateKey(), p384.getPublicKey(),
				JwsAlgorithm.ES384));
		signers.put("Ed25519 Ed25519", JwsSigner.fromEd25519KeyPair(ed25519.getPrivateKey(), ed25519.getPublicKey()));

		try (Recorder recorder = Recorder.installFirst()) {
			for (Map.Entry<String, JwsSigner> entry : signers.entrySet()) {
				String engine = entry.getKey().substring(0, entry.getKey().indexOf(' '));
				JwsSigner signer = entry.getValue();
				Assertions.assertEquals(entry.getKey().substring(engine.length() + 1),
						signer.getAlgorithm().getWireValue());

				for (Map.Entry<String, Executable> operation : operations(signer).entrySet()) {
					String description = entry.getKey() + ", " + operation.getKey();
					recorder.forget();
					operation.getValue().execute();

					Assertions.assertEquals(List.of("initSign " + engine), recorder.signInitializations(), description);
					Assertions.assertFalse(recorder.verifyInitializations().isEmpty(), description);
				}
			}
		}
	}

	/**
	 * The four signing operations, each expected to succeed: the exact-byte method, the typed method, the typed builder
	 * with an explicit budget, and the noncredential probe.
	 */
	private static @NonNull Map<@NonNull String, @NonNull Executable> operations(@NonNull JwsSigner signer) {
		JwtSigningHeader header = JwtSigningHeader.withType(JwtType.JWT).keyId("classical-signer").build();
		JwtClaimsSet claims = JwtClaimsSet.builder().subject("subject-1").build();
		Map<String, Executable> operations = new LinkedHashMap<>();
		operations.put("toCompactSerialization", () -> assertCompact(signer.toCompactSerialization("JWT", null, null,
				CLAIMS, BUDGET)));
		operations.put("fromHeaderAndClaims", () -> assertCompact(signer.fromHeaderAndClaims(header, claims)));
		operations.put("withHeaderAndClaims", () -> assertCompact(signer.withHeaderAndClaims(header, claims)
				.remainingBudget(BUDGET).build()));
		operations.put("warmUp", () -> signer.warmUp(BUDGET));
		return operations;
	}

	private static void assertCompact(@NonNull String compact) {
		Assertions.assertEquals(3, compact.split("\\.", -1).length);
	}

	/**
	 * Installs the test provider first and records, on the installing thread, each engine initialization: for signing,
	 * with or without a SecureRandom, and for verifying. Closing it removes the provider.
	 */
	private static final class Recorder implements AutoCloseable {
		private final @NonNull Thread owner = Thread.currentThread();
		private final @NonNull List<@NonNull String> signInitializations = new ArrayList<>();
		private final @NonNull List<@NonNull String> verifyInitializations = new ArrayList<>();

		private static @NonNull Recorder installFirst() {
			Assertions.assertNull(Security.getProvider(PROVIDER_NAME), "the test provider is already installed");
			Recorder recorder = new Recorder();
			Assertions.assertEquals(1, Security.insertProviderAt(new DelegatingProvider(recorder), 1));
			return recorder;
		}

		@Override
		public void close() {
			Security.removeProvider(PROVIDER_NAME);
		}

		private synchronized void signing(@NonNull String call) {
			if (Thread.currentThread().equals(this.owner))
				this.signInitializations.add(call);
		}

		private synchronized void verifying(@NonNull String call) {
			if (Thread.currentThread().equals(this.owner))
				this.verifyInitializations.add(call);
		}

		private synchronized @NonNull List<@NonNull String> signInitializations() {
			return List.copyOf(this.signInitializations);
		}

		private synchronized @NonNull List<@NonNull String> verifyInitializations() {
			return List.copyOf(this.verifyInitializations);
		}

		private synchronized void forget() {
			this.signInitializations.clear();
			this.verifyInitializations.clear();
		}
	}

	/**
	 * A test-only JCA provider whose {@code Signature} services, one for each classical signature algorithm that
	 * {@link JwsSigner} uses, delegate to the JDK's own provider of that algorithm.
	 */
	@SuppressWarnings("serial")
	private static final class DelegatingProvider extends Provider {
		private DelegatingProvider(@NonNull Recorder recorder) {
			super(PROVIDER_NAME, "1", "Revetsec test classical signing provider (TEST ONLY)");

			for (String algorithm : List.of("RSASSA-PSS", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA"))
				putService(new EngineService(this, recorder, algorithm, "SunRsaSign"));
			for (String algorithm : List.of("SHA256withECDSA", "SHA384withECDSA", "Ed25519"))
				putService(new EngineService(this, recorder, algorithm, "SunEC"));
		}
	}

	/**
	 * The {@code Signature} service of one algorithm, whose instances carry the recorder and the delegate's provider.
	 */
	private static final class EngineService extends Provider.Service {
		private final @NonNull Recorder recorder;
		private final @NonNull Provider delegate;

		private EngineService(@NonNull Provider provider,
													@NonNull Recorder recorder,
													@NonNull String algorithm,
													@NonNull String delegate) {
			super(provider, "Signature", algorithm, Engine.class.getName(), null, null);
			this.recorder = recorder;
			this.delegate = requireNonNull(Security.getProvider(delegate), delegate);
		}

		@Override
		public @NonNull Object newInstance(@Nullable Object constructorParameter) throws NoSuchAlgorithmException {
			return new Engine(this.recorder, getAlgorithm(), Signature.getInstance(getAlgorithm(), this.delegate));
		}
	}

	/**
	 * The engine: delegates every call and records each initialization.
	 */
	private static final class Engine extends SignatureSpi {
		private final @NonNull Recorder recorder;
		private final @NonNull String algorithm;
		private final @NonNull Signature delegate;

		private Engine(@NonNull Recorder recorder,
									 @NonNull String algorithm,
									 @NonNull Signature delegate) {
			this.recorder = recorder;
			this.algorithm = algorithm;
			this.delegate = delegate;
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey key) throws InvalidKeyException {
			this.recorder.signing("initSign " + this.algorithm);
			this.delegate.initSign(key);
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey key,
																	@Nullable SecureRandom random) throws InvalidKeyException {
			this.recorder.signing("initSign " + this.algorithm + (random == null ? " with a null SecureRandom"
					: " with a SecureRandom"));
			this.delegate.initSign(key, random);
		}

		@Override
		protected void engineInitVerify(@NonNull PublicKey key) throws InvalidKeyException {
			this.recorder.verifying("initVerify " + this.algorithm);
			this.delegate.initVerify(key);
		}

		@Override
		protected void engineUpdate(byte value) throws SignatureException {
			this.delegate.update(value);
		}

		@Override
		protected void engineUpdate(byte @NonNull [] value,
																int offset,
																int length) throws SignatureException {
			this.delegate.update(value, offset, length);
		}

		@Override
		protected byte @NonNull [] engineSign() throws SignatureException {
			return this.delegate.sign();
		}

		@Override
		protected boolean engineVerify(byte @NonNull [] signature) throws SignatureException {
			return this.delegate.verify(signature);
		}

		@Override
		protected void engineSetParameter(@NonNull AlgorithmParameterSpec parameters)
				throws InvalidAlgorithmParameterException {
			this.delegate.setParameter(parameters);
		}

		@Override
		@Deprecated
		protected void engineSetParameter(@NonNull String parameter,
																			@Nullable Object value) {
			throw new UnsupportedOperationException();
		}

		@Override
		@Deprecated
		protected @Nullable Object engineGetParameter(@NonNull String parameter) {
			throw new UnsupportedOperationException();
		}
	}
}
