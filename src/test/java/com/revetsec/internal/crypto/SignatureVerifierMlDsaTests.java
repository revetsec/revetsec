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
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Random;

import static java.util.Objects.requireNonNull;

/**
 * Pure ML-DSA verification (RFC 9964 section 5): the exact signature length and key encoding before any JCA call, the
 * parameter set's own engine name with no provider and no parameters, and no {@link VerifyResult#VALID} for anything
 * but a valid signature. On a runtime without ML-DSA the {@code VALID} paths run through Bouncy Castle's JCA provider,
 * installed last for the test alone, so every branch runs on every JDK.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class SignatureVerifierMlDsaTests {
	private static final String RECORDER = MlDsaRuntime.TEST_PROVIDER_PREFIX + "MlDsaRecorder";
	private static final List<@NonNull String> REQUESTS = new ArrayList<>();
	private static final List<@NonNull String> PARAMETER_CALLS = new ArrayList<>();
	private static final byte[] MESSAGE = "Revetsec ML-DSA verification test message".getBytes(StandardCharsets.US_ASCII);

	// INV-G10: every lookup names the parameter set itself, never the family name, with no provider argument (so the
	// recorder at position 1 sees it) and no parameters.
	@Test
	void everyParameterSetUsesItsOwnStandardNameAndNoProvider(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rfcPublicKey(set);
			Jws jws = rfcJws(set);
			Security.insertProviderAt(new RecordingProvider(), 1);

			try {
				clearRecords();
				Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set,
						MlDsaTestKeys.encodedKey(set, raw), jws.signingInput(), jws.signature()), set.name());
				Assertions.assertEquals(List.of(set.getStandardName()), requests(), set.name());
				Assertions.assertEquals(List.of(), parameterCalls(), set.name());

				// A key of another set is refused before any lookup.
				MlDsaParameterSet other = set == MlDsaParameterSet.ML_DSA_44 ? MlDsaParameterSet.ML_DSA_65
						: MlDsaParameterSet.ML_DSA_44;
				clearRecords();
				Assertions.assertEquals(VerifyResult.MISMATCH, SignatureVerifier.verifyMlDsa(set,
						MlDsaTestKeys.encodedKey(other, rfcPublicKey(other)), jws.signingInput(), jws.signature()));
				Assertions.assertEquals(List.of(), requests(), set.name());
			} finally {
				Security.removeProvider(RECORDER);
			}
		}
	}

	@Test
	void wrongLengthsAreDecidedBeforeTheKey() {
		PublicKey throwing = new ThrowingKey();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int length = set.getSignatureLength();
			List<Integer> wrong = new ArrayList<>(List.of(0, 1, length - 1, length + 1, 64, 96, 132, 256, 512, 2_048));

			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					wrong.add(other.getSignatureLength());

			for (int candidate : wrong)
				Assertions.assertEquals(VerifyResult.WRONG_LENGTH, SignatureVerifier.verifyMlDsa(set, throwing, MESSAGE,
						new byte[candidate]), set + " " + candidate);
		}
	}

	@Test
	void keysOfAnotherSetOrTypeAreMismatches() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] signature = new byte[set.getSignatureLength()];
			List<PublicKey> keys = new ArrayList<>(List.of(
					TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPublicKey(),
					TestJwk.Fixture.IDP_SIGNING_EC_P256.getPublicKey(),
					TestJwk.Fixture.ED25519.getPublicKey(),
					// The exact encoding, but not reported as X.509, or with no format or encoding at all.
					MlDsaTestKeys.foreignKey("ML-DSA", "RAW", set.encode(rfcPublicKey(set))),
					MlDsaTestKeys.foreignKey("ML-DSA", null, set.encode(rfcPublicKey(set))),
					MlDsaTestKeys.foreignKey("ML-DSA", "X.509", null),
					MlDsaTestKeys.foreignKey("ML-DSA", "x.509", set.encode(rfcPublicKey(set)))));

			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					keys.add(MlDsaTestKeys.encodedKey(other, rfcPublicKey(other)));

			for (PublicKey key : keys)
				Assertions.assertEquals(VerifyResult.MISMATCH, SignatureVerifier.verifyMlDsa(set, key, MESSAGE, signature),
						set + " " + key);
		}
	}

	@SuppressWarnings("NullAway") // Deliberate required-argument misuse.
	@Test
	void accessorFailuresAreProviderFailures() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] signature = new byte[set.getSignatureLength()];
			Assertions.assertEquals(VerifyResult.PROVIDER_FAILURE, SignatureVerifier.verifyMlDsa(set, new ThrowingKey(),
					MESSAGE, signature));
			Assertions.assertEquals(VerifyResult.PROVIDER_FAILURE, SignatureVerifier.verifyMlDsa(set,
					new ThrowingEncodingKey(), MESSAGE, signature));
		}

		Assertions.assertThrows(NullPointerException.class, () -> SignatureVerifier.verifyMlDsa(nullValue(),
				new ThrowingKey(), MESSAGE, new byte[0]));
		Assertions.assertThrows(NullPointerException.class, () -> SignatureVerifier.verifyMlDsa(
				MlDsaParameterSet.ML_DSA_44, nullValue(), MESSAGE, new byte[0]));
		Assertions.assertThrows(NullPointerException.class, () -> SignatureVerifier.verifyMlDsa(
				MlDsaParameterSet.ML_DSA_44, new ThrowingKey(), nullValue(), new byte[0]));
		Assertions.assertThrows(NullPointerException.class, () -> SignatureVerifier.verifyMlDsa(
				MlDsaParameterSet.ML_DSA_44, new ThrowingKey(), MESSAGE, nullValue()));
	}

	// RFC 9964 Appendix A.1 through main code's JCA path: the runtime's own provider, or Bouncy Castle installed last.
	// Without either, the same valid signature is a provider failure, never VALID.
	@Test
	void theRfc9964ExamplesVerify(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rfcPublicKey(set);
			Jws jws = rfcJws(set);
			// The independent oracle agrees on every runtime.
			Assertions.assertTrue(MlDsaTestKeys.verify(set, raw, jws.signingInput(), jws.signature()), set.name());

			if (provided) {
				PublicKey runtimeKey = KeyFactory.getInstance(set.getStandardName()).generatePublic(
						new X509EncodedKeySpec(set.encode(raw)));
				Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, runtimeKey,
						jws.signingInput(), jws.signature()), set.name());
			} else {
				Assertions.assertEquals(VerifyResult.PROVIDER_FAILURE, SignatureVerifier.verifyMlDsa(set,
						MlDsaTestKeys.encodedKey(set, raw), jws.signingInput(), jws.signature()), set.name());
			}

			try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
				Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set,
						MlDsaTestKeys.encodedKey(set, raw), jws.signingInput(), jws.signature()), set.name());
				byte[] tampered = jws.signingInput().clone();
				tampered[tampered.length - 1] ^= 1;
				Assertions.assertNotEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set,
						MlDsaTestKeys.encodedKey(set, raw), tampered, jws.signature()), set.name());
			}
		}
	}

	// The node-oidc-provider 9.12.2 capture of 2026-09-28: its ML-DSA-44 ID token verifies under key 10 of its key set.
	@Test
	void theCapturedNodeOidcProviderTokenVerifies(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		String directory = "/fixtures/node-oidc-provider/2026-09-28/";
		JsonObject keySet = (JsonObject) JsonCodec.parse(resource(directory + "algorithms-jwks.json"),
				JsonLimits.protocolDocument(262_144));
		JsonObject key = (JsonObject) ((JsonArray) requireNonNull(keySet.getMembers().get("keys"))).getElements().get(10);
		Assertions.assertEquals("ml-dsa-44-d3e39af20f80", ((JsonString) requireNonNull(key.getMembers().get("kid")))
				.getValue());
		byte[] raw = MlDsaTestKeys.base64Url(((JsonString) requireNonNull(key.getMembers().get("pub"))).getValue());
		Jws jws = Jws.fromCompact(new String(resource(directory + "algorithms-ml-dsa-44-id-token.jwt"),
				StandardCharsets.US_ASCII).strip());
		Assertions.assertEquals(3_504, jws.compactLength());
		Assertions.assertTrue(MlDsaTestKeys.verify(MlDsaParameterSet.ML_DSA_44, raw, jws.signingInput(),
				jws.signature()));

		try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
			Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(MlDsaParameterSet.ML_DSA_44,
					MlDsaTestKeys.encodedKey(MlDsaParameterSet.ML_DSA_44, raw), jws.signingInput(), jws.signature()));
			Assertions.assertEquals(VerifyResult.WRONG_LENGTH, SignatureVerifier.verifyMlDsa(MlDsaParameterSet.ML_DSA_65,
					MlDsaTestKeys.encodedKey(MlDsaParameterSet.ML_DSA_44, raw), jws.signingInput(), jws.signature()));
		}
	}

	// Bouncy Castle's deterministic signatures, from fixed seeds and through its lightweight API, verify through main
	// code; the same signature over another message, or under another seed's key, does not.
	@Test
	void bouncyCastleDeterministicSignaturesVerify(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				for (int label = 1; label <= 4; ++label) {
					byte[] seed = MlDsaTestKeys.seed(label);
					byte[] signature = MlDsaTestKeys.sign(set, seed, MESSAGE);
					Assertions.assertArrayEquals(signature, MlDsaTestKeys.sign(set, seed, MESSAGE), "deterministic");
					PublicKey key = MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.publicKey(set, seed));
					Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, key, MESSAGE, signature));

					PublicKey otherKey = MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.publicKey(set,
							MlDsaTestKeys.seed(label + 16)));
					Assertions.assertNotEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, otherKey, MESSAGE,
							signature));
					Assertions.assertNotEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, key,
							"another message".getBytes(StandardCharsets.US_ASCII), signature));
				}
			}
		}
	}

	// Key pairs and signatures from a JCA provider (the runtime's own, or Bouncy Castle's when the runtime has none),
	// over 64 random messages per set, verify through the set's engine with no parameters; no signature verifies
	// under another set.
	@Test
	void theSetSpecificEngineVerifiesWithoutParameters(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		long seed = new Random().nextLong();
		Random random = new Random(seed);
		reporter.publishEntry("seed", Long.toString(seed));
		Provider bouncyCastle = new BouncyCastleProvider();

		try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				KeyPairGenerator generator = provided ? KeyPairGenerator.getInstance(set.getStandardName())
						: KeyPairGenerator.getInstance(set.getStandardName(), bouncyCastle);
				KeyPair pair = generator.generateKeyPair();
				Assertions.assertEquals(Optional.of(set), MlDsaParameterSet.findByEncoded(pair.getPublic().getEncoded()),
						"seed " + seed);

				for (int index = 0; index < 64; ++index) {
					byte[] message = new byte[random.nextInt(257)];
					random.nextBytes(message);
					byte[] signature = sign(provided ? null : bouncyCastle, set, pair.getPrivate(), message);
					Assertions.assertEquals(set.getSignatureLength(), signature.length);
					Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, pair.getPublic(), message,
							signature), "seed " + seed);

					for (MlDsaParameterSet other : MlDsaParameterSet.values())
						if (other != set)
							Assertions.assertEquals(VerifyResult.WRONG_LENGTH, SignatureVerifier.verifyMlDsa(other,
									pair.getPublic(), message, signature), "seed " + seed);
				}
			}
		}
	}

	// Flipping one bit in the commitment hash, the response or the hint, or in the message, never yields VALID. The
	// runtime's provider may throw on a malformed hint where Bouncy Castle returns false; either way it is not VALID.
	@Test
	void bitFlipsAndMessageChangesNeverVerify(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		try (MlDsaTestKeys.Installation ignored = provided ? null : MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] seed = MlDsaTestKeys.seed(7);
				byte[] signature = MlDsaTestKeys.sign(set, seed, MESSAGE);
				PublicKey key = MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.publicKey(set, seed));
				int commitment = switch (set) {
					case ML_DSA_44 -> 32;
					case ML_DSA_65 -> 48;
					case ML_DSA_87 -> 64;
				};
				int hint = switch (set) {
					case ML_DSA_44 -> 80 + 4;
					case ML_DSA_65 -> 55 + 6;
					case ML_DSA_87 -> 75 + 8;
				};
				List<Integer> positions = List.of(0, commitment - 1, commitment, (commitment + signature.length - hint) / 2,
						signature.length - hint - 1, signature.length - hint, signature.length - 2, signature.length - 1);

				for (int position : positions) {
					for (int bit = 0; bit < 8; bit += 7) {
						byte[] flipped = signature.clone();
						flipped[position] ^= (byte) (1 << bit);
						Assertions.assertNotEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, key, MESSAGE,
								flipped), set + " byte " + position + " bit " + bit);
					}
				}

				for (int position : List.of(0, MESSAGE.length - 1)) {
					byte[] message = MESSAGE.clone();
					message[position] ^= 1;
					Assertions.assertNotEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, key, message,
							signature), set + " message byte " + position);
				}

				Assertions.assertEquals(VerifyResult.VALID, SignatureVerifier.verifyMlDsa(set, key, MESSAGE, signature));
			}
		}
	}

	private static byte @NonNull [] sign(@Nullable Provider provider,
																			 @NonNull MlDsaParameterSet set,
																			 @NonNull PrivateKey key,
																			 byte @NonNull [] message) throws GeneralSecurityException {
		Signature signer = provider == null ? Signature.getInstance(set.getStandardName())
				: Signature.getInstance(set.getStandardName(), provider);
		signer.initSign(key);
		signer.update(message);
		return signer.sign();
	}

	private static byte @NonNull [] rfcPublicKey(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.base64Url(switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY;
		});
	}

	private static @NonNull Jws rfcJws(@NonNull MlDsaParameterSet set) {
		return Jws.fromCompact(switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_JWS;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_JWS;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_JWS;
		});
	}

	private static byte @NonNull [] resource(@NonNull String name) throws IOException {
		try (InputStream input = requireNonNull(SignatureVerifierMlDsaTests.class.getResourceAsStream(name), name)) {
			ByteArrayOutputStream output = new ByteArrayOutputStream();
			input.transferTo(output);
			return output.toByteArray();
		}
	}

	private static void clearRecords() {
		synchronized (REQUESTS) {
			REQUESTS.clear();
			PARAMETER_CALLS.clear();
		}
	}

	private static @NonNull List<@NonNull String> requests() {
		synchronized (REQUESTS) {
			return List.copyOf(REQUESTS);
		}
	}

	private static @NonNull List<@NonNull String> parameterCalls() {
		synchronized (REQUESTS) {
			return List.copyOf(PARAMETER_CALLS);
		}
	}

	/**
	 * Hides a {@code null} from NullAway, for the tests that check null handling.
	 */
	@SuppressWarnings({"NullAway", "TypeParameterUnusedInFormals"})
	private static <T> @Nullable T nullValue() {
		return null;
	}

	/**
	 * A compact JWS split into its signing input and decoded signature.
	 */
	@SuppressWarnings("ArrayRecordComponent") // A private carrier of test vectors, never compared or hashed.
	private record Jws(byte @NonNull [] signingInput, byte @NonNull [] signature, int compactLength) {
		static @NonNull Jws fromCompact(@NonNull String compact) {
			int last = compact.lastIndexOf('.');
			return new Jws(compact.substring(0, last).getBytes(StandardCharsets.US_ASCII),
					Base64.getUrlDecoder().decode(compact.substring(last + 1)), compact.length());
		}
	}

	/**
	 * A key whose every accessor throws.
	 */
	@SuppressWarnings("serial")
	private static final class ThrowingKey implements PublicKey {
		@Override
		public @NonNull String getAlgorithm() {
			throw new IllegalStateException("algorithm");
		}

		@Override
		public @NonNull String getFormat() {
			throw new IllegalStateException("format");
		}

		@Override
		public byte @NonNull [] getEncoded() {
			throw new IllegalStateException("encoded");
		}
	}

	/**
	 * A key that reports X.509 but whose encoding throws.
	 */
	@SuppressWarnings("serial")
	private static final class ThrowingEncodingKey implements PublicKey {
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
			throw new IllegalStateException("encoded");
		}
	}

	/**
	 * Registers a recording {@code Signature} for each parameter set's name and for the family name. Each records the
	 * name it was registered under and every parameter call, and verifies through Bouncy Castle's lightweight API.
	 */
	@SuppressWarnings("serial")
	public static final class RecordingProvider extends Provider {
		public RecordingProvider() {
			super(RECORDER, "1", "Records ML-DSA engine lookups (TEST ONLY)");
			put("Signature.ML-DSA-44", Recording44.class.getName());
			put("Signature.ML-DSA-65", Recording65.class.getName());
			put("Signature.ML-DSA-87", Recording87.class.getName());
			put("Signature.ML-DSA", RecordingFamily.class.getName());
		}
	}

	/**
	 * The recording engine of {@code ML-DSA-44}.
	 */
	public static final class Recording44 extends RecordingSignature {
		public Recording44() {
			super("ML-DSA-44", MlDsaParameterSet.ML_DSA_44);
		}
	}

	/**
	 * The recording engine of {@code ML-DSA-65}.
	 */
	public static final class Recording65 extends RecordingSignature {
		public Recording65() {
			super("ML-DSA-65", MlDsaParameterSet.ML_DSA_65);
		}
	}

	/**
	 * The recording engine of {@code ML-DSA-87}.
	 */
	public static final class Recording87 extends RecordingSignature {
		public Recording87() {
			super("ML-DSA-87", MlDsaParameterSet.ML_DSA_87);
		}
	}

	/**
	 * The recording engine of the family name, which main code must never request.
	 */
	public static final class RecordingFamily extends RecordingSignature {
		public RecordingFamily() {
			super("ML-DSA", null);
		}
	}

	/**
	 * A verify-only engine that records its use.
	 */
	public abstract static class RecordingSignature extends SignatureSpi {
		private final @NonNull String name;
		private final @Nullable MlDsaParameterSet set;
		private final @NonNull ByteArrayOutputStream message = new ByteArrayOutputStream();
		private byte @Nullable [] publicKey;

		protected RecordingSignature(@NonNull String name,
																 @Nullable MlDsaParameterSet set) {
			this.name = name;
			this.set = set;
		}

		@Override
		protected void engineInitVerify(@NonNull PublicKey key) throws InvalidKeyException {
			synchronized (REQUESTS) {
				REQUESTS.add(this.name);
			}

			MlDsaParameterSet ownSet = this.set;
			byte[] encoded = key.getEncoded();

			if (ownSet == null || !ownSet.isEncoding(encoded))
				throw new InvalidKeyException("Not this recorder's key.");

			this.publicKey = ownSet.rawPublicKey(requireNonNull(encoded));
			this.message.reset();
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey key) throws InvalidKeyException {
			throw new InvalidKeyException("Verify only.");
		}

		@Override
		protected void engineUpdate(byte value) {
			this.message.write(value);
		}

		@Override
		protected void engineUpdate(byte @NonNull [] value,
																int offset,
																int length) {
			this.message.write(value, offset, length);
		}

		@Override
		protected byte @NonNull [] engineSign() throws SignatureException {
			throw new SignatureException("Verify only.");
		}

		@Override
		protected boolean engineVerify(byte @NonNull [] signature) {
			return MlDsaTestKeys.verify(requireNonNull(this.set), requireNonNull(this.publicKey),
					this.message.toByteArray(), signature);
		}

		@Override
		@Deprecated
		protected void engineSetParameter(@NonNull String parameter,
																			@Nullable Object value) {
			recordParameterCall(parameter);
			throw new InvalidParameterException("No parameters.");
		}

		@Override
		protected void engineSetParameter(@NonNull AlgorithmParameterSpec parameters)
				throws InvalidAlgorithmParameterException {
			recordParameterCall(parameters.getClass().getName());
			throw new InvalidAlgorithmParameterException("No parameters.");
		}

		@Override
		@Deprecated
		protected @Nullable Object engineGetParameter(@NonNull String parameter) {
			throw new InvalidParameterException("No parameters.");
		}

		private void recordParameterCall(@NonNull String description) {
			synchronized (REQUESTS) {
				PARAMETER_CALLS.add(this.name + " " + description);
			}
		}
	}
}
