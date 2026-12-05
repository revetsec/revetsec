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
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * {@link KeySelector} with {@code AKP} keys (RFC 9964 sections 2 and 5; INV-J2; failure modes F1 and F2): an
 * {@code AKP} key fits only a token of the ML-DSA parameter set its {@code alg} names, no other key type fits an ML-DSA
 * token, and RSA keys without {@code alg} keep their 1.0.0 behavior when ML-DSA is allowed beside them (R-ALG-6).
 * <p>
 * Selection reads only a key's type, curve, {@code alg} and {@code kid}, so the {@code AKP} keys here are built
 * directly over exact SubjectPublicKeyInfo encodings and need no ML-DSA provider; the classical keys come through
 * {@link JwkParser}, as in {@code KeySelectorTests}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class KeySelectorMlDsaTests {
	private static final @NonNull List<@NonNull JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44,
			JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87);

	// INV-J2 and F1: for every pair of parameter sets, a key fits a token exactly when its alg names the token's set,
	// whichever ML-DSA algorithms the query allows. With the token's kid, a key of another set is an algorithm mismatch,
	// never unknown, so a remote source does not refresh for it; without a kid it is simply no candidate. Three keys
	// that share one kid are never ambiguous, because each serves its own set alone, while two keys of one set are.
	@Test
	void anAkpKeyServesOnlyTheParameterSetItsAlgNames() {
		List<VerificationKey> shared = new ArrayList<>();

		for (MlDsaParameterSet keySet : MlDsaParameterSet.values()) {
			VerificationKey key = akpKey(keySet, "kid-1", 0x30);
			shared.add(akpKey(keySet, "shared", 0x40));

			for (MlDsaParameterSet tokenSet : MlDsaParameterSet.values()) {
				JwsAlgorithm tokenAlgorithm = algorithm(tokenSet);
				boolean same = keySet == tokenSet;

				for (Set<JwsAlgorithm> allowed : List.of(Set.of(tokenAlgorithm), Set.copyOf(ML_DSA),
						Set.of(tokenAlgorithm, JwsAlgorithm.RS256, JwsAlgorithm.ES256, JwsAlgorithm.EDDSA))) {
					KeyQuery withKid = new KeyQuery(tokenAlgorithm, "kid-1", allowed);
					KeyQuery withoutKid = new KeyQuery(tokenAlgorithm, null, allowed);

					Assertions.assertEquals(same, KeySelector.fits(key, withKid), () -> key + " for " + withKid);
					Assertions.assertEquals(same, KeySelector.fits(key, withoutKid), () -> key + " for " + withoutKid);

					if (same) {
						assertFound(key, List.of(key), withKid);
						assertFound(key, List.of(key), withoutKid);
					} else {
						assertKind(KeySelection.Kind.ALGORITHM_MISMATCH, List.of(key), withKid);
						assertKind(KeySelection.Kind.UNKNOWN, List.of(key), withoutKid);
					}
				}
			}
		}

		for (MlDsaParameterSet tokenSet : MlDsaParameterSet.values()) {
			VerificationKey own = shared.get(MlDsaTestKeys.number(tokenSet));
			JwsAlgorithm tokenAlgorithm = algorithm(tokenSet);

			assertFound(own, shared, new KeyQuery(tokenAlgorithm, "shared", Set.copyOf(ML_DSA)));
			assertFound(own, shared, new KeyQuery(tokenAlgorithm, null, Set.copyOf(ML_DSA)));

			List<VerificationKey> twice = List.of(own, akpKey(tokenSet, "shared", 0x50));
			assertKind(KeySelection.Kind.AMBIGUOUS, twice, new KeyQuery(tokenAlgorithm, "shared", Set.of(tokenAlgorithm)));
			assertKind(KeySelection.Kind.AMBIGUOUS, twice, new KeyQuery(tokenAlgorithm, null, Set.of(tokenAlgorithm)));
		}
	}

	// F2: the kty binding works both ways. No AKP key fits an RSA, EC, Ed25519 or HMAC token, and no RSA, EC or OKP
	// key fits an ML-DSA token, whatever alg it has (none, its own, or an ML-DSA name a directly built key could carry)
	// and whatever else the query allows. Every such pair with the token's kid is an algorithm mismatch.
	@Test
	void akpKeysAndClassicalKeysNeverFitEachOthersTokens() throws SkippedKeyException {
		List<VerificationKey> akpKeys = new ArrayList<>();
		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			akpKeys.add(akpKey(set, "kid-1", 0x30));

		List<VerificationKey> classicalKeys = new ArrayList<>();
		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256,
				Fixture.IDP_SIGNING_EC_P384, Fixture.IDP_SIGNING_EC_P521, Fixture.ED25519))
			classicalKeys.add(parsedKey(fixture, null));
		classicalKeys.add(parsedKey(Fixture.IDP_SIGNING_RSA_3072, "RS256"));
		classicalKeys.add(parsedKey(Fixture.NEGATIVE_ATTACKER_RSA_2048, "PS512"));
		classicalKeys.add(parsedKey(Fixture.IDP_SIGNING_EC_P256, "ES256"));
		classicalKeys.add(parsedKey(Fixture.ED25519, "Ed25519"));
		classicalKeys.add(parsedKey(Fixture.ED25519, "EdDSA"));
		for (VerificationKey key : List.copyOf(classicalKeys))
			for (JwsAlgorithm mlDsa : ML_DSA)
				classicalKeys.add(new VerificationKey(key.keyId(), key.keyType(), key.curve(), mlDsa, key.use(), null,
						key.thumbprintSha256(), key.publicKey()));

		for (JwsAlgorithm tokenAlgorithm : JwsAlgorithm.values()) {
			boolean mlDsaToken = ML_DSA.contains(tokenAlgorithm);
			EnumSet<JwsAlgorithm> allowed = EnumSet.of(tokenAlgorithm);
			allowed.addAll(ML_DSA);

			for (KeyQuery query : List.of(new KeyQuery(tokenAlgorithm, "kid-1", allowed),
					new KeyQuery(tokenAlgorithm, "kid-1", EnumSet.allOf(JwsAlgorithm.class)))) {
				for (VerificationKey key : mlDsaToken ? classicalKeys : akpKeys) {
					Assertions.assertFalse(KeySelector.fits(key, query), () -> key + " for " + query);
					assertKind(KeySelection.Kind.ALGORITHM_MISMATCH, List.of(key), query);
				}
			}
		}
	}

	// R-ALG-6: an RSA key without alg fits an RSA token exactly when the allowlist names one RSA algorithm, as in
	// 1.0.0; adding ML-DSA to the allowlist changes neither that nor the selection, and the key never fits an ML-DSA
	// token. With two RSA algorithms it still fits neither.
	@Test
	void rsaKeysWithoutAlgBehaveAsBeforeWhenMlDsaIsAllowed() throws SkippedKeyException {
		VerificationKey rsa = parsedKey(Fixture.IDP_SIGNING_RSA_2048, null);
		VerificationKey akp = akpKey(MlDsaParameterSet.ML_DSA_65, "kid-1", 0x30);
		List<VerificationKey> keys = List.of(rsa, akp);

		for (JwsAlgorithm rsaAlgorithm : JwsAlgorithm.values()) {
			if (!Algorithms.isRsa(rsaAlgorithm))
				continue;

			for (Set<JwsAlgorithm> classical : List.of(Set.of(rsaAlgorithm), Set.of(rsaAlgorithm, JwsAlgorithm.ES256),
					Set.of(rsaAlgorithm, JwsAlgorithm.EDDSA, JwsAlgorithm.ES512),
					Set.of(rsaAlgorithm, rsaAlgorithm == JwsAlgorithm.RS256 ? JwsAlgorithm.PS256 : JwsAlgorithm.RS256))) {
				KeyQuery before = new KeyQuery(rsaAlgorithm, "kid-1", classical);
				boolean fitsBefore = KeySelector.fits(rsa, before);
				Assertions.assertEquals(classical.stream().filter(Algorithms::isRsa).count() == 1, fitsBefore,
						before::toString);

				for (List<JwsAlgorithm> added : List.of(List.of(JwsAlgorithm.ML_DSA_65), ML_DSA)) {
					EnumSet<JwsAlgorithm> allowed = EnumSet.copyOf(classical);
					allowed.addAll(added);
					KeyQuery after = new KeyQuery(rsaAlgorithm, "kid-1", allowed);

					Assertions.assertEquals(before.allowsRsaKeyWithoutAlgorithm(), after.allowsRsaKeyWithoutAlgorithm());
					Assertions.assertEquals(fitsBefore, KeySelector.fits(rsa, after), after::toString);
					Assertions.assertEquals(KeySelector.select(List.of(rsa), before), KeySelector.select(keys, after));
					Assertions.assertFalse(KeySelector.fits(rsa, new KeyQuery(JwsAlgorithm.ML_DSA_65, "kid-1", allowed)));
					assertFound(akp, keys, new KeyQuery(JwsAlgorithm.ML_DSA_65, "kid-1", allowed));
				}
			}
		}

		assertFound(rsa, keys, new KeyQuery(JwsAlgorithm.RS256, "kid-1", Set.of(JwsAlgorithm.RS256,
				JwsAlgorithm.ML_DSA_65)));
		assertFound(rsa, keys, new KeyQuery(JwsAlgorithm.RS256, null, Set.of(JwsAlgorithm.RS256,
				JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87)));
		assertKind(KeySelection.Kind.ALGORITHM_MISMATCH, keys, new KeyQuery(JwsAlgorithm.RS256, "kid-1",
				Set.of(JwsAlgorithm.RS256, JwsAlgorithm.PS256, JwsAlgorithm.ML_DSA_65)));
		assertKind(KeySelection.Kind.UNKNOWN, keys, new KeyQuery(JwsAlgorithm.PS256, null, Set.of(JwsAlgorithm.RS256,
				JwsAlgorithm.PS256, JwsAlgorithm.ML_DSA_65)));
	}

	/**
	 * An {@code AKP} key for {@code set} with {@code kid}, {@code alg} the set's name and {@code use} {@code sig}, over
	 * the exact SubjectPublicKeyInfo of the key pair the seed labelled {@code label} generates.
	 */
	private static @NonNull VerificationKey akpKey(@NonNull MlDsaParameterSet set,
																								 @NonNull String keyId,
																								 int label) {
		byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(label + MlDsaTestKeys.number(set)));
		return new VerificationKey(keyId, Algorithms.AKP_KEY_TYPE, null, algorithm(set), "sig", null,
				"thumbprint-" + set.getStandardName() + "-" + label, MlDsaTestKeys.encodedKey(set, raw));
	}

	private static @NonNull VerificationKey parsedKey(@NonNull Fixture fixture,
																										@Nullable String alg) throws SkippedKeyException {
		TestJwk.Builder builder = TestJwk.withFixture(fixture).kid("kid-1");
		if (alg != null)
			builder.alg(alg);
		return JwkParserTests.parse(builder.toJson());
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	private static void assertFound(@NonNull VerificationKey expected,
																	@NonNull List<@NonNull VerificationKey> keys,
																	@NonNull KeyQuery query) {
		KeySelection selection = KeySelector.select(keys, query);
		Assertions.assertEquals(KeySelection.Kind.FOUND, selection.getKind(), query::toString);
		Assertions.assertSame(expected, selection.findKey().orElseThrow());
	}

	private static void assertKind(KeySelection.@NonNull Kind kind,
																 @NonNull List<@NonNull VerificationKey> keys,
																 @NonNull KeyQuery query) {
		KeySelection selection = KeySelector.select(keys, query);
		Assertions.assertEquals(kind, selection.getKind(), query::toString);
		Assertions.assertTrue(selection.findKey().isEmpty());
	}
}
