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

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.internal.jose.JwtValidationAccess;
import com.revetsec.internal.jose.TestClaims;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.MlDsaTestProvider;
import com.revetsec.testing.RecordingObserver;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestJws.Algorithm;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@link JwtValidator} with ML-DSA (RFC 9964 sections 3 to 6; INV-J1): ML-DSA is never in the default allowlist and is
 * accepted only when the application names it, and only a Java runtime that provides each named parameter set builds
 * such a validator. That check follows every other configuration check and precedes every observer event. Internal
 * builds through the bridge never probe the runtime, so a provider that disappears later gives typed failures.
 * <p>
 * Tokens are signed with Bouncy Castle's deterministic signer, and their keys reach the validator as {@code AKP}
 * JWKs through {@link Jwks} and a {@link StaticJwksSource}; one test instead signs with {@link JwsSigner} and
 * publishes the signer's key through {@link PublishedJwk} and {@link JwksPublisher}. A test that verifies uses the
 * runtime's own ML-DSA where it is provided and Bouncy Castle, installed last, elsewhere, so each branch verifies real
 * tokens.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class JwtValidatorMlDsaTests {
	private static final List<JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65,
			JwsAlgorithm.ML_DSA_87);
	private static final Map<JwsAlgorithm, Integer> SIGNATURE_LENGTHS = Map.of(JwsAlgorithm.ML_DSA_44, 2_420,
			JwsAlgorithm.ML_DSA_65, 3_309, JwsAlgorithm.ML_DSA_87, 4_627);

	// INV-J1: the default, RS256 alone, refuses every ML-DSA token at the header check. An allowlist admits exactly the
	// ML-DSA algorithms it names, alone or beside RS256: with only an RSA key their tokens reach key selection, where
	// no RSA key fits them, RS256 tokens still verify with an RSA key that has no alg, and an unnamed algorithm stays
	// ALGORITHM_NOT_ALLOWED. With AKP keys beside the RSA key, {ML-DSA-65} and {RS256, ML-DSA-44} accept exactly the
	// tokens of the algorithms they name; on a runtime without ML-DSA, Bouncy Castle supplies it for that part.
	@Test
	void mlDsaIsAcceptedOnlyWhenNamedInTheAllowlist(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		StaticJwksSource source = JwtFixtures.source(Fixture.IDP_SIGNING_RSA_2048);
		String rs256 = JwtFixtures.signed(Fixture.IDP_SIGNING_RSA_2048, Algorithm.RS256);

		JwtValidator byDefault = JwtFixtures.validator(source).build();
		JwtFixtures.assertAccepted(byDefault, rs256);
		for (JwsAlgorithm algorithm : ML_DSA)
			JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, byDefault, token(algorithm,
					"unknown-kid"));

		JwtValidator.Builder alone = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_65));
		JwtValidator.Builder beside = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.RS256,
				JwsAlgorithm.ML_DSA_44));
		if (!provided) {
			assertRuntimeRefusal("ML-DSA-65", alone);
			assertRuntimeRefusal("ML-DSA-44", beside);
			withMlDsa(false, JwtValidatorMlDsaTests::assertTheAllowlistDecides);
			return;
		}

		JwtValidator mlDsa65 = alone.build();
		JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, mlDsa65, token(JwsAlgorithm.ML_DSA_65,
				"unknown-kid"));
		JwtFixtures.assertRejected(JoseException.Reason.KEY_ALGORITHM_MISMATCH, mlDsa65, token(JwsAlgorithm.ML_DSA_65,
				JwtFixtures.KID));
		JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, mlDsa65, token(JwsAlgorithm.ML_DSA_44,
				"unknown-kid"));
		JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, mlDsa65, token(JwsAlgorithm.ML_DSA_87,
				"unknown-kid"));
		JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, mlDsa65, rs256);

		JwtValidator mixed = beside.build();
		JwtFixtures.assertAccepted(mixed, rs256);
		JwtFixtures.assertRejected(JoseException.Reason.KEY_ALGORITHM_MISMATCH, mixed, token(JwsAlgorithm.ML_DSA_44,
				JwtFixtures.KID));
		JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, mixed, token(JwsAlgorithm.ML_DSA_65,
				"unknown-kid"));

		withMlDsa(true, JwtValidatorMlDsaTests::assertTheAllowlistDecides);
	}

	// RFC 9964 sections 3, 5 and 6, for each parameter set: a key set holding one AKP key parses through Jwks with its
	// type, alg, no curve and the RFC 7638 thumbprint over alg, kty and pub, computed here independently; a static
	// source over it backs a validator that allows that set alone; and a token signed with the key, whose signature has
	// the set's exact length and verifies independently with Bouncy Castle, is accepted with its kid and without one
	// (the set's only key then being the one candidate), with the claims it carries.
	@Test
	void eachParameterSetVerifiesEndToEndThroughAKeySet(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				JwsAlgorithm algorithm = algorithm(set);
				byte[] raw = MlDsaTestKeys.publicKey(set, seed(set));
				Jwks jwks = JwtFixtures.assertParsedJwks(TestJwk.keySet(List.of(TestJwk.withMlDsaPublicKey(set, raw)
						.kid(keyId(set)).use("sig").toJson())));

				Assertions.assertEquals(1, jwks.getKeys().size());
				Jwk key = jwks.getKeys().get(0);
				Assertions.assertEquals("AKP", key.getKeyType());
				Assertions.assertEquals(Optional.of(algorithm), key.getAlgorithm());
				Assertions.assertEquals(Optional.empty(), key.getCurve());
				Assertions.assertEquals(Optional.of(keyId(set)), key.getKeyId());
				Assertions.assertEquals(Optional.of("sig"), key.getUse());
				Assertions.assertEquals(thumbprint(set, raw), key.getThumbprintSha256());

				JwtValidator validator = JwtFixtures.validator(StaticJwksSource.fromJwks(jwks)).allowedAlgorithms(Set.of(
						algorithm)).build();
				String compact = signed(set, keyId(set), JwtFixtures.claims());
				String[] segments = compact.split("\\.", -1);
				byte[] signature = Base64.getUrlDecoder().decode(segments[2]);
				Assertions.assertEquals(set.getSignatureLength(), signature.length);
				Assertions.assertTrue(MlDsaTestKeys.verify(set, raw, (segments[0] + "." + segments[1]).getBytes(
						StandardCharsets.US_ASCII), signature));

				Jwt jwt = JwtFixtures.assertAccepted(validator, compact);
				Assertions.assertEquals(algorithm, jwt.getAlgorithm());
				Assertions.assertEquals(Optional.of(keyId(set)), jwt.getKeyId());
				Assertions.assertEquals(compact, jwt.toCompactSerialization());
				Assertions.assertEquals(Optional.of("subject-1"), jwt.getClaims().getSubject());

				Jwt withoutKid = JwtFixtures.assertAccepted(validator, MlDsaTestKeys.signedJws(set, seed(set),
						TestJws.builder().alg(set.getStandardName()).payload(JwtFixtures.claims().toJson())));
				Assertions.assertEquals(Optional.empty(), withoutKid.getKeyId());
			}
		});
	}

	// The whole chain for each parameter set (RFC 9964 sections 3 to 6): JwsSigner.fromMlDsaKeyPair signs a token; its
	// public projection is published through PublishedJwk, with its RFC 7638 thumbprint, computed here independently,
	// as its kid, and through JwksPublisher beside an RSA key; the publisher's GET body parses back through
	// Jwks.fromJsonResult, where the key reports that thumbprint; and a validator over a static source of that set,
	// allowing RS256 and the set, accepts the signer's token, whose signature also verifies independently with Bouncy
	// Castle, and still accepts an RS256 token. The key pair comes from the first provider with the set's generator, and
	// verification from the first with its KeyFactory and Signature: the runtime's own where it provides ML-DSA, and
	// Bouncy Castle, installed last, elsewhere.
	@Test
	void eachParameterSetVerifiesFromTheSignerThroughAPublishedKeySet(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		PublishedJwk rsaKey = PublishedJwk.withPublicKey(Fixture.IDP_SIGNING_RSA_2048.getPublicKey())
				.keyId(JwtFixtures.KID).algorithm(JwsAlgorithm.RS256).build();
		String rs256 = JwtFixtures.signed(Fixture.IDP_SIGNING_RSA_2048, Algorithm.RS256);
		JwtClaimsSet claims = JwtClaimsSet.builder().issuer(JwtFixtures.ISSUER).subject("subject-1").audiences(List.of(
				JwtFixtures.AUDIENCE)).issuedAt(JwtFixtures.NOW).expiresAt(JwtFixtures.NOW.plusSeconds(300)).build();

		withMlDsa(provided, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				JwsAlgorithm algorithm = algorithm(set);
				KeyPair pair = keyPair(set);
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm);
				byte[] raw = set.rawPublicKey(signer.getPublicKey().getEncoded());
				Assertions.assertArrayEquals(pair.getPublic().getEncoded(), signer.getPublicKey().getEncoded());
				String keyId = thumbprint(set, raw);
				PublishedJwk mlDsaKey = PublishedJwk.withPublicKey(signer.getPublicKey()).keyId(keyId).algorithm(algorithm)
						.build();
				Assertions.assertEquals("{\"kty\":\"AKP\",\"pub\":\"" + Base64.getUrlEncoder().withoutPadding()
						.encodeToString(raw) + "\",\"use\":\"sig\",\"kid\":\"" + keyId + "\",\"alg\":\""
						+ set.getStandardName() + "\"}", mlDsaKey.toJson());

				JwksPublisher publisher = JwksPublisher.fromKeys(List.of(rsaKey, mlDsaKey));
				String document = new String(publisher.responseFor("GET").toHttpBody(), StandardCharsets.UTF_8);
				Assertions.assertEquals("{\"keys\":[" + rsaKey.toJson() + "," + mlDsaKey.toJson() + "]}", document);

				Jwks jwks = JwtFixtures.assertParsedJwks(document);
				Assertions.assertEquals(2, jwks.getKeys().size());
				Jwk key = jwks.getKeys().get(1);
				Assertions.assertEquals("AKP", key.getKeyType());
				Assertions.assertEquals(Optional.of(keyId), key.getKeyId());
				Assertions.assertEquals(Optional.of(algorithm), key.getAlgorithm());
				Assertions.assertEquals(keyId, key.getThumbprintSha256());

				String compact = signer.fromHeaderAndClaims(JwtSigningHeader.withType(JwtType.JWT).keyId(keyId).build(),
						claims);
				String[] segments = compact.split("\\.", -1);
				Assertions.assertEquals(3, segments.length);
				Assertions.assertTrue(MlDsaTestKeys.verify(set, raw, (segments[0] + "." + segments[1]).getBytes(
						StandardCharsets.US_ASCII), Base64.getUrlDecoder().decode(segments[2])), set.getStandardName());

				JwtValidator validator = JwtFixtures.validator(StaticJwksSource.fromJwks(jwks)).allowedAlgorithms(Set.of(
						JwsAlgorithm.RS256, algorithm)).build();
				Jwt jwt = JwtFixtures.assertAccepted(validator, compact);
				Assertions.assertEquals(algorithm, jwt.getAlgorithm());
				Assertions.assertEquals(Optional.of(keyId), jwt.getKeyId());
				Assertions.assertEquals(Optional.of("subject-1"), jwt.getClaims().getSubject());
				Assertions.assertEquals(JwsAlgorithm.RS256, JwtFixtures.assertAccepted(validator, rs256).getAlgorithm());
			}
		});
	}

	// R-ALG-6: an allowlist of RS256 and ML-DSA-65 over an RSA key without alg and an ML-DSA-65 key verifies both kinds
	// of token, with and without a kid, as RS256 alone did in 1.0.0; with PS256 also allowed, the RSA key without alg
	// fits no RSA token, as in 1.0.0, while the ML-DSA-65 token still verifies.
	@Test
	void rsaKeysWithoutAlgStillVerifyBesideMlDsa(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			StaticJwksSource source = JwtFixtures.source(JwtFixtures.jwk(Fixture.IDP_SIGNING_RSA_2048).toJson(),
					mlDsaJwk(MlDsaParameterSet.ML_DSA_65));
			Assertions.assertEquals(2, source.getJwks().getKeys().size());
			String rs256 = JwtFixtures.signed(Fixture.IDP_SIGNING_RSA_2048, Algorithm.RS256);
			String rs256WithoutKid = TestJws.withAlgorithm(Algorithm.RS256).payload(JwtFixtures.claims().toJson())
					.sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
			String mlDsa65 = signed(MlDsaParameterSet.ML_DSA_65, keyId(MlDsaParameterSet.ML_DSA_65),
					JwtFixtures.claims());

			JwtValidator both = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.RS256,
					JwsAlgorithm.ML_DSA_65)).build();
			Assertions.assertEquals(JwsAlgorithm.RS256, JwtFixtures.assertAccepted(both, rs256).getAlgorithm());
			Assertions.assertEquals(JwsAlgorithm.RS256, JwtFixtures.assertAccepted(both, rs256WithoutKid)
					.getAlgorithm());
			Assertions.assertEquals(JwsAlgorithm.ML_DSA_65, JwtFixtures.assertAccepted(both, mlDsa65).getAlgorithm());

			JwtValidator twoRsa = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.RS256,
					JwsAlgorithm.PS256, JwsAlgorithm.ML_DSA_65)).build();
			JwtFixtures.assertRejected(JoseException.Reason.KEY_ALGORITHM_MISMATCH, twoRsa, rs256);
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, twoRsa, rs256WithoutKid);
			Assertions.assertEquals(JwsAlgorithm.ML_DSA_65, JwtFixtures.assertAccepted(twoRsa, mlDsa65)
					.getAlgorithm());
		});
	}

	// F1 and the plan's failure list: an ML-DSA token naming the kid of another parameter set's key is
	// KEY_ALGORITHM_MISMATCH; a changed byte in the signature's challenge or hint encoding, or in the payload, is
	// SIGNATURE_MISMATCH; a header relabelled to another set no longer matches the signature's length, so it is
	// SIGNATURE_MALFORMED before any key is selected; and an ML-DSA-87 token with 2 KiB of claims is TOKEN_TOO_LARGE
	// under an 8,192-character limit, while the default limit accepts it.
	@Test
	void mlDsaFailuresAreTypedRejections(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		withMlDsa(provided, () -> {
			StaticJwksSource source = JwtFixtures.source(mlDsaJwk(MlDsaParameterSet.ML_DSA_44),
					mlDsaJwk(MlDsaParameterSet.ML_DSA_65), mlDsaJwk(MlDsaParameterSet.ML_DSA_87));
			Assertions.assertEquals(3, source.getJwks().getKeys().size());
			JwtValidator validator = JwtFixtures.validator(source).allowedAlgorithms(Set.copyOf(ML_DSA)).build();

			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				String own = signed(set, keyId(set), JwtFixtures.claims());
				String[] segments = own.split("\\.", -1);
				JwtFixtures.assertAccepted(validator, own);

				for (MlDsaParameterSet other : MlDsaParameterSet.values()) {
					if (other == set)
						continue;
					JwtFixtures.assertRejected(JoseException.Reason.KEY_ALGORITHM_MISMATCH, validator, signed(set,
							keyId(other), JwtFixtures.claims()));
					JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MALFORMED, validator, TestJws.builder()
							.alg(other.getStandardName()).kid(keyId(set)).payload(JwtFixtures.claims().toJson())
							.withSignatureSegment(segments[2]));
				}

				byte[] signature = Base64.getUrlDecoder().decode(segments[2]);
				for (int index : List.of(0, signature.length / 2, signature.length - 1)) {
					byte[] changed = signature.clone();
					changed[index] ^= 1;
					JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MISMATCH, validator, segments[0] + "."
							+ segments[1] + "." + TestJws.base64Url(changed));
				}
				JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MISMATCH, validator, segments[0] + "."
						+ TestJws.base64Url(JwtFixtures.claims().toJson() + " ") + "." + segments[2]);
			}

			MlDsaParameterSet largest = MlDsaParameterSet.ML_DSA_87;
			TestClaims large = JwtFixtures.claims().put("padding", "x".repeat(2_048));
			String big = signed(largest, keyId(largest), large);
			Assertions.assertTrue(big.length() > 8_192, () -> String.valueOf(big.length()));
			JwtFixtures.assertRejected(JoseException.Reason.TOKEN_TOO_LARGE, JwtFixtures.validator(source)
					.allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_87)).maximumTokenLength(8_192).build(), big);
			JwtFixtures.assertAccepted(JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_87))
					.build(), big);
		});
	}

	// R-AKP-10: a skipped AKP key never fails its set. With the test provider decoding every ML-DSA key to another
	// encoding, on every runtime, a key set of an RSA key and an AKP key keeps only the RSA key, so an ML-DSA token for
	// the skipped key is UNKNOWN_KEY while RS256 tokens still verify; and a key set of AKP keys alone parses with no
	// usable key, which a static source refuses and a remote source holds, so its ML-DSA tokens are UNKNOWN_KEY too. A
	// runtime without ML-DSA builds such validators through the internal bridge, as discovery does.
	@Test
	void skippedAkpKeysNeverFailTheirSet(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		String mlDsa65 = signed(MlDsaParameterSet.ML_DSA_65, keyId(MlDsaParameterSet.ML_DSA_65), JwtFixtures.claims());
		String rs256 = JwtFixtures.signed(Fixture.IDP_SIGNING_RSA_2048, Algorithm.RS256);
		String onlyAkp = TestJwk.keySet(List.of(mlDsaJwk(MlDsaParameterSet.ML_DSA_44),
				mlDsaJwk(MlDsaParameterSet.ML_DSA_65)));

		try (MlDsaTestProvider.Installation ignored = MlDsaTestProvider.installFirst(
				MlDsaTestProvider.Behavior.OTHER_ENCODING)) {
			Jwks mixed = JwtFixtures.assertParsedJwks(TestJwk.keySet(List.of(JwtFixtures.jwk(
					Fixture.IDP_SIGNING_RSA_2048).toJson(), mlDsaJwk(MlDsaParameterSet.ML_DSA_65))));
			Assertions.assertEquals(List.of("RSA"), mixed.getKeys().stream().map(Jwk::getKeyType).toList());
			JwtValidator validator = build(provided, JwtFixtures.validator(StaticJwksSource.fromJwks(mixed))
					.allowedAlgorithms(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_65)));
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, validator, mlDsa65);
			JwtFixtures.assertAccepted(validator, rs256);

			Jwks none = JwtFixtures.assertParsedJwks(onlyAkp);
			Assertions.assertEquals(List.of(), none.getKeys());
			Assertions.assertEquals("A static JSON Web Key source needs at least one usable key.",
					Assertions.assertThrows(IllegalArgumentException.class, () -> StaticJwksSource.fromJwks(none))
							.getMessage());

			RemoteJwksSource remote = JwksCacheTests.source(JwksCacheTests.MemoryHttpClient.answering(
					JwksCacheTests.Answer.fromJson(200, null, onlyAkp)), JwtFixtures.clock()).build();
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, build(provided, JwtFixtures.validator(remote)
					.allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_65))), mlDsa65);
		}
	}

	// R-RT-1: on a runtime without ML-DSA the build throws the fixed message naming the first missing parameter set,
	// and the observer hears nothing, not even the any-audience event the build would otherwise report. Every other
	// configuration error still wins: HMAC and an empty allowlist give their IAE, and a missing key source or audience
	// gives its own ISE. On a runtime with ML-DSA the same build succeeds and reports the event once.
	@Test
	void theRuntimeCheckFollowsTheOtherChecksAndPrecedesEveryEvent(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		StaticJwksSource source = JwtFixtures.source(Fixture.IDP_SIGNING_RSA_2048);

		for (JwsAlgorithm algorithm : ML_DSA) {
			RecordingObserver<JoseObserver> observer = RecordingObserver.fromInterface(JoseObserver.class);
			JwtValidator.Builder anyAudience = JwtValidator.withIssuer(JwtFixtures.ISSUER).jwksSource(source)
					.acceptAnyAudience(true).allowedAlgorithms(Set.of(algorithm)).observer(observer.getObserver());

			if (provided) {
				Assertions.assertNotNull(anyAudience.build());
				Assertions.assertEquals(List.of("didAcceptAnyAudience"), observer.getCalls().stream()
						.map(RecordingObserver.Call::getMethodName).toList());
			} else {
				assertRuntimeRefusal(algorithm.getWireValue(), anyAudience);
				Assertions.assertEquals(List.of(), observer.getCalls());
			}

			Assertions.assertEquals("A JwtValidator verifies only with public keys, so it cannot allow HS384.",
					Assertions.assertThrows(IllegalArgumentException.class, () -> JwtFixtures.validator(source)
							.allowedAlgorithms(Set.of(algorithm, JwsAlgorithm.HS384)).build()).getMessage());
			Assertions.assertEquals("Accept any audience, or set expected audiences, but not both.",
					Assertions.assertThrows(IllegalArgumentException.class, () -> JwtFixtures.validator(source)
							.acceptAnyAudience(true).allowedAlgorithms(Set.of(algorithm)).build()).getMessage());
			Assertions.assertEquals("A JwtValidator needs a JSON Web Key source.", Assertions.assertThrows(
					IllegalStateException.class, () -> JwtValidator.withIssuer(JwtFixtures.ISSUER).expectedAudiences(
							Set.of(JwtFixtures.AUDIENCE)).allowedAlgorithms(Set.of(algorithm)).build()).getMessage());
			Assertions.assertEquals("A JwtValidator needs expected audiences, unless it accepts any audience.",
					Assertions.assertThrows(IllegalStateException.class, () -> JwtValidator.withIssuer(JwtFixtures.ISSUER)
							.jwksSource(source).allowedAlgorithms(Set.of(algorithm)).build()).getMessage());
		}
	}

	// F13: a validator built through the bridge never probes the runtime, so on a runtime without ML-DSA it builds,
	// keeps every other configuration check, and gives typed failures rather than the ISE. With Bouncy Castle installed
	// for the public build and removed afterwards, the validator that build made behaves the same way.
	@Test
	void theBridgeBuildNeverProbesTheRuntime(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);
		StaticJwksSource source = JwtFixtures.source(Fixture.IDP_SIGNING_RSA_2048);

		for (JwsAlgorithm algorithm : ML_DSA) {
			JwtValidator bridged = JwtValidationAccess.get().buildWithoutRuntimeProbe(JwtFixtures.validator(source)
					.allowedAlgorithms(Set.of(algorithm)));
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, bridged, token(algorithm, "unknown-kid"));
			JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MALFORMED, bridged, TestJws.builder()
					.alg(algorithm.getWireValue()).kid("unknown-kid").payload(JwtFixtures.claims().toJson())
					.withSignature(new byte[64]));
			Assertions.assertEquals("A JwtValidator verifies only with public keys, so it cannot allow HS256.",
					Assertions.assertThrows(IllegalArgumentException.class, () -> JwtValidationAccess.get()
							.buildWithoutRuntimeProbe(JwtFixtures.validator(source).allowedAlgorithms(Set.of(algorithm,
									JwsAlgorithm.HS256)))).getMessage());

			JwtValidator built;
			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				built = JwtFixtures.validator(source).allowedAlgorithms(Set.of(algorithm)).build();
			}
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, built, token(algorithm, "unknown-kid"));
		}
	}

	// R-RT-6 with F13: on a runtime without ML-DSA, a validator built and an AKP key parsed while Bouncy Castle is
	// installed last accept a valid token; once Bouncy Castle is removed, the same validator refuses the same token as
	// SIGNATURE_MISMATCH, the key's provider failure, and a validator built through the bridge over the same key set
	// parsed again afterwards, where the AKP key is skipped, refuses it as UNKNOWN_KEY. Neither throws. Where the
	// runtime provides ML-DSA, nothing is removed and both validators accept the token.
	@Test
	void keysParsedBeforeTheProviderIsRemovedFailTyped(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			String compact = signed(set, keyId(set), JwtFixtures.claims());

			JwtValidator built;
			if (provided) {
				built = acceptingValidator(set, compact);
			} else {
				try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
					built = acceptingValidator(set, compact);
				}
			}

			StaticJwksSource parsedAfter = JwtFixtures.source(JwtFixtures.jwk(Fixture.IDP_SIGNING_RSA_2048).toJson(),
					mlDsaJwk(set));
			JwtValidator bridged = JwtValidationAccess.get().buildWithoutRuntimeProbe(JwtFixtures.validator(parsedAfter)
					.allowedAlgorithms(Set.of(algorithm)));
			if (provided) {
				JwtFixtures.assertAccepted(built, compact);
				JwtFixtures.assertAccepted(bridged, compact);
				continue;
			}

			Assertions.assertEquals(1, parsedAfter.getJwks().getKeys().size());
			JwtFixtures.assertRejected(JoseException.Reason.SIGNATURE_MISMATCH, built, compact);
			JwtFixtures.assertRejected(JoseException.Reason.UNKNOWN_KEY, bridged, compact);
		}
	}

	/**
	 * A validator that allows {@code set} alone, built publicly over the RSA fixture key and this class's AKP key for
	 * {@code set}, both parsed now, after checking that it accepts {@code compact}.
	 */
	private static @NonNull JwtValidator acceptingValidator(@NonNull MlDsaParameterSet set,
																												 @NonNull String compact) {
		StaticJwksSource source = JwtFixtures.source(JwtFixtures.jwk(Fixture.IDP_SIGNING_RSA_2048).toJson(),
				mlDsaJwk(set));
		Assertions.assertEquals(2, source.getJwks().getKeys().size());
		JwtValidator validator = JwtFixtures.validator(source).allowedAlgorithms(Set.of(algorithm(set))).build();
		Assertions.assertEquals(algorithm(set), JwtFixtures.assertAccepted(validator, compact).getAlgorithm());
		return validator;
	}

	/**
	 * A token for {@code algorithm} with {@code kid}, the default claims and an all-zero signature of the algorithm's
	 * exact length, so it passes the shape check and reaches key selection.
	 */
	private static @NonNull String token(@NonNull JwsAlgorithm algorithm,
																			 @NonNull String keyId) {
		return TestJws.builder().alg(algorithm.getWireValue()).kid(keyId).payload(JwtFixtures.claims().toJson())
				.withSignature(new byte[SIGNATURE_LENGTHS.getOrDefault(algorithm, 0)]);
	}

	private static void assertRuntimeRefusal(@NonNull String parameterSet,
																					 JwtValidator.@NonNull Builder builder) {
		Assertions.assertEquals("The Java runtime does not provide " + parameterSet + ".", Assertions.assertThrows(
				IllegalStateException.class, builder::build).getMessage());
	}

	/**
	 * With ML-DSA available and AKP keys for every parameter set beside the RSA key: the default accepts only RS256,
	 * {@code {ML-DSA-65}} accepts only the ML-DSA-65 token, and {@code {RS256, ML-DSA-44}} accepts the RS256 and
	 * ML-DSA-44 tokens; each other token is {@code ALGORITHM_NOT_ALLOWED}.
	 */
	private static void assertTheAllowlistDecides() {
		StaticJwksSource source = JwtFixtures.source(JwtFixtures.jwk(Fixture.IDP_SIGNING_RSA_2048).toJson(),
				mlDsaJwk(MlDsaParameterSet.ML_DSA_44), mlDsaJwk(MlDsaParameterSet.ML_DSA_65),
				mlDsaJwk(MlDsaParameterSet.ML_DSA_87));
		Assertions.assertEquals(4, source.getJwks().getKeys().size());
		String rs256 = JwtFixtures.signed(Fixture.IDP_SIGNING_RSA_2048, Algorithm.RS256);

		JwtValidator byDefault = JwtFixtures.validator(source).build();
		JwtValidator alone = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_65)).build();
		JwtValidator beside = JwtFixtures.validator(source).allowedAlgorithms(Set.of(JwsAlgorithm.RS256,
				JwsAlgorithm.ML_DSA_44)).build();

		JwtFixtures.assertAccepted(byDefault, rs256);
		JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, alone, rs256);
		JwtFixtures.assertAccepted(beside, rs256);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			String compact = signed(set, keyId(set), JwtFixtures.claims());

			JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, byDefault, compact);
			assertDecided(alone, compact, algorithm == JwsAlgorithm.ML_DSA_65, algorithm);
			assertDecided(beside, compact, algorithm == JwsAlgorithm.ML_DSA_44, algorithm);
		}
	}

	private static void assertDecided(@NonNull JwtValidator validator,
																		@NonNull String compact,
																		boolean accepted,
																		@NonNull JwsAlgorithm algorithm) {
		if (accepted)
			Assertions.assertEquals(algorithm, JwtFixtures.assertAccepted(validator, compact).getAlgorithm());
		else
			JwtFixtures.assertRejected(JoseException.Reason.ALGORITHM_NOT_ALLOWED, validator, compact);
	}

	/**
	 * Runs {@code scenario} with ML-DSA available: the runtime's own where {@code provided}, otherwise Bouncy Castle's,
	 * installed last for the scenario.
	 */
	private static void withMlDsa(boolean provided,
																@NonNull Runnable scenario) {
		if (provided) {
			scenario.run();
			return;
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			scenario.run();
		}
	}

	/**
	 * A key pair from the first provider with {@code set}'s generator: the runtime's own where it provides ML-DSA, and
	 * otherwise Bouncy Castle's, installed last by {@link #withMlDsa(boolean, Runnable)}.
	 */
	private static @NonNull KeyPair keyPair(@NonNull MlDsaParameterSet set) {
		try {
			return KeyPairGenerator.getInstance(set.getStandardName()).generateKeyPair();
		} catch (NoSuchAlgorithmException unavailable) {
			throw new AssertionError(unavailable);
		}
	}

	/**
	 * Builds publicly where the runtime provides ML-DSA, and otherwise through the bridge, which never probes it.
	 */
	private static @NonNull JwtValidator build(boolean provided,
																						 JwtValidator.@NonNull Builder builder) {
		return provided ? builder.build() : JwtValidationAccess.get().buildWithoutRuntimeProbe(builder);
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	/**
	 * The seed of this class's test key for {@code set}.
	 */
	private static byte @NonNull [] seed(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.seed(0x60 + MlDsaTestKeys.number(set));
	}

	private static @NonNull String keyId(@NonNull MlDsaParameterSet set) {
		return "key-" + set.getStandardName();
	}

	/**
	 * The {@code AKP} JWK of this class's test key for {@code set}, with its {@code kid} and {@code alg}.
	 */
	private static @NonNull String mlDsaJwk(@NonNull MlDsaParameterSet set) {
		return TestJwk.withMlDsaPublicKey(set, MlDsaTestKeys.publicKey(set, seed(set))).kid(keyId(set)).toJson();
	}

	/**
	 * A compact JWS with {@code alg} the set's name, {@code kid} and {@code claims}, signed by this class's test key for
	 * {@code set}.
	 */
	private static @NonNull String signed(@NonNull MlDsaParameterSet set,
																				@NonNull String keyId,
																				@NonNull TestClaims claims) {
		return MlDsaTestKeys.signedJws(set, seed(set), TestJws.builder().alg(set.getStandardName()).kid(keyId)
				.payload(claims.toJson()));
	}

	/**
	 * The RFC 9964 section 6 thumbprint of an {@code AKP} key, computed here: SHA-256 over {@code alg}, {@code kty}
	 * and {@code pub}, in that order, without whitespace, in unpadded base64url.
	 */
	private static @NonNull String thumbprint(@NonNull MlDsaParameterSet set,
																						byte @NonNull [] raw) {
		String canonical = "{\"alg\":\"" + set.getStandardName() + "\",\"kty\":\"AKP\",\"pub\":\""
				+ Base64.getUrlEncoder().withoutPadding().encodeToString(raw) + "\"}";

		try {
			return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(
					canonical.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException impossible) {
			throw new AssertionError(impossible);
		}
	}
}
