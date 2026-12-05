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

import com.revetsec.internal.crypto.KeyRejectedException;
import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.jose.JwkSkipReason;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.MlDsaTestProvider;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

/**
 * {@link JwkParser} with ML-DSA ({@code AKP}) keys (RFC 9964 sections 3, 5 and 6; INV-J3, INV-J5). An {@code AKP} key
 * needs {@code alg}, which alone fixes its parameter set, and a {@code pub} of exactly that set's length in canonical
 * unpadded base64url; {@code priv} makes it a private key; its {@code crv} is ignored. A key with at least half of
 * its {@code t1} coefficients within 63 of 0, 512 or 1,023 is {@link JwkSkipReason#WEAK_KEY} on every runtime, before
 * the runtime is consulted. Only a Java runtime that decodes the key, through the set's own {@code KeyFactory}, to
 * exactly the same encoding can use it; any other is {@link JwkSkipReason#UNAVAILABLE_ALGORITHM}, which no earlier
 * rule's reason ever yields to. An {@code x5c} certificate must hold exactly the same encoding. The thumbprint covers
 * {@code alg}, {@code kty} and {@code pub}.
 * <p>
 * Tests that need a usable key on every runtime install Bouncy Castle at the end of the provider list, so the
 * runtime's own ML-DSA, where present, still comes first; others install the test provider at the head.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class JwkParserMlDsaTests {
	private static final @NonNull List<RfcKey> RFC_KEYS = List.of(
			new RfcKey(MlDsaParameterSet.ML_DSA_44, RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY,
					RfcMlDsaExamples.ML_DSA_44_KEY_ID),
			new RfcKey(MlDsaParameterSet.ML_DSA_65, RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY,
					RfcMlDsaExamples.ML_DSA_65_KEY_ID),
			new RfcKey(MlDsaParameterSet.ML_DSA_87, RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY,
					RfcMlDsaExamples.ML_DSA_87_KEY_ID));

	// RFC 9964 Appendix A.1 and section 6: each example key parses, where some provider offers ML-DSA, with its kid as
	// its thumbprint, its alg, no curve and exactly its SubjectPublicKeyInfo. On a runtime without ML-DSA the key is
	// skipped as UNAVAILABLE_ALGORITHM, and with Bouncy Castle installed last it parses there too.
	@Test
	void theRfcExampleKeysParseWithTheirKidsAsThumbprints(@NonNull TestReporter reporter) throws SkippedKeyException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (RfcKey key : RFC_KEYS) {
			String json = TestJwk.akpWithPub(key.pub()).alg(key.set().getStandardName()).kid(key.kid()).toJson();

			if (provided)
				assertUsable(key.set(), MlDsaTestKeys.base64Url(key.pub()), key.kid(), json);
			else
				JwkParserTests.assertSkipped(JwkSkipReason.UNAVAILABLE_ALGORITHM, json);

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				assertUsable(key.set(), MlDsaTestKeys.base64Url(key.pub()), key.kid(), json);
			}
		}
	}

	// INV-J3: RFC 9964 section 3 requires alg on every AKP key, so an AKP key without one is malformed, on every
	// runtime and whatever its pub, before the runtime is consulted.
	@Test
	void anAkpKeyWithoutAlgIsSkippedAsMalformed() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String withoutAlg = TestJwk.withMlDsaPublicKey(set, rawKey(set)).withoutMember("alg").toJson();
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, withoutAlg);
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.akpWithPub("AAAA").toJson());

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, withoutAlg);
			}
		}
	}

	// INV-J5, rule 7: pub must be exactly the set's text length (1,750, 2,603 or 3,456 characters) of canonical unpadded
	// base64url. One character short or long, padding, whitespace, the standard alphabet, unused trailing bits, another
	// set's length, an empty, missing or non-string pub are MALFORMED_KEY on every runtime, even where the runtime could
	// decode the key, and the unchanged pub is usable there.
	@Test
	void publicKeyLengthsAreExactForEachParameterSet() throws SkippedKeyException {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rawKey(set);
			String pub = TestJws.base64Url(raw);
			Assertions.assertEquals(set.getPublicKeyTextLength(), pub.length());

			List<String> malformed = new ArrayList<>(List.of(
					pub.substring(1),
					pub + "A",
					pub + "=",
					pub + "==",
					pub.substring(0, pub.length() - 2) + "==",
					pub.substring(0, 100) + " " + pub.substring(101),
					pub.substring(0, 100) + "\n" + pub.substring(100),
					pub.substring(0, 100) + "+" + pub.substring(101),
					pub.substring(0, 100) + "/" + pub.substring(101),
					""));
			if (pub.length() % 4 != 0)
				malformed.add(TestJws.withNonCanonicalTrailingBits(pub));
			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					malformed.add(TestJws.base64Url(rawKey(other)));

			List<String> jwks = new ArrayList<>();
			for (String bad : malformed)
				jwks.add(TestJwk.akpWithPub(bad).alg(set.getStandardName()).toJson());
			jwks.add(TestJwk.withMlDsaPublicKey(set, raw).withoutMember("pub").toJson());
			for (String value : List.of("null", "1312", "[]", "{}", "true"))
				jwks.add(TestJwk.withMlDsaPublicKey(set, raw).member("pub", value).toJson());

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				for (String json : jwks)
					JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, json);
				assertUsable(set, raw, null, TestJwk.withMlDsaPublicKey(set, raw).toJson());
			}
			for (String json : jwks)
				JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, json);
		}
	}

	// INV-J3, rule 3: priv on an AKP key is a private member whatever its value or type, on every runtime, even with
	// alg missing. priv on an RSA, EC or OKP key stays an ignored unknown member, as in 1.0.0.
	@Test
	void privOnAnAkpKeyIsAPrivateMemberWhateverItsValue() throws SkippedKeyException {
		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			for (String value : List.of("\"AAAA\"", "\"\"", "null", "1", "{}", "[]")) {
				JwkParserTests.assertSkipped(JwkSkipReason.PRIVATE_KEY_MEMBERS, TestJwk.withMlDsaPublicKey(set,
						rawKey(set)).member("priv", value).toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.PRIVATE_KEY_MEMBERS, TestJwk.withMlDsaPublicKey(set,
						rawKey(set)).withoutMember("alg").member("priv", value).toJson());
			}

		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256, Fixture.ED25519))
			Assertions.assertEquals(fixture.getKeyType(), JwkParserTests.parse(TestJwk.withFixture(fixture)
					.member("priv", "\"AAAA\"").toJson()).keyType());
	}

	// Rule 5: on an AKP key, a name that is no JwsAlgorithm wire value, composite and lower-case names included, or a
	// non-string alg, is UNSUPPORTED_ALGORITHM; a classical algorithm is ALGORITHM_MISMATCH. Both precede the pub checks.
	@Test
	void compositeAndUnknownAlgorithmsAreUnsupportedNotMalformed() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rawKey(set);

			for (String name : List.of("ML-DSA-128", "SLH-DSA-SHA2-128s", "ml-dsa-65", "ML-DSA-44-ES256",
					"ML-DSA-65-Ed25519", "ML-DSA", "MLDSA65", "ML-DSA-65 ", "")) {
				JwkParserTests.assertSkipped(JwkSkipReason.UNSUPPORTED_ALGORITHM, TestJwk.withMlDsaPublicKey(set, raw)
						.alg(name).toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.UNSUPPORTED_ALGORITHM, TestJwk.akpWithPub("A").alg(name)
						.toJson());
			}
			for (String value : List.of("44", "null", "{}", "[\"ML-DSA-44\"]"))
				JwkParserTests.assertSkipped(JwkSkipReason.UNSUPPORTED_ALGORITHM, TestJwk.withMlDsaPublicKey(set, raw)
						.member("alg", value).toJson());

			for (String name : List.of("RS256", "PS256", "ES256", "EdDSA", "Ed25519", "HS256")) {
				JwkParserTests.assertSkipped(JwkSkipReason.ALGORITHM_MISMATCH, TestJwk.withMlDsaPublicKey(set, raw)
						.alg(name).toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.ALGORITHM_MISMATCH, TestJwk.akpWithPub("A").alg(name)
						.toJson());
			}
		}
	}

	// An ML-DSA alg on an RSA key, an EC key on each curve or an Ed25519 key is an algorithm mismatch; the same keys
	// with their own algorithm still parse.
	@Test
	void anMlDsaAlgOnAClassicalKeyIsAnAlgorithmMismatch() throws SkippedKeyException {
		Map<Fixture, JwsAlgorithm> keys = new EnumMap<>(Fixture.class);
		keys.put(Fixture.IDP_SIGNING_RSA_2048, JwsAlgorithm.RS256);
		keys.put(Fixture.IDP_SIGNING_EC_P256, JwsAlgorithm.ES256);
		keys.put(Fixture.IDP_SIGNING_EC_P384, JwsAlgorithm.ES384);
		keys.put(Fixture.IDP_SIGNING_EC_P521, JwsAlgorithm.ES512);
		keys.put(Fixture.ED25519, JwsAlgorithm.ED25519);

		for (Map.Entry<Fixture, JwsAlgorithm> key : keys.entrySet()) {
			Assertions.assertEquals(key.getValue(), JwkParserTests.parse(TestJwk.withFixture(key.getKey())
					.alg(key.getValue().getWireValue()).toJson()).algorithm());
			for (JwsAlgorithm mlDsa : List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87))
				JwkParserTests.assertSkipped(JwkSkipReason.ALGORITHM_MISMATCH, TestJwk.withFixture(key.getKey())
						.alg(mlDsa.getWireValue()).toJson());
		}
	}

	// An alg that names another ML-DSA parameter set fixes that set's length, so a pub of this set's length is
	// malformed under it.
	@Test
	void algFixesThePublicKeyLength() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.withMlDsaPublicKey(set,
							rawKey(set)).alg(other.getStandardName()).toJson());
	}

	// R-AKP-4: crv on an AKP key, of any value or JSON type, is neither UNSUPPORTED_CURVE nor an algorithm mismatch.
	// The key parses exactly as it does without crv, with no curve and the same thumbprint.
	@Test
	void crvOnAnAkpKeyIsIgnored() throws SkippedKeyException {
		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] raw = rawKey(set);
				VerificationKey plain = JwkParserTests.parse(TestJwk.withMlDsaPublicKey(set, raw).toJson());

				for (String value : List.of("\"P-256\"", "\"Ed25519\"", "\"ML-DSA-44\"", "\"secp256k1\"", "\"\"", "1",
						"null", "{}", "[]")) {
					VerificationKey parsed = JwkParserTests.parse(TestJwk.withMlDsaPublicKey(set, raw).member("crv", value)
							.toJson());
					Assertions.assertNull(parsed.curve(), value);
					Assertions.assertEquals(plain.thumbprintSha256(), parsed.thumbprintSha256(), value);
					Assertions.assertEquals(plain.algorithm(), parsed.algorithm(), value);
				}
			}
		}
	}

	// Rule 4: use enc, or key_ops without verify, is NOT_A_VERIFICATION_KEY on every runtime; use sig and key_ops
	// verify are usable where ML-DSA is.
	@Test
	void anAkpKeyForAnythingButVerificationIsSkipped() throws SkippedKeyException {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rawKey(set);
			JwkParserTests.assertSkipped(JwkSkipReason.NOT_A_VERIFICATION_KEY, TestJwk.withMlDsaPublicKey(set, raw)
					.use("enc").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.NOT_A_VERIFICATION_KEY, TestJwk.withMlDsaPublicKey(set, raw)
					.keyOps(List.of("sign")).toJson());

			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				Assertions.assertEquals("sig", JwkParserTests.parse(TestJwk.withMlDsaPublicKey(set, raw).use("sig")
						.toJson()).use());
				JwkParserTests.parse(TestJwk.withMlDsaPublicKey(set, raw).keyOps(List.of("verify")).toJson());
			}
		}
	}

	// The rules run in order: a malformed member always wins over an unavailable algorithm, a private member over a
	// missing alg, a key type that differs in case is unsupported, and the runtime check precedes x5c.
	@Test
	void theRulesRunInOrder(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = rawKey(set);
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.akpWithPub(TestJws.base64Url(raw)
					.substring(1)).alg(set.getStandardName()).toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.withMlDsaPublicKey(set, raw).kid("")
					.toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.withMlDsaPublicKey(set, raw)
					.member("issuer", "1").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, TestJwk.withMlDsaPublicKey(set, raw)
					.withoutMember("alg").member("crv", "\"secp256k1\"").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.PRIVATE_KEY_MEMBERS, TestJwk.withMlDsaPublicKey(set, raw)
					.withoutMember("alg").member("priv", "\"AAAA\"").use("enc").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.NOT_A_VERIFICATION_KEY, TestJwk.akpWithPub("A").use("enc")
					.toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.UNSUPPORTED_ALGORITHM, TestJwk.akpWithPub("A").alg("ML-DSA-128")
					.withoutMember("pub").toJson());

			for (String keyType : List.of("akp", "Akp", "AKP ", " AKP", "AKP2"))
				JwkParserTests.assertSkipped(JwkSkipReason.UNSUPPORTED_KEY_TYPE, TestJwk.withMlDsaPublicKey(set, raw)
						.member("kty", "\"" + keyType + "\"").toJson());

			String wrongCertificate = TestJwk.withMlDsaPublicKey(set, raw).x5c(List.of(Fixture.SP_SIGNING_RSA_2048
					.getCertificate().orElseThrow())).toJson();
			JwkParserTests.assertSkipped(provided ? JwkSkipReason.CERTIFICATE_MISMATCH
					: JwkSkipReason.UNAVAILABLE_ALGORITHM, wrongCertificate);
		}
	}

	// R-KEY-3, rule 11: a key with at least half of its t1 coefficients within 63 of 0, 512 or 1,023 is WEAK_KEY on
	// every runtime, decided before any provider is asked: on this runtime, with Bouncy Castle installed last, and with
	// a KeyFactory installed first that decodes every key. Exactly half is weak, at 0, 63, 449, 512, 575, 960 and 1,023
	// alike; the same key with one fewer is usable wherever ML-DSA is, and UNAVAILABLE_ALGORITHM elsewhere.
	@Test
	void degenerateKeysAreWeakOnEveryRuntime(@NonNull TestReporter reporter) throws SkippedKeyException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = set.getRows() * 256;

			for (int value : List.of(0, 63, 449, 512, 575, 960, 1_023)) {
				byte[] weak = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2);
				byte[] usable = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2 - 1);
				String weakJson = TestJwk.withMlDsaPublicKey(set, weak).toJson();
				String usableJson = TestJwk.withMlDsaPublicKey(set, usable).toJson();

				JwkParserTests.assertSkipped(JwkSkipReason.WEAK_KEY, weakJson);
				if (provided)
					assertUsable(set, usable, null, usableJson);
				else
					JwkParserTests.assertSkipped(JwkSkipReason.UNAVAILABLE_ALGORITHM, usableJson);

				try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
					JwkParserTests.assertSkipped(JwkSkipReason.WEAK_KEY, weakJson);
					assertUsable(set, usable, null, usableJson);
				}

				try (MlDsaTestProvider.Installation ignored = MlDsaTestProvider.installFirst(
						MlDsaTestProvider.Behavior.EXACT)) {
					JwkParserTests.assertSkipped(JwkSkipReason.WEAK_KEY, weakJson);
					assertUsable(set, usable, null, usableJson);
				}
			}
		}
	}

	// Rule order around rule 11: a degenerate key that is also malformed (one character short, unused trailing bits,
	// an empty kid, no alg, another set's alg) is MALFORMED_KEY; with priv it is PRIVATE_KEY_MEMBERS, with use enc
	// NOT_A_VERIFICATION_KEY and with a classical alg ALGORITHM_MISMATCH. Otherwise valid, it is WEAK_KEY on both
	// branches, never UNAVAILABLE_ALGORITHM, and a certificate that does not hold it does not change that.
	@Test
	void theWeakKeyRuleRunsAfterTheStructuralRulesAndBeforeTheRuntime(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] weak = MlDsaTestKeys.publicKeyStartingWith(set, 0, set.getRows() * 256);
			String pub = TestJws.base64Url(weak);
			List<String> malformed = new ArrayList<>(List.of(
					TestJwk.akpWithPub(pub.substring(1)).alg(set.getStandardName()).toJson(),
					TestJwk.withMlDsaPublicKey(set, weak).kid("").toJson(),
					TestJwk.withMlDsaPublicKey(set, weak).withoutMember("alg").toJson()));
			if (pub.length() % 4 != 0)
				malformed.add(TestJwk.akpWithPub(TestJws.withNonCanonicalTrailingBits(pub)).alg(set.getStandardName())
						.toJson());
			for (MlDsaParameterSet other : MlDsaParameterSet.values())
				if (other != set)
					malformed.add(TestJwk.withMlDsaPublicKey(set, weak).alg(other.getStandardName()).toJson());

			for (String json : malformed)
				JwkParserTests.assertSkipped(JwkSkipReason.MALFORMED_KEY, json);
			JwkParserTests.assertSkipped(JwkSkipReason.PRIVATE_KEY_MEMBERS, TestJwk.withMlDsaPublicKey(set, weak)
					.member("priv", "\"AAAA\"").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.NOT_A_VERIFICATION_KEY, TestJwk.withMlDsaPublicKey(set, weak)
					.use("enc").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.ALGORITHM_MISMATCH, TestJwk.withMlDsaPublicKey(set, weak)
					.alg("RS256").toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.WEAK_KEY, TestJwk.withMlDsaPublicKey(set, weak).toJson());
			JwkParserTests.assertSkipped(JwkSkipReason.WEAK_KEY, TestJwk.withMlDsaPublicKey(set, weak).x5c(List.of(
					Fixture.SP_SIGNING_RSA_2048.getCertificate().orElseThrow())).toJson());
		}
	}

	// R-AKP-7, rule 12: a runtime whose KeyFactory yields a key with another encoding, a null format, a throwing
	// accessor or no key at all cannot use the AKP key: UNAVAILABLE_ALGORITHM, never MALFORMED_KEY, on every runtime.
	// A KeyFactory that refuses the key or fails decides only where no later provider offers the set, because a
	// provider-less KeyFactory falls over to the next provider; a lenient one that re-encodes exactly is usable.
	@Test
	void aRuntimeThatCannotReencodeTheKeyMakesItUnavailable(@NonNull TestReporter reporter) throws SkippedKeyException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaTestProvider.Behavior behavior : MlDsaTestProvider.Behavior.values()) {
			try (MlDsaTestProvider.Installation ignored = MlDsaTestProvider.installFirst(behavior)) {
				for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
					String json = TestJwk.withMlDsaPublicKey(set, rawKey(set)).toJson();

					switch (behavior) {
						case EXACT -> Assertions.assertEquals("AKP", JwkParserTests.parse(json).keyType());
						case REFUSING, RUNTIME_FAILURE -> {
							if (provided)
								Assertions.assertEquals("AKP", JwkParserTests.parse(json).keyType());
							else
								JwkParserTests.assertSkipped(JwkSkipReason.UNAVAILABLE_ALGORITHM, json);
						}
						default -> JwkParserTests.assertSkipped(JwkSkipReason.UNAVAILABLE_ALGORITHM, json);
					}
				}
			}
		}
	}

	// Rule 13, R-AKP-8: an x5c certificate must hold exactly the AKP key's SubjectPublicKeyInfo. The RFC 9881 C.3
	// certificate of the C.2 key is the same key; another set's certificate, the same certificate under another key of
	// the same set, an RSA certificate, an empty chain and an undecodable element are CERTIFICATE_MISMATCH. Bouncy
	// Castle, installed last, supplies ML-DSA where the runtime does not.
	@Test
	void x5cMustHoldTheSameMlDsaKey(@NonNull TestReporter reporter) throws Exception {
		MlDsaRuntime.publish(reporter);

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] raw = set.rawPublicKey(Base64.getDecoder().decode(rfc9881PublicKey(set)));
				X509Certificate own = certificate(rfc9881Certificate(set));
				Assertions.assertArrayEquals(set.encode(raw), own.getPublicKey().getEncoded());

				VerificationKey parsed = JwkParserTests.parse(TestJwk.withMlDsaPublicKey(set, raw).x5c(List.of(own,
						Fixture.SP_SIGNING_RSA_2048.getCertificate().orElseThrow())).toJson());
				Assertions.assertArrayEquals(set.encode(raw), parsed.publicKey().getEncoded());

				MlDsaParameterSet other = MlDsaTestKeys.next(set);
				for (X509Certificate wrong : List.of(certificate(rfc9881Certificate(other)),
						Fixture.SP_SIGNING_RSA_2048.getCertificate().orElseThrow()))
					JwkParserTests.assertSkipped(JwkSkipReason.CERTIFICATE_MISMATCH, TestJwk.withMlDsaPublicKey(set, raw)
							.x5c(List.of(wrong)).toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.CERTIFICATE_MISMATCH, TestJwk.withMlDsaPublicKey(set,
						rawKey(set)).x5c(List.of(own)).toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.CERTIFICATE_MISMATCH, TestJwk.withMlDsaPublicKey(set, raw)
						.member("x5c", "[]").toJson());
				JwkParserTests.assertSkipped(JwkSkipReason.CERTIFICATE_MISMATCH, TestJwk.withMlDsaPublicKey(set, raw)
						.member("x5c", "[\"not base64\"]").toJson());
			}
		}
	}

	// Every key-policy refusal has exactly its skip reason, kinds that no key type reaches yet included.
	@Test
	void reasonForMapsEveryKind() {
		Map<KeyRejectedException.Kind, JwkSkipReason> expected = new EnumMap<>(KeyRejectedException.Kind.class);
		expected.put(KeyRejectedException.Kind.MALFORMED, JwkSkipReason.MALFORMED_KEY);
		expected.put(KeyRejectedException.Kind.RSA_KEY_SIZE, JwkSkipReason.RSA_KEY_SIZE);
		expected.put(KeyRejectedException.Kind.RSA_EXPONENT, JwkSkipReason.RSA_EXPONENT);
		expected.put(KeyRejectedException.Kind.NOT_ON_CURVE, JwkSkipReason.EC_POINT_NOT_ON_CURVE);
		expected.put(KeyRejectedException.Kind.WEAK, JwkSkipReason.WEAK_KEY);
		expected.put(KeyRejectedException.Kind.SECRET_TOO_SHORT, JwkSkipReason.MALFORMED_KEY);
		expected.put(KeyRejectedException.Kind.UNAVAILABLE, JwkSkipReason.UNAVAILABLE_ALGORITHM);

		Assertions.assertEquals(EnumSet.allOf(KeyRejectedException.Kind.class), expected.keySet());
		for (Map.Entry<KeyRejectedException.Kind, JwkSkipReason> entry : expected.entrySet())
			Assertions.assertEquals(entry.getValue(), JwkParser.reasonFor(entry.getKey()), entry.getKey().name());
	}

	private static void assertUsable(@NonNull MlDsaParameterSet set,
																	 byte @NonNull [] raw,
																	 @Nullable String thumbprint,
																	 @NonNull String json) throws SkippedKeyException {
		VerificationKey parsed = JwkParserTests.parse(json);
		Assertions.assertEquals("AKP", parsed.keyType());
		Assertions.assertNull(parsed.curve());
		Assertions.assertEquals(JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow(), parsed.algorithm());
		Assertions.assertArrayEquals(set.encode(raw), parsed.publicKey().getEncoded());
		Assertions.assertEquals("X.509", parsed.publicKey().getFormat());
		if (thumbprint != null) {
			Assertions.assertEquals(thumbprint, parsed.thumbprintSha256());
			Assertions.assertEquals(thumbprint, parsed.keyId());
		}
	}

	/**
	 * A Bouncy Castle key of {@code set} from a fixed seed.
	 */
	private static byte @NonNull [] rawKey(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(0x40 + MlDsaTestKeys.number(set)));
	}

	private static @NonNull String rfc9881PublicKey(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaCertificates.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaCertificates.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaCertificates.ML_DSA_87_PUBLIC_KEY;
		};
	}

	private static @NonNull String rfc9881Certificate(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaCertificates.ML_DSA_44_CERTIFICATE;
			case ML_DSA_65 -> RfcMlDsaCertificates.ML_DSA_65_CERTIFICATE;
			case ML_DSA_87 -> RfcMlDsaCertificates.ML_DSA_87_CERTIFICATE;
		};
	}

	private static @NonNull X509Certificate certificate(@NonNull String base64) throws GeneralSecurityException {
		return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(
				Base64.getDecoder().decode(base64)));
	}

	/**
	 * An RFC 9964 Appendix A.1 example key.
	 */
	private record RfcKey(@NonNull MlDsaParameterSet set,
												@NonNull String pub,
												@NonNull String kid) {
	}
}
