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

import com.revetsec.internal.Limits;
import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.internal.jose.JwksParser;
import com.revetsec.internal.jose.ParsedJwks;
import com.revetsec.internal.jose.RfcMlDsaCertificates;
import com.revetsec.internal.jose.RfcMlDsaExamples;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.MlDsaTestProvider;
import com.revetsec.testing.TestJwk.Fixture;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.function.ThrowingSupplier;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * {@link PublishedJwk} with ML-DSA public keys (RFC 9964 sections 3 and 6; design R-PUB, R-KEY-1 to R-KEY-3 and
 * R-RT-7): the exact {@code AKP} JWK in the existing member order, the required algorithm of the key's own parameter
 * set, the refusal of certificate chains before any certificate is read, the exact-encoding, key-name and
 * degenerate-key checks, and publication without any JCA call, so the same key publishes the same JWK on every Java
 * runtime.
 * <p>
 * Key sets built from published keys parse back through {@link Jwks}: where the runtime provides ML-DSA, the keys are
 * usable with their RFC 7638 thumbprints, and elsewhere they are skipped as
 * {@link JwkSkipReason#UNAVAILABLE_ALGORITHM}, unless Bouncy Castle is installed last for the scenario. Tests that
 * branch on the runtime publish their branch. The chain from a signer through a published key set to a validator is in
 * {@link JwtValidatorMlDsaTests}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class PublishedJwkMlDsaTests {
	private static final @NonNull List<@NonNull JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44,
			JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87);
	// Twenty characters, the key ID length the design's size figures assume.
	private static final @NonNull String KEY_ID = "ml-dsa-published-key";
	private static final @NonNull Map<@NonNull MlDsaParameterSet, @NonNull Integer> JWK_LENGTHS = Map.of(
			MlDsaParameterSet.ML_DSA_44, 1_831, MlDsaParameterSet.ML_DSA_65, 2_684, MlDsaParameterSet.ML_DSA_87, 3_537);
	private static final @NonNull String FAMILY = MlDsaTestKeys.FAMILY_NAME;
	private static final @NonNull String X509 = "X.509";
	private static final @NonNull String INVALID = "The published public key is unsupported, malformed or weak.";
	private static final @NonNull String INCOMPATIBLE = "The published algorithm is incompatible with the public key.";
	private static final @NonNull String ALGORITHM_REQUIRED = "An ML-DSA public key requires its algorithm.";
	private static final @NonNull String CHAIN_REFUSED = "Certificate chains are not supported for ML-DSA public keys.";
	private static final @NonNull String CHAIN_INVALID = "The published certificate chain is malformed or inconsistent.";
	// Bouncy Castle's JCA provider as an instance, for generating keys; this field is never installed.
	private static final @NonNull Provider BOUNCY_CASTLE = new BouncyCastleProvider();
	private static final @NonNull String RECORDER = MlDsaRuntime.TEST_PROVIDER_PREFIX + "PublicationLookups";

	// R-PUB-1 and RFC 9964 section 3: an ML-DSA key is published as {"kty":"AKP","pub":...}, then use, kid and alg, in
	// the existing member order, where pub is the raw public key in unpadded base64url; there is nothing else, no priv
	// and no certificate member. The bytes are exact on every runtime, from a key that no provider made, and with a
	// 20-character kid the JWK is 1,831, 2,684 or 3,537 bytes. Without a kid the member is omitted, and every key name
	// that D9 accepts publishes the same JWK.
	@Test
	void mlDsaKeysPublishExactJsonInTheExistingMemberOrder() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm algorithm = algorithm(set);
			byte[] raw = raw(set);
			String expected = expectedJson(set, raw, KEY_ID);
			PublishedJwk key = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, raw)).keyId(KEY_ID)
					.algorithm(algorithm).build();

			Assertions.assertEquals(expected, key.toJson());
			Assertions.assertEquals(expected, key.toJsonObject().toJson());
			Assertions.assertEquals(List.of("kty", "pub", "use", "kid", "alg"),
					List.copyOf(key.toJsonObject().getMembers().keySet()));
			Assertions.assertEquals(set.getPublicKeyTextLength(), base64Url(raw).length());
			Assertions.assertEquals(JWK_LENGTHS.get(set), key.toJson().getBytes(StandardCharsets.UTF_8).length);
			Assertions.assertEquals(Optional.of(algorithm), key.getAlgorithm());
			Assertions.assertEquals(Optional.of(KEY_ID), key.getKeyId());
			Assertions.assertEquals("PublishedJwk{publicKey=<redacted>}", key.toString());

			PublishedJwk withoutKeyId = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, raw))
					.algorithm(algorithm).build();
			Assertions.assertEquals(expectedJson(set, raw, null), withoutKeyId.toJson());
			Assertions.assertEquals(Optional.empty(), withoutKeyId.getKeyId());

			for (String name : List.of("ML-DSA", "ml-dsa", "Ml-Dsa", set.getStandardName(),
					set.getStandardName().toLowerCase(Locale.ROOT)))
				Assertions.assertEquals(expected, PublishedJwk.withPublicKey(MlDsaTestKeys.foreignKey(name, X509,
						set.encode(raw))).keyId(KEY_ID).algorithm(algorithm).build().toJson(), name);
		}
	}

	// R-KEY-1: the builder reads the key's name, format and encoding once each, when it starts, and the decision and
	// the published pub come from the same copy. Later changes to the key, or to the array its getEncoded() returned,
	// cannot change what the builder publishes, and building reads the key again never.
	@Test
	void theKeyIsReadOnceWhenTheBuilderStarts() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = raw(set);
			StubKey key = new StubKey(FAMILY, X509, set.encode(raw), null);
			PublishedJwk.Builder builder = PublishedJwk.withPublicKey(key);
			Assertions.assertEquals(List.of(1, 1, 1), key.reads(), set.getStandardName());

			Arrays.fill(requireNonNull(key.encoded), (byte) 0);
			key.encoded = MlDsaTestKeys.next(set).encode(raw(MlDsaTestKeys.next(set)));
			key.algorithm = "Ed25519";
			key.format = null;

			Assertions.assertEquals(expectedJson(set, raw, KEY_ID), builder.keyId(KEY_ID).algorithm(algorithm(set)).build()
					.toJson());
			Assertions.assertEquals(List.of(1, 1, 1), key.reads(), set.getStandardName());
		}
	}

	// R-PUB-2, D23 and RFC 9964 section 3: an AKP key needs its alg, and none is inferred. fromPublicKey, which cannot
	// set one, refuses an ML-DSA key with the fixed message and no cause, and so does build without one or after the
	// algorithm was cleared; the same builder builds once an algorithm is set. RSA, EC and Ed25519 keys still publish
	// without one.
	@Test
	void anMlDsaKeyRequiresItsAlgorithm() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = raw(set);
			PublicKey publicKey = MlDsaTestKeys.encodedKey(set, raw);
			assertRefused(ALGORITHM_REQUIRED, () -> PublishedJwk.fromPublicKey(publicKey));

			PublishedJwk.Builder builder = PublishedJwk.withPublicKey(publicKey).keyId(KEY_ID);
			assertRefused(ALGORITHM_REQUIRED, builder::build);
			Assertions.assertEquals(expectedJson(set, raw, KEY_ID), builder.algorithm(algorithm(set)).build().toJson());
			builder.algorithm(null);
			assertRefused(ALGORITHM_REQUIRED, builder::build);
			Assertions.assertEquals(Optional.of(algorithm(set)), builder.algorithm(algorithm(set)).build().getAlgorithm());
		}

		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256, Fixture.ED25519)) {
			PublishedJwk classical = PublishedJwk.fromPublicKey(fixture.getPublicKey());
			Assertions.assertEquals(Optional.empty(), classical.getAlgorithm());
			Assertions.assertFalse(classical.toJsonObject().getMembers().containsKey("alg"));
		}
	}

	// R-PUB-2: an ML-DSA key accepts exactly the algorithm of its own parameter set, which its pub length identifies.
	// Every other algorithm, the other ML-DSA sets and every classical and HMAC algorithm, is refused with the existing
	// message, and a refusal leaves the builder's algorithm as it was. RSA, EC and Ed25519 keys refuse each ML-DSA
	// algorithm the same way.
	@Test
	void onlyTheKeysOwnParameterSetIsAccepted() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			JwsAlgorithm own = algorithm(set);
			PublishedJwk.Builder builder = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, raw(set)))
					.algorithm(own);
			int refused = 0;

			for (JwsAlgorithm other : JwsAlgorithm.values()) {
				if (other == own)
					continue;

				assertRefused(INCOMPATIBLE, () -> builder.algorithm(other));
				Assertions.assertEquals(Optional.of(own), builder.build().getAlgorithm(), other.getWireValue());
				++refused;
			}

			Assertions.assertEquals(JwsAlgorithm.values().length - 1, refused);
		}

		for (Fixture fixture : List.of(Fixture.IDP_SIGNING_RSA_2048, Fixture.IDP_SIGNING_EC_P256,
				Fixture.IDP_SIGNING_EC_P384, Fixture.IDP_SIGNING_EC_P521, Fixture.ED25519))
			for (JwsAlgorithm algorithm : ML_DSA)
				assertRefused(INCOMPATIBLE, () -> PublishedJwk.withPublicKey(fixture.getPublicKey()).algorithm(algorithm));
	}

	// R-PUB-3 and D11: a non-empty chain on an ML-DSA key is refused with the fixed message before any certificate is
	// read. The chain's certificates throw an AssertionError from every method, so reading one would fail with that
	// error instead; a real certificate, and the key's own RFC 9881 certificate, are refused the same way. A null or
	// empty chain clears certificate metadata as for every key, and a refusal leaves the builder as it was. A classical
	// key never takes an ML-DSA certificate as its leaf: RFC 9881's certificates give an RSA key the existing chain
	// refusal. That check runs with Bouncy Castle installed last, because the chain path parses certificates with the
	// runtime's caching factory, and a parse of these bytes without it would leave Java 17 a re-encoded key in that
	// cache for JwkParserMlDsaTests (see certificate).
	@Test
	void certificateChainsAreRefusedBeforeAnyCertificateIsRead() throws Exception {
		X509Certificate untouchable = new UntouchableCertificate();
		X509Certificate real = Fixture.IDP_SIGNING_RSA_2048.getCertificate().orElseThrow();
		List<List<X509Certificate>> chains = List.of(List.of(untouchable), List.of(untouchable, untouchable),
				Collections.nCopies(17, untouchable), List.of(real));

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String expected = expectedJson(set, raw(set), KEY_ID);
			PublishedJwk.Builder builder = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, raw(set)))
					.keyId(KEY_ID).algorithm(algorithm(set));

			for (List<X509Certificate> chain : chains)
				assertRefused(CHAIN_REFUSED, () -> builder.certificateChain(chain));

			Assertions.assertEquals(expected, builder.build().toJson());
			Assertions.assertEquals(expected, builder.certificateChain(null).build().toJson());
			Assertions.assertEquals(expected, builder.certificateChain(List.of()).build().toJson());

			byte[] rfc9881Raw = set.rawPublicKey(Base64.getDecoder().decode(rfc9881PublicKey(set)));
			X509Certificate own = certificate(set);
			PublishedJwk.Builder rfc9881 = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, rfc9881Raw))
					.keyId(KEY_ID).algorithm(algorithm(set));
			assertRefused(CHAIN_REFUSED, () -> rfc9881.certificateChain(List.of(own)));
			Assertions.assertEquals(expectedJson(set, rfc9881Raw, KEY_ID), rfc9881.build().toJson());
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				X509Certificate mlDsaCertificate = certificate(set);
				assertRefused(CHAIN_INVALID, () -> PublishedJwk.withPublicKey(Fixture.IDP_SIGNING_RSA_2048.getPublicKey())
						.certificateChain(List.of(mlDsaCertificate)));
			}
		}
	}

	// R-KEY-1 and R-KEY-2 (D9): a key is refused with the existing message and no cause unless it reports format X.509
	// exactly, its encoding is exactly one parameter set's SubjectPublicKeyInfo, and its name is ML-DSA or that set's
	// name in ASCII case. Refused: a null, other or differently cased format; a null, empty, raw, truncated, extended,
	// NULL-parameter, unused-bits, HashML-DSA or other-set encoding; a null name, another set's name, classical names,
	// the OID names that Java 17 and 21 give a certificate's ML-DSA key, near misses and U+017F; and throwing accessors.
	@Test
	void malformedMisnamedAndOpaqueKeysAreRefused() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = raw(set);
			byte[] spki = set.encode(raw);
			int arc = 0x11 + MlDsaTestKeys.number(set);
			Map<String, PublicKey> refused = new LinkedHashMap<>();

			refused.put("a null format", MlDsaTestKeys.foreignKey(FAMILY, null, spki));
			refused.put("format RAW", MlDsaTestKeys.foreignKey(FAMILY, "RAW", spki));
			refused.put("format PKCS#8", MlDsaTestKeys.foreignKey(FAMILY, "PKCS#8", spki));
			refused.put("format x.509", MlDsaTestKeys.foreignKey(FAMILY, "x.509", spki));
			refused.put("a null encoding", MlDsaTestKeys.foreignKey(FAMILY, X509, null));
			refused.put("an empty encoding", MlDsaTestKeys.foreignKey(FAMILY, X509, new byte[0]));
			refused.put("the raw key", MlDsaTestKeys.foreignKey(FAMILY, X509, raw));
			refused.put("a truncated encoding", MlDsaTestKeys.foreignKey(FAMILY, X509, Arrays.copyOf(spki,
					spki.length - 1)));
			refused.put("a trailing byte", MlDsaTestKeys.foreignKey(FAMILY, X509, Arrays.copyOf(spki, spki.length + 1)));
			refused.put("NULL parameters", MlDsaTestKeys.foreignKey(FAMILY, X509, spki(arc, true, 0, raw)));
			refused.put("an unused bit", MlDsaTestKeys.foreignKey(FAMILY, X509, spki(arc, false, 1, raw)));
			refused.put("the HashML-DSA OID", MlDsaTestKeys.foreignKey(FAMILY, X509, spki(0x20 + MlDsaTestKeys.number(set),
					false, 0, raw)));
			refused.put("another set's OID", MlDsaTestKeys.foreignKey(FAMILY, X509, spki(0x11 + MlDsaTestKeys.number(
					MlDsaTestKeys.next(set)), false, 0, raw)));
			refused.put("a null name", new StubKey(null, X509, spki, null));

			for (String name : List.of(MlDsaTestKeys.next(set).getStandardName(), "Ed25519", "RSA", "EC", "",
					"MLDSA", "ML_DSA", "ML-DSA-", " ML-DSA", "ML-DSA ", set.getStandardName() + " ", "ML-DſA",
					"2.16.840.1.101.3.4.3." + arc, "OID.2.16.840.1.101.3.4.3." + arc))
				refused.put("the name '" + name + "'", MlDsaTestKeys.foreignKey(name, X509, spki));

			for (Accessor accessor : Accessor.values())
				refused.put("a throwing " + accessor, new StubKey(FAMILY, X509, spki, accessor));

			refused.forEach((description, key) -> {
				assertRefused(INVALID, () -> PublishedJwk.withPublicKey(key), set.getStandardName() + ", " + description);
				assertRefused(INVALID, () -> PublishedJwk.fromPublicKey(key), set.getStandardName() + ", " + description);
			});
		}
	}

	// R-KEY-3: a key with at least half of its t1 coefficients within 63 of 0, 512 or 1,023 is refused with the
	// existing message and no cause, from both factories, whether a foreign key, Bouncy Castle or, where it provides
	// ML-DSA, the runtime made the key object, and the refusal invokes no JCA provider. The same key with one fewer such
	// coefficient publishes its exact JWK.
	@Test
	void degenerateKeysAreRefusedAsWeak(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			int count = set.getRows() * 256;

			for (int value : List.of(0, 63, 449, 512, 575, 960, 1_023)) {
				byte[] weak = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2);
				byte[] accepted = MlDsaTestKeys.publicKeyStartingWith(set, value, count / 2 - 1);
				X509EncodedKeySpec specification = new X509EncodedKeySpec(set.encode(weak));
				List<PublicKey> keys = new ArrayList<>(List.of(MlDsaTestKeys.encodedKey(set, weak),
						KeyFactory.getInstance(set.getStandardName(), BOUNCY_CASTLE).generatePublic(specification)));
				if (provided)
					keys.add(KeyFactory.getInstance(set.getStandardName()).generatePublic(specification));

				for (PublicKey key : keys) {
					String description = set.getStandardName() + " at " + value + ", " + key.getClass().getName();
					assertRefused(INVALID, () -> PublishedJwk.withPublicKey(key), description);
					assertRefused(INVALID, () -> PublishedJwk.fromPublicKey(key), description);
				}

				Assertions.assertEquals(expectedJson(set, accepted, KEY_ID), PublishedJwk.withPublicKey(
						MlDsaTestKeys.encodedKey(set, accepted)).keyId(KEY_ID).algorithm(algorithm(set)).build().toJson());
			}

			PublicKey zeros = MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.publicKeyStartingWith(set, 0, count));
			try (LookupRecorder recorder = LookupRecorder.installFirst()) {
				assertRefused(INVALID, () -> PublishedJwk.withPublicKey(zeros), set.getStandardName());
				assertRefused(INVALID, () -> PublishedJwk.fromPublicKey(zeros), set.getStandardName());
				Assertions.assertEquals(List.of(), recorder.lookups(), set.getStandardName());
			}
		}
	}

	// RFC 9964 Appendix A.1 and section 6: each example key, published with its kid, is the exact AKP JWK, and its kid
	// is its RFC 7638 thumbprint over alg, kty and pub, computed here independently. A publisher's set of the three
	// parses back: where the runtime provides ML-DSA, each key is usable with its kid, alg and that thumbprint;
	// elsewhere each is skipped as UNAVAILABLE_ALGORITHM and the set still parses. With Bouncy Castle installed last,
	// every runtime parses all three with their thumbprints.
	@Test
	void rfcExampleKeysRoundTripWithTheirThumbprintsAsKeyIds(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);
		List<PublishedJwk> keys = new ArrayList<>();
		List<String> jwks = new ArrayList<>();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String pub = rfcPublicKey(set);
			String keyId = rfcKeyId(set);
			PublishedJwk key = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, MlDsaTestKeys.base64Url(pub)))
					.keyId(keyId).algorithm(algorithm(set)).build();

			Assertions.assertEquals("{\"kty\":\"AKP\",\"pub\":\"" + pub + "\",\"use\":\"sig\",\"kid\":\"" + keyId
					+ "\",\"alg\":\"" + set.getStandardName() + "\"}", key.toJson());
			Assertions.assertEquals(keyId, thumbprint(set, pub));
			keys.add(key);
			jwks.add(key.toJson());
		}

		JwksPublisher publisher = JwksPublisher.fromKeys(keys);
		String document = new String(publisher.responseFor("GET").toHttpBody(), StandardCharsets.UTF_8);
		Assertions.assertEquals("{\"keys\":[" + String.join(",", jwks) + "]}", document);
		Assertions.assertEquals(publisher.toJson(), document);

		ParsedJwks parsed = JwksParser.parse(document, Limits.JWKS_RESPONSE_BODY_SIZE.getDefaultIntValue(),
				Limits.JWKS_KEY_COUNT.getDefaultIntValue());
		Jwks parsedPublicly = JwtFixtures.assertParsedJwks(document);

		if (provided) {
			Assertions.assertEquals(List.of(), parsed.skips());
			assertRfcKeys(parsedPublicly);
		} else {
			Assertions.assertEquals(List.of(new ParsedJwks.Skip(0, JwkSkipReason.UNAVAILABLE_ALGORITHM),
					new ParsedJwks.Skip(1, JwkSkipReason.UNAVAILABLE_ALGORITHM),
					new ParsedJwks.Skip(2, JwkSkipReason.UNAVAILABLE_ALGORITHM)), parsed.skips());
			Assertions.assertEquals(List.of(), parsedPublicly.getKeys());
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			assertRfcKeys(JwtFixtures.assertParsedJwks(document));
		}
	}

	// R-RT-7 and D9: publication reads only the encoding, so Bouncy Castle's keys, which report their set's name,
	// publish on every runtime, and the runtime's own keys, which report ML-DSA, publish where it provides ML-DSA. The
	// signer's public projection, built from either key pair without any JCA call, publishes the same JWK as the pair's
	// public key, and pub is always the raw key that the key's SubjectPublicKeyInfo holds.
	@Test
	void providerKeysAndTheSignerProjectionPublishTheirEncoding(@NonNull TestReporter reporter)
			throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			List<KeyPair> pairs = new ArrayList<>();
			pairs.add(KeyPairGenerator.getInstance(set.getStandardName(), BOUNCY_CASTLE).generateKeyPair());

			if (provided)
				pairs.add(KeyPairGenerator.getInstance(set.getStandardName()).generateKeyPair());

			for (KeyPair pair : pairs) {
				PublicKey publicKey = pair.getPublic();
				String description = set.getStandardName() + " key named " + publicKey.getAlgorithm();
				byte[] encoded = publicKey.getEncoded();
				Assertions.assertTrue(set.isEncoding(encoded), description);
				String expected = expectedJson(set, set.rawPublicKey(encoded), KEY_ID);

				Assertions.assertEquals(expected, PublishedJwk.withPublicKey(publicKey).keyId(KEY_ID)
						.algorithm(algorithm(set)).build().toJson(), description);
				JwsSigner signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), publicKey, algorithm(set));
				Assertions.assertEquals(expected, PublishedJwk.withPublicKey(signer.getPublicKey()).keyId(KEY_ID)
						.algorithm(algorithm(set)).build().toJson(), description);
				assertRefused(ALGORITHM_REQUIRED, () -> PublishedJwk.fromPublicKey(publicKey), description);
				assertRefused(INCOMPATIBLE, () -> PublishedJwk.withPublicKey(publicKey).algorithm(algorithm(
						MlDsaTestKeys.next(set))), description);
			}
		}
	}

	// D9 and R-KEY-1 with the public key of each RFC 9881 Appendix C.3 certificate, parsed afresh by the runtime with no
	// other provider installed: a runtime that provides ML-DSA reads it as an ML-DSA key with the exact
	// SubjectPublicKeyInfo of Appendix C.2, and it publishes. Java 17 and 21 read it as a generic key named by its OID,
	// and Java 17 re-encodes it with NULL parameters; publication refuses either key. With Bouncy Castle installed last,
	// every runtime reads it as an ML-DSA key with the exact encoding, and it publishes. So the same certificate never
	// publishes another key.
	@Test
	void aCertificatesKeyPublishesWhereTheRuntimeReadsItAsAnMlDsaKey(@NonNull TestReporter reporter)
			throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			PublicKey publicKey = certificate(set).getPublicKey();
			byte[] raw = set.rawPublicKey(Base64.getDecoder().decode(rfc9881PublicKey(set)));

			if (provided)
				Assertions.assertEquals(expectedJson(set, raw, KEY_ID), PublishedJwk.withPublicKey(publicKey).keyId(KEY_ID)
						.algorithm(algorithm(set)).build().toJson(), set.getStandardName());
			else
				assertRefused(INVALID, () -> PublishedJwk.withPublicKey(publicKey), set.getStandardName());
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] raw = set.rawPublicKey(Base64.getDecoder().decode(rfc9881PublicKey(set)));
				Assertions.assertEquals(expectedJson(set, raw, KEY_ID), PublishedJwk.withPublicKey(certificate(set)
						.getPublicKey()).keyId(KEY_ID).algorithm(algorithm(set)).build().toJson(), set.getStandardName());
			}
		}
	}

	// R-RT-7 and D12: publishing an ML-DSA key, and each refusal around it, invokes no JCA provider. A recording
	// provider at the head of the list sees no lookup on this thread from the builder, its setters, build and the JSON;
	// the controls are a key set's entity tag, whose SHA-256 lookup it does see, and an RSA key's certificate chain.
	// With the lenient ML-DSA KeyFactory provider installed first, in each of its behaviors, the published JWKs are
	// unchanged, so no KeyFactory takes part in publication.
	@Test
	void publicationInvokesNoJcaProvider() {
		List<PublishedJwk> keys = new ArrayList<>();

		try (LookupRecorder recorder = LookupRecorder.installFirst()) {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				byte[] raw = raw(set);
				PublishedJwk.Builder builder = PublishedJwk.withPublicKey(MlDsaTestKeys.encodedKey(set, raw)).keyId(KEY_ID);
				assertRefused(ALGORITHM_REQUIRED, builder::build);
				assertRefused(INCOMPATIBLE, () -> builder.algorithm(algorithm(MlDsaTestKeys.next(set))));
				assertRefused(CHAIN_REFUSED, () -> builder.certificateChain(List.of(new UntouchableCertificate())));
				assertRefused(INVALID, () -> PublishedJwk.withPublicKey(MlDsaTestKeys.foreignKey("Ed25519", X509,
						set.encode(raw))));
				PublishedJwk key = builder.algorithm(algorithm(set)).build();
				Assertions.assertEquals(expectedJson(set, raw, KEY_ID), key.toJson());
				Assertions.assertEquals(key.toJson(), key.toJsonObject().toJson());
				// A key set needs distinct key IDs, so the set's key is published under its set's name.
				keys.add(builder.keyId(set.getStandardName()).build());
			}

			Assertions.assertEquals(List.of(), recorder.lookups());

			JwksPublisher publisher = JwksPublisher.fromKeys(keys);
			Assertions.assertEquals(Set.of("MessageDigest.SHA-256"), new HashSet<>(recorder.lookups()));
			Assertions.assertEquals(200, publisher.responseFor("GET").getStatusCode());

			recorder.forget();
			X509Certificate certificate = Fixture.IDP_SIGNING_RSA_2048.getCertificate().orElseThrow();
			Assertions.assertTrue(PublishedJwk.withPublicKey(certificate.getPublicKey())
					.certificateChain(List.of(certificate)).build().toJsonObject().getMembers().containsKey("x5c"));
			Assertions.assertTrue(recorder.lookups().containsAll(List.of("MessageDigest.SHA-1", "MessageDigest.SHA-256")),
					() -> String.valueOf(recorder.lookups()));
		}

		for (MlDsaTestProvider.Behavior behavior : MlDsaTestProvider.Behavior.values()) {
			try (MlDsaTestProvider.Installation ignored = MlDsaTestProvider.installFirst(behavior)) {
				for (MlDsaParameterSet set : MlDsaParameterSet.values())
					Assertions.assertEquals(expectedJson(set, raw(set), KEY_ID), PublishedJwk.withPublicKey(
							MlDsaTestKeys.encodedKey(set, raw(set))).keyId(KEY_ID).algorithm(algorithm(set)).build()
							.toJson(), behavior + ", " + set.getStandardName());
			}
		}

		Assertions.assertEquals(3, keys.size());
	}

	/**
	 * Asserts that {@code jwks} holds the three RFC 9964 Appendix A.1 keys, in order, each usable with its kid, its
	 * algorithm, no curve, {@code use=sig} and its kid as its RFC 7638 thumbprint.
	 */
	private static void assertRfcKeys(@NonNull Jwks jwks) {
		Assertions.assertEquals(3, jwks.getKeys().size());

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			Jwk key = jwks.getKeys().get(MlDsaTestKeys.number(set));
			Assertions.assertEquals("AKP", key.getKeyType());
			Assertions.assertEquals(Optional.of(rfcKeyId(set)), key.getKeyId());
			Assertions.assertEquals(Optional.of(algorithm(set)), key.getAlgorithm());
			Assertions.assertEquals(Optional.empty(), key.getCurve());
			Assertions.assertEquals(Optional.of("sig"), key.getUse());
			Assertions.assertEquals(rfcKeyId(set), key.getThumbprintSha256());
		}
	}

	/**
	 * Asserts that {@code call} throws an {@link IllegalArgumentException} with exactly {@code message}, without a
	 * cause or a suppressed exception.
	 */
	private static void assertRefused(@NonNull String message,
																		@NonNull ThrowingSupplier<?> call) {
		assertRefused(message, call, message);
	}

	private static void assertRefused(@NonNull String message,
																		@NonNull ThrowingSupplier<?> call,
																		@NonNull String description) {
		IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class, call::get,
				description);

		Assertions.assertEquals(message, failure.getMessage(), description);
		Assertions.assertNull(failure.getCause(), description);
		Assertions.assertEquals(0, failure.getSuppressed().length, description);
	}

	/**
	 * The exact JWK that publishing the {@code set} key {@code raw} gives, with {@code keyId} when it is not
	 * {@code null}: {@code kty}, {@code pub}, {@code use}, then {@code kid} and {@code alg}.
	 */
	private static @NonNull String expectedJson(@NonNull MlDsaParameterSet set,
																							byte @NonNull [] raw,
																							@Nullable String keyId) {
		return "{\"kty\":\"AKP\",\"pub\":\"" + base64Url(raw) + "\",\"use\":\"sig\""
				+ (keyId == null ? "" : ",\"kid\":\"" + keyId + "\"") + ",\"alg\":\"" + set.getStandardName() + "\"}";
	}

	private static @NonNull JwsAlgorithm algorithm(@NonNull MlDsaParameterSet set) {
		return JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
	}

	/**
	 * The raw public key of this class's test key for {@code set}.
	 */
	private static byte @NonNull [] raw(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(0x40 + MlDsaTestKeys.number(set)));
	}

	private static @NonNull String base64Url(byte @NonNull [] value) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
	}

	private static @NonNull String rfcPublicKey(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_PUBLIC_KEY;
		};
	}

	private static @NonNull String rfcKeyId(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaExamples.ML_DSA_44_KEY_ID;
			case ML_DSA_65 -> RfcMlDsaExamples.ML_DSA_65_KEY_ID;
			case ML_DSA_87 -> RfcMlDsaExamples.ML_DSA_87_KEY_ID;
		};
	}

	/**
	 * The RFC 9881 Appendix C.2 public key of {@code set}, its SubjectPublicKeyInfo in standard base64.
	 */
	private static @NonNull String rfc9881PublicKey(@NonNull MlDsaParameterSet set) {
		return switch (set) {
			case ML_DSA_44 -> RfcMlDsaCertificates.ML_DSA_44_PUBLIC_KEY;
			case ML_DSA_65 -> RfcMlDsaCertificates.ML_DSA_65_PUBLIC_KEY;
			case ML_DSA_87 -> RfcMlDsaCertificates.ML_DSA_87_PUBLIC_KEY;
		};
	}

	/**
	 * The RFC 9881 Appendix C.3 self-signed certificate of {@code set}, parsed afresh by the runtime's X.509 certificate
	 * factory, so the providers installed now decode its public key. That factory's {@code generateCertificate} returns
	 * the certificate it cached, for the whole JVM, from an earlier parse of the same bytes, with the key the providers
	 * installed at that parse decoded: on Java 17 and 21, after a test parses these certificates with Bouncy Castle
	 * installed, it returns Bouncy Castle's ML-DSA key here, and a parse here first would give such a test the
	 * runtime's generic key, which Java 17 re-encodes. {@code generateCertificates} neither reads nor fills that cache,
	 * so neither key depends on the order in which the tests run.
	 */
	private static @NonNull X509Certificate certificate(@NonNull MlDsaParameterSet set) throws GeneralSecurityException {
		String base64 = switch (set) {
			case ML_DSA_44 -> RfcMlDsaCertificates.ML_DSA_44_CERTIFICATE;
			case ML_DSA_65 -> RfcMlDsaCertificates.ML_DSA_65_CERTIFICATE;
			case ML_DSA_87 -> RfcMlDsaCertificates.ML_DSA_87_CERTIFICATE;
		};

		Collection<? extends Certificate> certificates = CertificateFactory.getInstance("X.509").generateCertificates(
				new ByteArrayInputStream(Base64.getDecoder().decode(base64)));
		Assertions.assertEquals(1, certificates.size(), set.getStandardName());
		return (X509Certificate) certificates.iterator().next();
	}

	/**
	 * The RFC 9964 section 6 thumbprint of an {@code AKP} key, computed here: SHA-256 over {@code alg}, {@code kty}
	 * and {@code pub}, in that order, without whitespace, in unpadded base64url.
	 */
	private static @NonNull String thumbprint(@NonNull MlDsaParameterSet set,
																						@NonNull String pub) throws GeneralSecurityException {
		String canonical = "{\"alg\":\"" + set.getStandardName() + "\",\"kty\":\"AKP\",\"pub\":\"" + pub + "\"}";
		return base64Url(MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8)));
	}

	/**
	 * A SubjectPublicKeyInfo with the OID 2.16.840.1.101.3.4.3.{@code arc}, optionally NULL parameters, and a BIT STRING
	 * with {@code unusedBits} unused bits around {@code raw}, in DER.
	 */
	private static byte @NonNull [] spki(int arc,
																			 boolean nullParameters,
																			 int unusedBits,
																			 byte @NonNull [] raw) {
		byte[] oid = {0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, (byte) arc};
		byte[] algorithm = tlv(0x30, nullParameters ? concat(oid, new byte[] {0x05, 0x00}) : oid);
		byte[] bits = concat(new byte[] {(byte) unusedBits}, raw);
		return tlv(0x30, concat(algorithm, tlv(0x03, bits)));
	}

	private static byte @NonNull [] tlv(int tag,
																			byte @NonNull [] content) {
		int length = content.length;
		byte[] header = length < 0x80 ? new byte[] {(byte) tag, (byte) length}
				: length < 0x100 ? new byte[] {(byte) tag, (byte) 0x81, (byte) length}
				: new byte[] {(byte) tag, (byte) 0x82, (byte) (length >>> 8), (byte) length};
		return concat(header, content);
	}

	private static byte @NonNull [] concat(byte @NonNull [] first,
																				 byte @NonNull [] second) {
		byte[] joined = Arrays.copyOf(first, first.length + second.length);
		System.arraycopy(second, 0, joined, first.length, second.length);
		return joined;
	}

	/**
	 * The accessor of a {@link StubKey} that throws.
	 */
	private enum Accessor {
		ALGORITHM,
		FORMAT,
		ENCODING
	}

	/**
	 * A public key that reports what its fields hold, counts each accessor call, returns its own encoding array rather
	 * than a copy, and can throw from one accessor, so tests see exactly what the snapshot reads and keeps.
	 */
	private static final class StubKey implements PublicKey {
		private static final long serialVersionUID = 1L;
		private @Nullable String algorithm;
		private @Nullable String format;
		private byte @Nullable [] encoded;
		private final @Nullable Accessor throwing;
		private int algorithmReads;
		private int formatReads;
		private int encodingReads;

		private StubKey(@Nullable String algorithm,
										@Nullable String format,
										byte @Nullable [] encoded,
										@Nullable Accessor throwing) {
			this.algorithm = algorithm;
			this.format = format;
			this.encoded = encoded;
			this.throwing = throwing;
		}

		@Override
		public @Nullable String getAlgorithm() {
			++this.algorithmReads;
			fail(Accessor.ALGORITHM);
			return this.algorithm;
		}

		@Override
		public @Nullable String getFormat() {
			++this.formatReads;
			fail(Accessor.FORMAT);
			return this.format;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			++this.encodingReads;
			fail(Accessor.ENCODING);
			return this.encoded;
		}

		private void fail(@NonNull Accessor accessor) {
			if (this.throwing == accessor)
				throw new IllegalStateException("The test key's " + accessor + " accessor fails.");
		}

		/**
		 * The calls so far of {@code getAlgorithm()}, {@code getFormat()} and {@code getEncoded()}, in that order.
		 */
		private @NonNull List<@NonNull Integer> reads() {
			return List.of(this.algorithmReads, this.formatReads, this.encodingReads);
		}

		@Override
		public @NonNull String toString() {
			return "StubKey{TEST ONLY}";
		}
	}

	/**
	 * A JCA provider with no services, installed at the head of the provider list, that records each service lookup
	 * made on the installing thread. Every provider-less {@code getInstance} asks the first provider first, so it sees
	 * every JCA lookup in its scope. Closing it removes it.
	 */
	@SuppressWarnings("serial")
	private static final class LookupRecorder extends Provider implements AutoCloseable {
		private final transient @NonNull Thread owner = Thread.currentThread();
		private final transient @NonNull List<@NonNull String> lookups = new ArrayList<>();

		private LookupRecorder() {
			super(RECORDER, "1", "Revetsec test JCA lookup recorder (TEST ONLY)");
		}

		private static @NonNull LookupRecorder installFirst() {
			Assertions.assertNull(Security.getProvider(RECORDER), "the recorder is already installed");
			LookupRecorder recorder = new LookupRecorder();
			Assertions.assertEquals(1, Security.insertProviderAt(recorder, 1));
			return recorder;
		}

		@Override
		public @Nullable Service getService(@NonNull String type,
																				@NonNull String algorithm) {
			if (Thread.currentThread().equals(this.owner)) {
				synchronized (this.lookups) {
					this.lookups.add(type + "." + algorithm);
				}
			}

			return super.getService(type, algorithm);
		}

		private @NonNull List<@NonNull String> lookups() {
			synchronized (this.lookups) {
				return List.copyOf(this.lookups);
			}
		}

		private void forget() {
			synchronized (this.lookups) {
				this.lookups.clear();
			}
		}

		@Override
		public void close() {
			Security.removeProvider(RECORDER);
		}
	}

	/**
	 * A certificate whose every method fails the test, so a chain of them shows that no certificate was read.
	 */
	@SuppressWarnings("deprecation")
	private static final class UntouchableCertificate extends X509Certificate {
		private static final long serialVersionUID = 1L;

		@Override public byte @NonNull [] getEncoded() { throw untouched(); }
		@Override public void checkValidity() { throw untouched(); }
		@Override public void checkValidity(@NonNull Date date) { throw untouched(); }
		@Override public int getVersion() { throw untouched(); }
		@Override public @NonNull BigInteger getSerialNumber() { throw untouched(); }
		@Override public @NonNull Principal getIssuerDN() { throw untouched(); }
		@Override public @NonNull Principal getSubjectDN() { throw untouched(); }
		@Override public @NonNull Date getNotBefore() { throw untouched(); }
		@Override public @NonNull Date getNotAfter() { throw untouched(); }
		@Override public byte @NonNull [] getTBSCertificate() { throw untouched(); }
		@Override public byte @NonNull [] getSignature() { throw untouched(); }
		@Override public @NonNull String getSigAlgName() { throw untouched(); }
		@Override public @NonNull String getSigAlgOID() { throw untouched(); }
		@Override public byte @Nullable [] getSigAlgParams() { throw untouched(); }
		@Override public boolean @Nullable [] getIssuerUniqueID() { throw untouched(); }
		@Override public boolean @Nullable [] getSubjectUniqueID() { throw untouched(); }
		@Override public boolean @Nullable [] getKeyUsage() { throw untouched(); }
		@Override public int getBasicConstraints() { throw untouched(); }
		@Override public void verify(@NonNull PublicKey key) { throw untouched(); }
		@Override public void verify(@NonNull PublicKey key, @NonNull String provider) { throw untouched(); }
		@Override public @NonNull PublicKey getPublicKey() { throw untouched(); }
		@Override public @NonNull String toString() { return "UntouchableCertificate{TEST ONLY}"; }
		@Override public @Nullable Set<@NonNull String> getCriticalExtensionOIDs() { throw untouched(); }
		@Override public @Nullable Set<@NonNull String> getNonCriticalExtensionOIDs() { throw untouched(); }
		@Override public byte @Nullable [] getExtensionValue(@NonNull String oid) { throw untouched(); }
		@Override public boolean hasUnsupportedCriticalExtension() { throw untouched(); }

		private static @NonNull AssertionError untouched() {
			return new AssertionError("A certificate in an ML-DSA key's chain was read.");
		}
	}
}
