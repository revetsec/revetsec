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

package com.revetsec.testkit;

import com.revetsec.jose.JwksPublisher;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.PublishedJwk;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * One provider's signing key. The pair is generated for the instance and has no import, export or fixed value, so a
 * token from one provider never verifies at another.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
final class ProviderKeys {
	private static final @NonNull Set<@NonNull JwsAlgorithm> RSA = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.RS384,
			JwsAlgorithm.RS512, JwsAlgorithm.PS256, JwsAlgorithm.PS384, JwsAlgorithm.PS512);
	private static final @NonNull Set<@NonNull JwsAlgorithm> ML_DSA = Set.of(JwsAlgorithm.ML_DSA_44,
			JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_87);
	/**
	 * Generous, because a loaded build machine must not fail an application's test.
	 */
	private static final @NonNull Duration SIGNING_BUDGET = Duration.ofSeconds(30);

	private final @NonNull JwsSigner signer;
	private final @NonNull PrivateKey privateKey;
	private final @NonNull PublishedJwk jwk;
	private final @NonNull String keyId;

	private ProviderKeys(@NonNull JwsSigner signer, @NonNull PrivateKey privateKey, @NonNull PublishedJwk jwk, @NonNull String keyId) {
		this.signer = signer;
		this.privateKey = privateKey;
		this.jwk = jwk;
		this.keyId = keyId;
	}

	/**
	 * Generates a key pair.
	 *
	 * @throws IllegalStateException if this Java runtime has no such key generator
	 */
	static @NonNull ProviderKeys fromAlgorithm(@NonNull JwsAlgorithm algorithm, @NonNull String keyId) {
		KeyPair pair = generate(requireSupported(algorithm));
		JwsSigner signer;
		if (RSA.contains(algorithm))
			signer = JwsSigner.fromRsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm);
		else if (ML_DSA.contains(algorithm))
			signer = JwsSigner.fromMlDsaKeyPair(pair.getPrivate(), pair.getPublic(), algorithm);
		else if (algorithm == JwsAlgorithm.ED25519)
			signer = JwsSigner.fromEd25519KeyPair(pair.getPrivate(), pair.getPublic());
		else
			signer = JwsSigner.fromEcKeyPair(pair.getPrivate(), pair.getPublic(), algorithm);
		return new ProviderKeys(signer, pair.getPrivate(), PublishedJwk.withPublicKey(pair.getPublic()).keyId(keyId).algorithm(algorithm)
				.build(), keyId);
	}

	/**
	 * Every algorithm a provider can sign with: those that {@link JwsSigner} supports.
	 */
	static @NonNull Set<@NonNull JwsAlgorithm> supportedAlgorithms() {
		Set<JwsAlgorithm> supported = EnumSet.of(JwsAlgorithm.ES256, JwsAlgorithm.ES384, JwsAlgorithm.ED25519);
		supported.addAll(RSA);
		supported.addAll(ML_DSA);
		return supported;
	}

	static @NonNull JwsAlgorithm requireSupported(@NonNull JwsAlgorithm algorithm) {
		if (!supportedAlgorithms().contains(algorithm))
			throw new IllegalArgumentException("A fake provider cannot sign with " + algorithm.getWireValue()
					+ ". Use RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, Ed25519 or an ML-DSA algorithm.");
		return algorithm;
	}

	private static @NonNull KeyPair generate(@NonNull JwsAlgorithm algorithm) {
		try {
			KeyPairGenerator generator;
			if (RSA.contains(algorithm)) {
				generator = KeyPairGenerator.getInstance("RSA");
				generator.initialize(2048);
			} else if (algorithm == JwsAlgorithm.ES256 || algorithm == JwsAlgorithm.ES384) {
				generator = KeyPairGenerator.getInstance("EC");
				generator.initialize(new ECGenParameterSpec(algorithm == JwsAlgorithm.ES256 ? "secp256r1" : "secp384r1"));
			} else {
				// The JDK names its Ed25519 and ML-DSA generators as JOSE names the algorithms.
				generator = KeyPairGenerator.getInstance(algorithm.getWireValue());
			}
			return generator.generateKeyPair();
		} catch (NoSuchAlgorithmException unavailable) {
			throw new IllegalStateException("This Java runtime cannot generate a key for " + algorithm.getWireValue() + ".",
					unavailable);
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException("Generating a key for " + algorithm.getWireValue() + " failed.", failure);
		}
	}

	/**
	 * The public key set. Microsoft Entra publishes the issuer of each shared key beside it, and its policy requires
	 * that member, so an issuer template is copied to the key.
	 */
	@NonNull String toJwksJson(@Nullable String issuerTemplate) {
		if (issuerTemplate == null)
			return JwksPublisher.fromKeys(List.of(this.jwk)).toJson();
		JsonObject.Builder key = JsonObject.builder();
		this.jwk.toJsonObject().getMembers().forEach(key::put);
		return JsonObject.builder().put("keys", JsonArray.fromElements(List.of(key.put("issuer", issuerTemplate).build())))
				.build().toJson();
	}

	@NonNull String sign(@NonNull String type, @NonNull JsonObject claims) {
		return this.signer.toCompactSerialization(type, this.keyId, null, claims.toJson().getBytes(StandardCharsets.UTF_8),
				SIGNING_BUDGET);
	}

	/**
	 * Signs a token of a type that {@link JwsSigner} refuses, because Revetsec does not issue such tokens.
	 *
	 * @throws IllegalStateException if this provider has an ML-DSA key
	 */
	@NonNull String signForeign(@NonNull String type, @NonNull JsonObject claims) {
		String input = encode(JsonObject.builder().put("alg", getAlgorithm().getWireValue()).put("typ", type)
				.put("kid", this.keyId).build()) + "." + encode(claims);
		try {
			Signature signature = signature(getAlgorithm());
			signature.initSign(this.privateKey);
			signature.update(input.getBytes(StandardCharsets.US_ASCII));
			return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException("Signing with " + getAlgorithm().getWireValue() + " failed.", failure);
		}
	}

	private static @NonNull String encode(@NonNull JsonObject json) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(json.toJson().getBytes(StandardCharsets.UTF_8));
	}

	private static @NonNull Signature signature(@NonNull JwsAlgorithm algorithm) throws GeneralSecurityException {
		if (ML_DSA.contains(algorithm))
			throw new IllegalStateException("An identity assertion cannot be signed with " + algorithm.getWireValue()
					+ ". Choose another signingAlgorithm(...) for this provider.");
		if (algorithm == JwsAlgorithm.ED25519)
			return Signature.getInstance("Ed25519");
		String family = algorithm.getWireValue().substring(0, 2);
		String bits = algorithm.getWireValue().substring(2);
		if (family.equals("RS"))
			return Signature.getInstance("SHA" + bits + "withRSA");
		if (family.equals("ES"))
			return Signature.getInstance("SHA" + bits + "withECDSAinP1363Format");
		Signature signature = Signature.getInstance("RSASSA-PSS");
		signature.setParameter(new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits),
				Integer.parseInt(bits) / 8, 1));
		return signature;
	}

	@NonNull JwsAlgorithm getAlgorithm() {
		return this.signer.getAlgorithm();
	}

	@Override
	public @NonNull String toString() {
		return "ProviderKeys{<redacted>}";
	}
}
