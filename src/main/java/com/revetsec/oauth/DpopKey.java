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

package com.revetsec.oauth;

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import com.revetsec.StateSealer;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.crypto.SealedStateType;
import com.revetsec.internal.crypto.UnsealException;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.JwsSigningException;
import com.revetsec.json.JsonObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Arrays;

import static java.util.Objects.requireNonNull;

/**
 * An ES256 proof key for one grant. Store its sealed form and the associated credentials atomically.
 * A lost or expired key requires fresh authorization.
 * @since 1.3.0
 */
@Immutable
public final class DpopKey {
	private final @NonNull PrivateKey privateKey;
	private final @NonNull JwsSigner signer;
	private final @NonNull String publicEncoding;
	private final @NonNull JsonObject jwk;
	private final @NonNull String thumbprint;

	private DpopKey(@NonNull PrivateKey privateKey, @NonNull ECPublicKey publicKey) {
		this.signer = JwsSigner.fromEcKeyPair(privateKey, publicKey, JwsAlgorithm.ES256);
		this.privateKey = privateKey;
		this.publicEncoding = Base64Url.encode(publicKey.getEncoded());
		ECPoint point = publicKey.getW();
		this.jwk = JsonObject.builder().put("crv", "P-256").put("kty", "EC")
				.put("x", coordinate(point.getAffineX())).put("y", coordinate(point.getAffineY())).build();
		this.thumbprint = digest(this.jwk.toJson());
	}

	static @NonNull DpopKey generate(@NonNull SecureRandom random) {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"), random);
			KeyPair pair = generator.generateKeyPair();
			return new DpopKey(pair.getPrivate(), (ECPublicKey) pair.getPublic());
		} catch (GeneralSecurityException | RuntimeException unavailable) {
			throw unavailable();
		}
	}

	private static @NonNull String coordinate(@NonNull BigInteger value) {
		byte[] raw = value.toByteArray();
		byte[] padded = new byte[32];
		int size = Math.min(32, raw.length);
		System.arraycopy(raw, raw.length - size, padded, 32 - size, size);
		return Base64Url.encode(padded);
	}

	static @NonNull String digest(@NonNull String ascii) {
		try {
			return Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(ascii.getBytes(StandardCharsets.US_ASCII)));
		} catch (NoSuchAlgorithmException unavailable) {
			throw unavailable();
		}
	}

	static @NonNull OAuthConfigurationException unavailable() {
		return OAuthConfigurationException.fromReason(OAuthException.Reason.DPOP_KEY_UNAVAILABLE);
	}

	@NonNull JwsSigner signer() { return this.signer; }
	@NonNull JsonObject jwk() { return this.jwk; }

	/** Returns the RFC 7638 SHA-256 JWK thumbprint.
	 * @return the RFC 7638 SHA-256 JWK thumbprint
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getThumbprint() { return this.thumbprint; }

	/**
	 * Seals this key for an application-owned grant. Use a distinct context per grant.
	 * @param sealer trusted state sealer
	 * @param context stable nonempty grant context
	 * @param lifetime opening lifetime independent of access token expiry
	 * @return secret storage form
	 * @since 1.3.0
	 */
	@CheckReturnValue
	public @NonNull String toSealedForm(@NonNull StateSealer sealer, @NonNull String context, @NonNull Duration lifetime) {
		return seal(sealer, application(context), lifetime);
	}

	@NonNull String sealPending(@NonNull StateSealer sealer, @NonNull String state, @NonNull Duration lifetime) {
		return seal(sealer, "login:" + state, lifetime);
	}

	private static @NonNull String application(@NonNull String context) {
		if (requireNonNull(context).isEmpty() || !StrictUtf8.isWellFormed(context))
			throw new IllegalArgumentException("A grant context must be nonempty and well formed.");
		return "grant:" + context;
	}

	private @NonNull String seal(@NonNull StateSealer sealer, @NonNull String context, @NonNull Duration lifetime) {
		byte[] encoded = this.privateKey.getEncoded();
		if (encoded == null) throw unavailable();
		try {
			String payload = "1." + Base64Url.encode(encoded) + "." + this.publicEncoding;
			return SealedStateAccess.get().sealForLifetime(requireNonNull(sealer), SealedStateType.DPOP_KEY,
					payload, context, requireNonNull(lifetime));
		} finally {
			Arrays.fill(encoded, (byte) 0);
		}
	}

	/**
	 * Opens the saved key with the sealer's clock and the original grant context.
	 * @param sealedForm stored sealed key
	 * @param sealer the trusted state sealer
	 * @param context original grant context
	 * @return the key or a fixed rejection
	 * @since 1.3.0
	 */
	@CheckReturnValue
	public static @NonNull DpopKeyParseResult fromSealedFormResult(@NonNull String sealedForm, @NonNull StateSealer sealer,
			@NonNull String context) {
		return open(sealedForm, sealer, application(context));
	}

	static @NonNull DpopKeyParseResult openPending(@NonNull String sealed, @NonNull StateSealer sealer, @NonNull String state) {
		return open(sealed, sealer, "login:" + state);
	}

	private static @NonNull DpopKeyParseResult open(@NonNull String sealed, @NonNull StateSealer sealer, @NonNull String context) {
		try {
			String data = SealedStateAccess.get().unsealUsingConfiguredClock(requireNonNull(sealer),
					SealedStateType.DPOP_KEY, requireNonNull(sealed), context);
			int dot = data.indexOf('.', 2);
			if (!data.startsWith("1.") || dot < 3 || data.length() > 1024) return DpopKeyParseResult.invalid();
			KeyFactory factory = KeyFactory.getInstance("EC");
			byte[] secret = Base64Url.decode(data.substring(2, dot));
			try {
				PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(secret));
				ECPublicKey publicKey = (ECPublicKey) factory.generatePublic(new X509EncodedKeySpec(Base64Url.decode(data.substring(dot + 1))));
				DpopKey key = new DpopKey(privateKey, publicKey);
				key.signer.warmUp(Duration.ofSeconds(1));
				return DpopKeyParseResult.opened(key);
			} finally {
				Arrays.fill(secret, (byte) 0);
			}
		} catch (UnsealException | EncodingException | java.security.spec.InvalidKeySpecException | IllegalArgumentException invalid) {
			return DpopKeyParseResult.invalid();
		} catch (JwsSigningException failure) {
			if (failure.getReason() == JwsSigningException.Reason.KEY_PAIR_MISMATCH) return DpopKeyParseResult.invalid();
			throw unavailable();
		} catch (NoSuchAlgorithmException failure) {
			throw unavailable();
		}
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DpopKey{<redacted>}"; }
}
