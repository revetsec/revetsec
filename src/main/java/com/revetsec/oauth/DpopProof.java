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

import com.revetsec.internal.crypto.ConstantTime;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.jose.Algorithms;
import com.revetsec.internal.jose.JoseFailure;
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.internal.jose.JwtProcessor;
import com.revetsec.internal.jose.VerifiedJws;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonFieldException;
import com.revetsec.internal.json.JsonFields;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * A DPoP proof whose signature verified with the key in its own header (RFC 9449 section 4.2). It shows that the sender
 * holds that key. {@link DpopAccessTokenValidator} still compares the claims with the request, and the key with the
 * one the access token is bound to.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Immutable
final class DpopProof {
	private static final int MAXIMUM_ID_LENGTH = 256;
	private static final String REPLAY_KEY_LABEL = "revetsec-dpop-replay-v1";

	private final @NonNull String keyThumbprint;
	private final @NonNull String id;
	private final @NonNull String method;
	private final @NonNull String uri;
	private final @NonNull Instant issuedAt;
	private final @NonNull String tokenHash;

	private DpopProof(@NonNull String keyThumbprint, @NonNull JsonObject claims, boolean resource) throws JsonFieldException {
		this.keyThumbprint = keyThumbprint;
		this.id = required(JsonFields.string(claims, "jti"));
		this.method = required(JsonFields.string(claims, "htm"));
		this.uri = required(JsonFields.string(claims, "htu"));
		this.issuedAt = required(JsonFields.numericDate(claims, "iat"));
		if (!resource && claims.getMembers().containsKey("ath")) throw malformed();
		this.tokenHash = resource ? required(JsonFields.string(claims, "ath")) : "";
		if (this.id.isEmpty() || this.id.length() > MAXIMUM_ID_LENGTH) throw malformed();
	}

	/** The algorithms in enum order; refuses an empty set and HMAC, whose key could not be in a proof. */
	static @NonNull Set<@NonNull JwsAlgorithm> requireAlgorithms(@NonNull Set<@NonNull JwsAlgorithm> algorithms) {
		EnumSet<JwsAlgorithm> sorted = EnumSet.noneOf(JwsAlgorithm.class);
		for (JwsAlgorithm algorithm : requireNonNull(algorithms)) {
			if (Algorithms.familyOf(requireNonNull(algorithm)) == Algorithms.Family.HMAC)
				throw new IllegalArgumentException("A DPoP proof cannot use an HMAC algorithm.");
			sorted.add(algorithm);
		}
		if (sorted.isEmpty()) throw new IllegalArgumentException("At least one DPoP proof algorithm is required.");
		return Collections.unmodifiableSet(sorted);
	}

	/**
	 * Verifies the signature, then reads the claims this class holds. Every other claim is ignored, nonce, exp and nbf
	 * included: Revetsec issues no nonce, and iat alone decides whether a proof is current.
	 */
	static @NonNull DpopProof fromCompact(@NonNull String compact, @NonNull JoseHeaderPolicy policy) {
		return fromCompact(compact, policy, true);
	}

	static @NonNull DpopProof fromCompact(@NonNull String compact, @NonNull JoseHeaderPolicy policy, boolean resource) {
		try {
			VerifiedJws jws = JwtProcessor.verifyWithEmbeddedKey(compact, policy);
			if (!(JsonCodec.parse(jws.getPayload(), policy.getJsonLimits()) instanceof JsonObject claims)) throw malformed();
			return new DpopProof(jws.findKey().orElseThrow().thumbprintSha256(), claims, resource);
		} catch (JoseFailure failure) {
			throw AccessTokenValidationException.fromProofReason(failure.getReason());
		} catch (JsonParseException | JsonFieldException failure) {
			throw malformed();
		}
	}

	private static <T> @NonNull T required(@NonNull Optional<@NonNull T> claim) { return claim.orElseThrow(DpopProof::malformed); }

	private static @NonNull AccessTokenValidationException malformed() {
		return AccessTokenValidationException.fromProofReason(JoseException.Reason.CLAIMS);
	}

	/** The RFC 7638 SHA-256 thumbprint of the key that signed the proof. */
	@NonNull String keyThumbprint() { return this.keyThumbprint; }
	@NonNull String method() { return this.method; }
	@NonNull String uri() { return this.uri; }
	@NonNull Instant issuedAt() { return this.issuedAt; }

	/** Whether ath is the hash of this access token. */
	boolean isForToken(@NonNull BearerToken token) {
		byte[] hash = sha256().digest(token.value().getBytes(StandardCharsets.US_ASCII));
		return ConstantTime.isEqual(Base64Url.encode(hash), this.tokenHash);
	}

	/**
	 * What the replay cache records. It names the signing key as well as the jti, so one client cannot use up another's
	 * value, and it does not cover the signature, so an altered but still valid ECDSA signature is the same proof.
	 */
	@NonNull String replayKey() {
		MessageDigest digest = sha256();
		for (String part : new String[]{REPLAY_KEY_LABEL, this.keyThumbprint, this.id}) {
			byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
			digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
			digest.update(bytes);
		}
		return Base64Url.encode(digest.digest());
	}

	private static @NonNull MessageDigest sha256() {
		try {
			return MessageDigest.getInstance("SHA-256");
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException("SHA-256 is unavailable.");
		}
	}

	@Override
	public @NonNull String toString() { return "DpopProof{data=<redacted>}"; }
}
