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

import com.revetsec.internal.Limits;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.jose.JwtValidationAccess;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.jose.JwsSigningException;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;

import static java.util.Objects.requireNonNull;

/** Generates a fresh proof per physical request. The caller checks the endpoint's trust policy. */
@ThreadSafe
final class DpopProofWriter {
	private DpopProofWriter() {}

	static @NonNull String target(@NonNull URI uri, boolean loopback) {
		if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawAuthority().endsWith(":"))
			throw new IllegalArgumentException("A proof target needs an absolute authority without user information.");
		String path = uri.getRawPath();
		if (path.length() > Limits.DPOP_PROOF_SIZE.getDefaultIntValue() || uri.getRawAuthority().length() > 1024)
			throw new IllegalArgumentException("The proof target is too long.");
		String target = uri.getScheme() + "://" + uri.getRawAuthority() + (path.isEmpty() ? "/" : path);
		DpopTargetUri.fromPublicBaseUri(URI.create(target), loopback);
		return target;
	}

	static @NonNull String origin(@NonNull URI uri) {
		return requireNonNull(DpopTargetUri.normalizedOrigin(uri.getScheme() + "://" + uri.getRawAuthority()));
	}

	static boolean validNonce(@NonNull String value) {
		return !value.isEmpty() && value.length() <= Limits.DPOP_NONCE_BYTES.getDefaultIntValue() && value.chars().allMatch(c -> c == 0x21
				|| (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e));
	}

	static void requireCredential(@NonNull String value) {
		if (value.length() > Limits.BEARER_CREDENTIAL_SIZE.getDefaultIntValue() || !AccessToken.isSafeBearerToken(value))
			throw new IllegalArgumentException("A DPoP authorization header requires a bounded token68 credential.");
	}

	static @NonNull String write(@NonNull DpopKey key, @NonNull String method, @NonNull URI uri, boolean loopback,
			@Nullable String nonce, @Nullable String credential, @Nullable Instant expiry, @NonNull Clock clock,
			@NonNull SecureRandom random, @NonNull Deadline deadline) {
		if (method.isEmpty() || method.length() > Limits.DPOP_PROOF_SIZE.getDefaultIntValue()
				|| !method.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
				|| (c >= '0' && c <= '9') || "!#$%&'*+-.^_`|~".indexOf(c) >= 0))
			throw new IllegalArgumentException("Expected a bounded HTTP method token.");
		String target = target(uri, loopback);
		if (nonce != null && !validNonce(nonce)) throw new IllegalArgumentException("Invalid proof nonce.");
		if (credential != null) requireCredential(credential);
		byte[] id = new byte[32];
		random.nextBytes(id);
		JsonObject.Builder claims = JsonObject.builder().put("htm", method).put("htu", target).put("jti", Base64Url.encode(id));
		if (nonce != null) claims.put("nonce", nonce);
		if (credential != null) claims.put("ath", DpopKey.digest(credential));
		Instant now = OAuthClock.read(clock);
		if (expiry != null && !now.isBefore(expiry)) throw OAuthValidationException.fromReason(OAuthException.Reason.TOKEN_EXPIRED);
		try {
			String proof = JwtValidationAccess.get().signDpopProof(key.signer(), key.jwk(),
					claims.put("iat", now.getEpochSecond()).build(), deadline::remainingNanos);
			if (proof.length() > Limits.DPOP_PROOF_SIZE.getDefaultIntValue())
				throw new IllegalArgumentException("The signed proof exceeds the size limit.");
			return proof;
		} catch (JwsSigningException failure) {
			if (failure.getReason() == JwsSigningException.Reason.BUDGET_EXHAUSTED)
				throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
			throw DpopKey.unavailable();
		}
	}
}
