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
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/**
 * Signs application requests without sending them. Share one signer to remember server nonces.
 * Send both headers once to the exact trusted HTTPS target, without redirects. Applications
 * track the original expiry of restored credentials and check it before every send.
 * @since 1.3.0
 */
@ThreadSafe
public final class DpopRequestSigner {
	private final @NonNull Clock clock;
	private final boolean loopback;
	private final boolean userInfo;
	private final @NonNull SecureRandom random = new SecureRandom();
	private final @NonNull DpopNonces nonces;
	private final @NonNull AtomicReference<@Nullable String> endpoint = new AtomicReference<>();

	DpopRequestSigner(@NonNull Clock clock, boolean loopback, boolean userInfo) {
		this.clock = clock;
		this.loopback = loopback;
		this.userInfo = userInfo;
		this.nonces = new DpopNonces(userInfo ? 1 : com.revetsec.internal.Limits.DPOP_NONCE_ORIGINS.getDefaultIntValue());
	}

	/** Creates a signer using system UTC and a bounded per-key, per-origin nonce cache.
	 * @return a reusable signer
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull DpopRequestSigner fromDefaults() {
		return new DpopRequestSigner(Clock.systemUTC(), false, false);
	}

	/**
	 * Prepares a single send. The signed method is case sensitive. Query and fragment are omitted from the proof.
	 * @param token the authorized token and its grant key
	 * @param method exact HTTP method
	 * @param target trusted absolute HTTPS URI
	 * @return the headers for this send
	 * @throws IllegalArgumentException for an unsafe target, method or credential
	 * @throws OAuthValidationException when a known token expiry has passed
	 * @since 1.3.0
	 */
	@CheckReturnValue
	public @NonNull DpopSignedRequest sign(@NonNull AccessToken token, @NonNull String method, @NonNull URI target) {
		return sign(token, method, target, null, null);
	}

	static void requireToken(@NonNull AccessToken token) {
		if (!token.getTokenType().equalsIgnoreCase("DPoP") || token.getDpopKey().isEmpty())
			throw new IllegalArgumentException("A DPoP token and its grant key are required.");
		DpopProofWriter.requireCredential(token.getValue());
	}

	@NonNull DpopSignedRequest sign(@NonNull AccessToken token, @NonNull String method, @NonNull URI target,
			@Nullable String challenge, @Nullable Deadline operation) {
		requireToken(requireNonNull(token));
		DpopKey key = token.getDpopKey().orElseThrow();
		DpopProofWriter.target(target, this.loopback);
		String scope = this.userInfo ? target.toASCIIString() : key.getThumbprint() + ":" + DpopProofWriter.origin(target);
		if (this.userInfo && challenge == null && !scope.equals(this.endpoint.getAndSet(scope))) this.nonces.clear();
		String nonce = challenge == null ? this.nonces.lookup(scope) : challenge;
		Deadline deadline = operation == null ? Deadline.fromNow(Limits.TOTAL_DEADLINE.getDefaultDuration()) : operation;
		String proof = DpopProofWriter.write(key, method, target, this.loopback, nonce, token.getValue(),
				token.getExpiresAt().orElse(null), this.clock, this.random, deadline);
		return new DpopSignedRequest(this, token, method, target, scope, nonce, proof, challenge != null, operation);
	}

	void remember(@NonNull String scope, @NonNull String nonce) {
		if (!this.userInfo || scope.equals(this.endpoint.get())) this.nonces.update(scope, nonce);
	}

	boolean loopback() { return this.loopback; }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DpopRequestSigner{<redacted>}"; }
}
