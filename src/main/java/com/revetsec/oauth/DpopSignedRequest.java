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
import com.revetsec.oauth.DpopResponseResult.Reason;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.util.Objects.requireNonNull;

/**
 * The secret headers for one physical send. Never reuse a proof or forward it on a redirect.
 * @since 1.3.0
 */
@ThreadSafe
public final class DpopSignedRequest {
	private final @NonNull DpopRequestSigner signer;
	private final @NonNull AccessToken token;
	private final @NonNull String method;
	private final @NonNull URI target;
	private final @NonNull String scope;
	private final @Nullable String nonce;
	private final @NonNull String proof;
	private final boolean repeated;
	private final @Nullable Deadline operation;
	private final @NonNull AtomicBoolean processed = new AtomicBoolean();

	DpopSignedRequest(@NonNull DpopRequestSigner signer, @NonNull AccessToken token, @NonNull String method,
			@NonNull URI target, @NonNull String scope, @Nullable String nonce, @NonNull String proof,
			boolean repeated, @Nullable Deadline operation) {
		this.signer = signer;
		this.token = token;
		this.method = method;
		this.target = target;
		this.scope = scope;
		this.nonce = nonce;
		this.proof = proof;
		this.repeated = repeated;
		this.operation = operation;
	}

	/** Returns the secret Authorization header value.
	 * @return the secret Authorization header value
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getAuthorizationHeaderValue() { return "DPoP " + this.token.getValue(); }

	/** Returns the secret DPoP proof header value.
	 * @return the secret DPoP proof header value
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getDpopHeaderValue() { return this.proof; }

	/**
	 * Processes this response once, including success and any final refusal.
	 * The first eligible 401 may prepare one fresh request. Only repeat a safe operation within its deadline.
	 * @param status HTTP status
	 * @param headers all response header fields preserving their separate occurrences. A null status-line key is ignored
	 * @return proof handling outcome, separate from the HTTP status
	 * @since 1.3.0
	 */
	@CheckReturnValue
	public @NonNull DpopResponseResult processResponseResult(@NonNull Integer status,
			@NonNull Map<@Nullable String, @NonNull List<@NonNull String>> headers) {
		requireNonNull(status);
		requireNonNull(headers);
		if (!this.processed.compareAndSet(false, true)) return DpopResponseResult.reject(Reason.ALREADY_PROCESSED);
		if (status < 100 || status > 599) return malformed();
		String supplied = DpopNonces.read(headers);
		if (supplied != null) {
			if (supplied.isEmpty()) return malformed();
			this.signer.remember(this.scope, supplied);
		}
		if (status != 401) return DpopResponseResult.done(false);
		List<String> fields = new ArrayList<>();
		for (Map.Entry<String, List<String>> field : headers.entrySet()) {
			if (!"WWW-Authenticate".equalsIgnoreCase(field.getKey())) continue;
			if (field.getValue().isEmpty() || field.getValue().size() > Limits.RESOURCE_CHALLENGE_FIELDS.getDefaultIntValue() - fields.size())
				return malformed();
			fields.addAll(field.getValue());
		}
		if (fields.isEmpty()) return DpopResponseResult.done(false);
		var options = ResourceDiscoveryOptions.builder().allowInsecureLoopback(this.signer.loopback()).build();
		if (!(ResourceChallenge.fromHeaderValuesResult(fields, options) instanceof ResourceChallengeParseResult.Succeeded parsed))
			return malformed();
		int refusals = 0;
		int proofs = 0;
		boolean conflict = false;
		for (ResourceChallenge challenge : parsed.getChallenges()) {
			if (challenge.getScheme() == ResourceChallenge.Scheme.DPOP) {
				proofs++;
				if (challenge.getError().filter("use_dpop_nonce"::equals).isPresent()) refusals++;
			} else if (challenge.getError().isPresent()) conflict = true;
		}
		if (refusals == 0) return DpopResponseResult.done(false);
		if (proofs != 1 || conflict || supplied == null) return malformed();
		if (this.repeated || supplied.equals(this.nonce)) return DpopResponseResult.done(true);
		try {
			return DpopResponseResult.retry(this.signer.sign(this.token, this.method, this.target, supplied, this.operation));
		} catch (OAuthValidationException expired) {
			if (expired.getReason() != OAuthException.Reason.TOKEN_EXPIRED) throw expired;
			return DpopResponseResult.reject(Reason.TOKEN_EXPIRED);
		}
	}

	private static DpopResponseResult.@NonNull Rejected malformed() {
		return DpopResponseResult.reject(Reason.MALFORMED_RESPONSE);
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DpopSignedRequest{<redacted>}"; }
}
