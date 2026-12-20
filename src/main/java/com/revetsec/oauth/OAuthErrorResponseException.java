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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import java.time.Duration;
import java.util.Optional;

/**
 * A token, revocation or UserInfo endpoint error. The response body and its prose are never retained. The one exception
 * is a bounded claims challenge, released only by {@link OAuthTokenRequestResult.Rejected#getClaimsChallenge()}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@NotThreadSafe
public final class OAuthErrorResponseException extends OAuthException {
	private static final long serialVersionUID = 1L;
	/** Endpoint HTTP status retained without the response body. */
	private final int status;
	/** Distinguishes a grant/resource endpoint response from discovery infrastructure. */
	private final boolean operationEndpoint;
	/** Safe bounded OAuth error code; null when absent or unsafe. */
	private final @Nullable String errorCode;
	/** Parsed retry delay; null when the header is absent or invalid. */
	private final @Nullable Duration retryAfter;
	private final transient @Nullable String claimsChallenge;

	private OAuthErrorResponseException(int status, @Nullable String errorCode, @Nullable Duration retryAfter,
			boolean operationEndpoint, boolean temporary, @Nullable String claimsChallenge) {
		super(Reason.ENDPOINT_ERROR, temporary || status == 429 || status >= 500
				|| "temporarily_unavailable".equals(errorCode), null);
		this.status = status;
		this.operationEndpoint = operationEndpoint;
		this.errorCode = errorCode;
		this.retryAfter = retryAfter;
		this.claimsChallenge = claimsChallenge;
	}

	@NonNull
	static OAuthErrorResponseException fromResponse(int status, @NonNull String code,
			@NonNull Optional<@NonNull Duration> retryAfter) {
		return fromResponse(status, code, retryAfter, null);
	}

	static @NonNull OAuthErrorResponseException fromResponse(int status, @NonNull String code,
			@NonNull Optional<@NonNull Duration> retryAfter, @Nullable String claimsChallenge) {
		return new OAuthErrorResponseException(status, OAuthSafeErrorCode.fromValue(code), retryAfter.orElse(null), true, false,
				claimsChallenge);
	}

	static @NonNull OAuthErrorResponseException fromGoogleDeviceQuota(@NonNull Optional<@NonNull Duration> retryAfter) {
		return new OAuthErrorResponseException(403, "rate_limit_exceeded", retryAfter.orElse(null), true, true, null);
	}

	@NonNull
	static OAuthErrorResponseException fromMetadataResponse(int status,
			@NonNull Optional<@NonNull Duration> retryAfter) {
		return new OAuthErrorResponseException(status, null, retryAfter.orElse(null), false, false, null);
	}

	boolean isMetadataResponse() { return !this.operationEndpoint; }
	boolean isTemporaryMetadataFailure() { return isMetadataResponse() && isTemporaryCondition(); }

	/** A 200 error exists only where a token or device authorization endpoint sent an OAuth error with that status. */
	boolean isEndpointRejection() {
		return this.operationEndpoint && (this.status == 200 || (this.status >= 400 && this.status < 500))
				&& !isTemporaryCondition();
	}

	@NonNull OAuthErrorResponseException copyForCaller(long elapsedNanos) {
		Duration remaining = this.retryAfter;
		if (remaining != null && elapsedNanos > 0) {
			remaining = remaining.minusNanos(elapsedNanos);
			if (remaining.isNegative()) remaining = Duration.ZERO;
		}
		return new OAuthErrorResponseException(this.status, this.errorCode, remaining, this.operationEndpoint,
				isTemporaryCondition(), this.claimsChallenge);
	}

	@Nullable String claimsChallenge() { return this.claimsChallenge; }

	/**
	 * Returns the endpoint's HTTP status, including 200 when the body reported an OAuth error.
	 *
	 * @return the HTTP status
	 * @since 1.0.0
	 */
	public @NonNull Integer getStatus() {
		return this.status;
	}

	/**
	 * Returns the bounded, safe OAuth error code, if present.
	 *
	 * @return the safe code
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull String> getErrorCode() {
		return Optional.ofNullable(this.errorCode);
	}

	/**
	 * Returns a parsed Retry-After delay, if present and valid. Cached discovery, UserInfo and client-credentials failures
	 * report the remaining delay, down to zero.
	 *
	 * @return the delay
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Duration> getRetryAfter() {
		return Optional.ofNullable(this.retryAfter);
	}
}
