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
import javax.annotation.concurrent.Immutable;
import java.time.Duration;

/**
 * The outcome of one scheduled RFC 8628 token poll. A later release may add variants.
 * @since 1.1.0
 */
@Immutable
public abstract sealed class DeviceTokenPollResult {
	private DeviceTokenPollResult() { }

	/** Polling can continue after the returned delay.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Retryable extends DeviceTokenPollResult {
		private final @NonNull RetryReason reason;
		private final @NonNull Duration retryAfter;
		Retryable(@NonNull RetryReason reason, @NonNull Duration retryAfter) {
			this.reason = reason;
			this.retryAfter = retryAfter;
		}
		/** Returns the reason this poll must wait.
		 * @return reason for the delay
		 * @since 1.1.0
		 */
		public @NonNull RetryReason getReason() { return this.reason; }
		/** Returns the suggested delay before polling again, bounded by the grant's remaining lifetime.
		 * @return remaining delay
		 * @since 1.1.0
		 */
		public @NonNull Duration getRetryAfter() { return this.retryAfter; }
	}

	/** Reasons a device authorization can be polled again.
	 * @since 1.1.0
	 */
	@Immutable
	public enum RetryReason {
		/** The minimum delay before sending a token request has yet to elapse. */ INTERVAL_NOT_ELAPSED,
		/** Another poll is still in progress for this grant. */ POLL_IN_PROGRESS,
		/** The provider is waiting for the user to finish authorization. */ AUTHORIZATION_PENDING,
		/** The next scheduled poll can present the challenged nonce.
		 * @since 1.3.0 */
		USE_DPOP_NONCE,
		/** The provider asked the client to increase its polling interval. */ SLOW_DOWN,
		/** The discovery endpoint returned a temporary failure. */ DISCOVERY_UNAVAILABLE,
		/** Discovery is temporarily holding back new requests. */ DISCOVERY_ATTEMPT_LIMIT,
		/** The client assertion could not be obtained before submission: its signing key or its provider was unavailable, or the
		 * supplied assertion had expired.
		 * @since 1.2.0 */ CLIENT_ASSERTION_UNAVAILABLE,
		/** The application clock was unavailable before submission. */ CLOCK_UNAVAILABLE,
		/** The provider's ID-token signing keys could not be loaded before submission.
		 * @since 1.2.0 */ SIGNING_KEYS_UNAVAILABLE,
		/** A transport failure interrupted discovery or polling. A submitted token request increases the retry interval. */ NETWORK_FAILURE
	}

	/** Issued credentials, released once to the successful caller.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Succeeded extends DeviceTokenPollResult {
		private final @NonNull TokenResponse tokens;
		Succeeded(@NonNull TokenResponse tokens) { this.tokens = tokens; }
		/** Returns the token response.
		 * @return issued credentials
		 * @since 1.1.0
		 */
		public @NonNull TokenResponse getTokens() { return this.tokens; }
	}

	/** Terminal rejection at the token endpoint, including user denial.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Rejected extends DeviceTokenPollResult {
		private final @NonNull OAuthEndpointError error;
		Rejected(@NonNull OAuthEndpointError error) { this.error = error; }
		/** Returns the fixed endpoint error.
		 * @return rejection reason
		 * @since 1.1.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }
	}

	/** Local or server-reported expiration, cancellation, or a previously completed poll.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Closed extends DeviceTokenPollResult {
		private final @NonNull Reason reason;
		Closed(@NonNull Reason reason) { this.reason = reason; }
		/** Returns the reason polling ended.
		 * @return reason
		 * @since 1.1.0
		 */
		public @NonNull Reason getReason() { return this.reason; }
	}

	/** Reasons a device authorization can no longer be polled.
	 * @since 1.1.0
	 */
	@Immutable
	public enum Reason {
		/** The user or application cancelled locally. */ CANCELLED,
		/** The device code expired. */ EXPIRED,
		/** A previous poll already produced a terminal outcome. */ FINISHED
	}

	/** Returns a redacted description.
	 * @return outcome kind
	 * @since 1.1.0
	 */
	@Override public final @NonNull String toString() {
		return "DeviceTokenPollResult{outcome=" + getClass().getSimpleName() + "}";
	}
}
