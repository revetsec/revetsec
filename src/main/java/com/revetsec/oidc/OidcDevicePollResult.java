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

package com.revetsec.oidc;

import com.revetsec.oauth.DeviceTokenPollResult;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.jose.JoseException;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;
import java.time.Duration;

/**
 * The outcome of one scheduled OpenID Connect device poll. A later release may add variants.
 * @since 1.1.0
 */
@Immutable
public abstract sealed class OidcDevicePollResult {
	private OidcDevicePollResult() { }

	/** Polling can continue after the returned delay.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Retryable extends OidcDevicePollResult {
		private final DeviceTokenPollResult.@NonNull RetryReason reason;
		private final @NonNull Duration retryAfter;
		Retryable(DeviceTokenPollResult.@NonNull RetryReason reason, @NonNull Duration retryAfter) {
			this.reason = reason;
			this.retryAfter = retryAfter;
		}
		/** Returns the reason this poll must wait.
		 * @return reason for the delay
		 * @since 1.1.0
		 */
		public DeviceTokenPollResult.@NonNull RetryReason getReason() { return this.reason; }
		/** Returns the suggested delay before polling again, bounded by the grant's remaining lifetime.
		 * @return remaining delay
		 * @since 1.1.0
		 */
		public @NonNull Duration getRetryAfter() { return this.retryAfter; }
	}

	/** Validated identity and credentials, released once to the successful caller.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Succeeded extends OidcDevicePollResult {
		private final @NonNull OidcAuthentication authentication;
		Succeeded(@NonNull OidcAuthentication authentication) { this.authentication = authentication; }
		/** Returns the authenticated identity and credentials.
		 * @return issued credentials
		 * @since 1.1.0
		 */
		public @NonNull OidcAuthentication getAuthentication() { return this.authentication; }
	}

	/** Terminal rejection at the token endpoint, including user denial.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Rejected extends OidcDevicePollResult {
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
	public static final class Closed extends OidcDevicePollResult {
		private final DeviceTokenPollResult.@NonNull Reason reason;
		Closed(DeviceTokenPollResult.@NonNull Reason reason) { this.reason = reason; }
		/** Returns the reason polling ended.
		 * @return reason
		 * @since 1.1.0
		 */
		public DeviceTokenPollResult.@NonNull Reason getReason() { return this.reason; }
	}

	/** The device token endpoint supplied an invalid identity assertion.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class RejectedIdToken extends OidcDevicePollResult {
		private final OidcValidationException.@NonNull Reason reason;
		private final JoseException.@Nullable Reason joseReason;
		RejectedIdToken(OidcValidationException.@NonNull Reason reason, JoseException.@Nullable Reason joseReason) { this.reason = reason; this.joseReason = joseReason; }

		/**
		 * Returns the fixed ID-token rejection reason.
		 * @return reason
		 * @since 1.1.0
		 */
		public OidcValidationException.@NonNull Reason getReason() { return this.reason; }

		/**
		 * Returns the fixed lower-layer reason when JOSE rejected the input.
		 * @return joseReason
		 * @since 1.1.0
		 */
		public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() { return Optional.ofNullable(this.joseReason); }
	}

	/** Returns a redacted description.
	 * @return outcome kind
	 * @since 1.1.0
	 */
	@Override public final @NonNull String toString() {
		return "OidcDevicePollResult{outcome=" + getClass().getSimpleName() + "}";
	}
}
