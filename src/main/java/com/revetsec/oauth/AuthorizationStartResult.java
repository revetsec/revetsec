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

import javax.annotation.concurrent.Immutable;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Outcome of preparing one OAuth or OpenID Connect browser login, including discovery and pushed
 * authorization requests (PAR). Only {@link Prepared} carries a redirect and pending record.
 * A failed start can follow a submitted push. Start a new user interaction with fresh state.
 * Future releases may add variants.
 *
 * @since 1.1.0
 */
@Immutable
public abstract sealed class AuthorizationStartResult {
	private AuthorizationStartResult() {}

	static @NonNull AuthorizationStartResult capture(@NonNull Supplier<@NonNull AuthorizationRedirect> start) {
		try {
			return new Prepared(start.get());
		} catch (OAuthException failure) {
			if (failure instanceof OAuthErrorResponseException remote && remote.isEndpointRejection())
				return new RejectedEndpoint(remote);
			if (failure.isTemporaryCondition() || switch (failure.getReason()) {
				case INTERRUPTED, CLOCK_UNAVAILABLE, HTTP_CLIENT_UNAVAILABLE, CLIENT_ASSERTION_KEY_UNAVAILABLE,
						CLIENT_ASSERTION_UNAVAILABLE, CLIENT_ASSERTION_EXPIRED,
						ISSUER_POLICY_UNAVAILABLE, PENDING_AUTHORIZATION_EXPIRED, PUSHED_AUTHORIZATION_REQUEST_EXPIRED -> true;
				default -> false;
			}) {
				Duration delay = failure instanceof OAuthErrorResponseException remote
						? remote.getRetryAfter().orElse(null) : null;
				return new Unavailable(failure.getReason(), delay);
			}
			return new Rejected(failure.getReason());
		}
	}

	/** A redirect and pending authorization are ready for the application.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Prepared extends AuthorizationStartResult {
		private final @NonNull AuthorizationRedirect redirect;
		private Prepared(@NonNull AuthorizationRedirect redirect) { this.redirect = Objects.requireNonNull(redirect); }

		/** Returns the redirect and pending state for this attempt.
		 * @return the prepared authorization
		 * @since 1.1.0
		 */
		public @NonNull AuthorizationRedirect getRedirect() { return this.redirect; }
	}

	/** The provider rejected the pushed request with a non-transient client error.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class RejectedEndpoint extends AuthorizationStartResult {
		private final @NonNull OAuthEndpointError error;
		private final int status;
		private RejectedEndpoint(@NonNull OAuthErrorResponseException failure) {
			this.error = OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse(""));
			this.status = failure.getStatus();
		}

		/** Returns the fixed provider error code.
		 * @return mapped error or the unrecognized fallback
		 * @since 1.1.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }

		/** Returns the provider's HTTP status.
		 * @return response status
		 * @since 1.1.0
		 */
		public @NonNull Integer getStatus() { return this.status; }
	}

	/** The client could not prepare a usable redirect because a dependency or request was unavailable.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Unavailable extends AuthorizationStartResult {
		private final OAuthException.@NonNull Reason reason;
		private final @Nullable Duration retryAfter;
		private Unavailable(OAuthException.@NonNull Reason reason, @Nullable Duration retryAfter) {
			this.reason = reason;
			this.retryAfter = retryAfter;
		}

		/** Returns the fixed failure reason.
		 * @return reason
		 * @since 1.1.0
		 */
		public OAuthException.@NonNull Reason getReason() { return this.reason; }

		/** Returns the provider's bounded delay when available. A subsequent login uses fresh state.
		 * @return retry delay, when supplied
		 * @since 1.1.0
		 */
		public @NonNull Optional<@NonNull Duration> getRetryAfter() { return Optional.ofNullable(this.retryAfter); }
	}

	/** Metadata, policy, configuration or response validation prevented the login from starting.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Rejected extends AuthorizationStartResult {
		private final OAuthException.@NonNull Reason reason;
		private Rejected(OAuthException.@NonNull Reason reason) { this.reason = reason; }

		/** Returns the fixed failure reason.
		 * @return reason
		 * @since 1.1.0
		 */
		public OAuthException.@NonNull Reason getReason() { return this.reason; }
	}

	/** Returns the outcome kind with all request and provider data redacted.
	 * @return redacted description
	 * @since 1.1.0
	 */
	@Override public final @NonNull String toString() {
		return "AuthorizationStartResult{outcome=" + getClass().getSimpleName() + "}";
	}
}
