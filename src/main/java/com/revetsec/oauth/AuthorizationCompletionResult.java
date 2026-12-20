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
import java.util.Map;
import static java.util.Objects.requireNonNull;

/**
 * The outcome of OAuth callback completion. Bound authorization errors, checked endpoint rejections and
 * pending-store failures have distinct, fixed results. Transport, metadata, malformed endpoint responses and
 * transient endpoint failures remain exceptions.
 * <p>
 * Applications receive these outcomes from the corresponding operation; they cannot construct them.
 * Value accessors exist only on the variant that owns a value. Diagnostic text contains no input or result data.
 * A later release may add variants; consuming switches should include a rejecting default branch.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public abstract sealed class AuthorizationCompletionResult permits AuthorizationCompletionResult.Succeeded, AuthorizationCompletionResult.Denied, AuthorizationCompletionResult.Rejected, AuthorizationCompletionResult.Failed, AuthorizationCompletionResult.RejectedAuthorizationError, AuthorizationCompletionResult.RejectedEndpoint {
	AuthorizationCompletionResult() { }

	static @NonNull AuthorizationCompletionResult fromTokens(@NonNull TokenResponse tokens) {
		return new Succeeded(requireNonNull(tokens));
	}

	static @NonNull AuthorizationCompletionResult fromReason(OAuthException.@NonNull Reason reason) {
		return new Rejected(requireNonNull(reason));
	}

	static @NonNull AuthorizationCompletionResult fromStoreFailure(OAuthException.@NonNull Reason reason) {
		return new Failed(requireNonNull(reason));
	}

	static @NonNull AuthorizationCompletionResult fromAuthorizationError(@NonNull OAuthEndpointError error,
			@NonNull Map<@NonNull String, @NonNull String> applicationData) {
		return error == OAuthEndpointError.ACCESS_DENIED ? new Denied(applicationData)
				: new RejectedAuthorizationError(error, applicationData);
	}
	static @NonNull AuthorizationCompletionResult fromEndpoint(@NonNull OAuthErrorResponseException failure) {
		return new RejectedEndpoint(OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse("")), failure.getStatus());
	}

	/**
	 * Returns the outcome kind with all values redacted.
	 * @return redacted description
	 * @since 1.0.0
	 */
	@Override
	public final @NonNull String toString() {
		return "AuthorizationCompletionResult{outcome=" + getClass().getSimpleName() + ", data=<redacted>}";
	}

	/**
	 * The authorization flow completed once and returned endpoint tokens.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Succeeded extends AuthorizationCompletionResult {
		private final @NonNull TokenResponse tokens;
		private Succeeded(@NonNull TokenResponse tokens) { this.tokens = tokens; }

		/**
		 * Returns the endpoint tokens; this OAuth operation establishes no OIDC identity.
		 * @return tokens
		 * @since 1.0.0
		 */
		public @NonNull TokenResponse getTokens() { return this.tokens; }
	}

	/**
	 * A bound callback reported access_denied after all pending-state and issuer checks.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Denied extends AuthorizationCompletionResult {
		private final @NonNull Map<@NonNull String, @NonNull String> applicationData;
		private Denied(@NonNull Map<@NonNull String, @NonNull String> applicationData) {
			this.applicationData = Map.copyOf(applicationData);
		}

		/**
		 * Returns the application data saved when this browser transaction began.
		 * @return immutable application data from the checked pending authorization
		 * @since 1.1.0
		 */
		public @NonNull Map<@NonNull String, @NonNull String> getApplicationData() { return this.applicationData; }
	}

	/**
	 * A local callback or pending-state security check rejected completion.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Rejected extends AuthorizationCompletionResult {
		private final OAuthException.@NonNull Reason reason;
		private Rejected(OAuthException.@NonNull Reason reason) { this.reason = reason; }

		/**
		 * Returns the fixed local authorization rejection reason.
		 * @return reason
		 * @since 1.0.0
		 */
		public OAuthException.@NonNull Reason getReason() { return this.reason; }
	}

	/**
	 * The pending store did not complete its operation. No token value is released.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Failed extends AuthorizationCompletionResult {
		private final OAuthException.@NonNull Reason reason;
		private Failed(OAuthException.@NonNull Reason reason) { this.reason = reason; }

		/**
		 * Returns the fixed store-failure reason.
		 * @return reason
		 * @since 1.0.0
		 */
		public OAuthException.@NonNull Reason getReason() { return this.reason; }
	}

	/**
	 * A bound callback reported an authorization error after all pending-state and issuer checks passed.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class RejectedAuthorizationError extends AuthorizationCompletionResult {
		private final @NonNull OAuthEndpointError error;
		private final @NonNull Map<@NonNull String, @NonNull String> applicationData;
		private RejectedAuthorizationError(@NonNull OAuthEndpointError error, @NonNull Map<@NonNull String, @NonNull String> applicationData) {
			this.error = requireNonNull(error);
			this.applicationData = Map.copyOf(applicationData);
		}

		/**
		 * Returns the application data saved when this browser transaction began.
		 * @return immutable application data from the checked pending authorization
		 * @since 1.1.0
		 */
		public @NonNull Map<@NonNull String, @NonNull String> getApplicationData() { return this.applicationData; }

		/**
		 * Returns the fixed authorization error; unknown extension codes share one fallback.
		 * @return authorization error
		 * @since 1.0.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }
	}
	/**
	 * The token endpoint returned a non-transient client error, or an OAuth error with HTTP 200. No response body or
	 * credential is retained.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class RejectedEndpoint extends AuthorizationCompletionResult {
		private final @NonNull OAuthEndpointError error;
		private final int status;
		private RejectedEndpoint(@NonNull OAuthEndpointError error, int status) {
			this.error = requireNonNull(error); this.status = status;
		}
		/**
		 * Returns the fixed endpoint error; unrecognized or absent codes use the same fallback.
		 * @return fixed endpoint error
		 * @since 1.0.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }
		/**
		 * Returns the endpoint's HTTP status. It is 200 when the provider sends its errors with that status, as GitHub
		 * and Slack do.
		 * @return endpoint status
		 * @since 1.0.0
		 */
		public @NonNull Integer getStatus() { return this.status; }
	}
}
