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
import java.util.Optional;
import static java.util.Objects.requireNonNull;

/**
 * The outcome of one token request.
 * Non-transient endpoint client errors return a fixed rejection; transport, metadata, malformed responses and
 * transient endpoint failures remain exceptions. Applications receive outcomes from the operation and cannot
 * construct them. A later release may add variants; consuming switches should include a rejecting default.
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public abstract sealed class OAuthTokenRequestResult permits OAuthTokenRequestResult.Succeeded, OAuthTokenRequestResult.Rejected {
	OAuthTokenRequestResult() { }
	static @NonNull OAuthTokenRequestResult fromTokens(@NonNull TokenResponse tokens) {
		return new Succeeded(requireNonNull(tokens));
	}
	static @NonNull OAuthTokenRequestResult fromEndpoint(@NonNull OAuthErrorResponseException failure) {
		return new Rejected(OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse("")), failure.getStatus(),
				failure.getRetryAfter().orElse(null), failure.claimsChallenge());
	}
	/**
	 * Returns the outcome kind with all values redacted.
	 * @return redacted description
	 * @since 1.0.0
	 */
	@Override
	public final @NonNull String toString() {
		return "OAuthTokenRequestResult{outcome=" + getClass().getSimpleName() + ", data=<redacted>}";
	}
	/**
	 * The endpoint issued tokens.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Succeeded extends OAuthTokenRequestResult {
		private final @NonNull TokenResponse value;
		private Succeeded(@NonNull TokenResponse value) { this.value = requireNonNull(value); }
		/**
		 * Returns the value released after all operation checks passed.
		 * @return checked value
		 * @since 1.0.0
		 */
		public @NonNull TokenResponse getTokens() { return this.value; }
	}
	/**
	 * The token endpoint returned a non-transient client error, or an OAuth error with HTTP 200. No credential is
	 * retained, and nothing of the response body except the fixed error and a claims challenge.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Rejected extends OAuthTokenRequestResult {
		private final @NonNull OAuthEndpointError error;
		private final int status;
		private final @Nullable Duration retryAfter;
		private final @Nullable String claimsChallenge;
		private Rejected(@NonNull OAuthEndpointError error, int status, @Nullable Duration retryAfter, @Nullable String claimsChallenge) {
			this.error = requireNonNull(error);
			this.status = status;
			this.retryAfter = retryAfter;
			this.claimsChallenge = claimsChallenge;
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
		/**
		 * Returns the claims that Microsoft Entra ID asks for beside {@link OAuthEndpointError#INTERACTION_REQUIRED}, for
		 * example when an on-behalf-of request needs the user to complete multifactor authentication first. Pass them to
		 * the client of your API, which signs the user in again with this value as its {@code claims} parameter.
		 * <p>
		 * The value is a JSON object of at most 8,192 printable ASCII characters. It is untrusted text: encode it for the
		 * place you put it in, such as base64 in a {@code WWW-Authenticate} header, and never insert it into HTML. It is
		 * empty for every other error, and when the provider sent no value in this form.
		 *
		 * @return the JSON text of the requested claims
		 * @since 1.2.0
		 */
		public @NonNull Optional<@NonNull String> getClaimsChallenge() { return Optional.ofNullable(this.claimsChallenge); }
		@Nullable Duration retryAfter() { return this.retryAfter; }
	}
}
