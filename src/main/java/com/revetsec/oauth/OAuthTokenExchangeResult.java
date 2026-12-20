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

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/**
 * The outcome of one token exchange. An issued token is an access token only when the authorization server's
 * {@code issued_token_type} says so; any other kind has its own outcome, so it cannot be used as one by mistake.
 * Transport, metadata, malformed responses and transient endpoint failures remain exceptions. A later release may add
 * variants; consuming switches should include a rejecting default.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public abstract sealed class OAuthTokenExchangeResult permits OAuthTokenExchangeResult.AccessTokenIssued,
		OAuthTokenExchangeResult.SecurityTokenIssued, OAuthTokenExchangeResult.Rejected {
	private OAuthTokenExchangeResult() { }

	/** The payload's issued type was already checked against the requested one. */
	static @NonNull OAuthTokenExchangeResult fromPayload(@NonNull TokenEndpointPayload payload, @NonNull SecurityTokenType issued) {
		return issued.equals(SecurityTokenType.accessTokenInstance())
				? new AccessTokenIssued(payload.toTokenResponse()) : new SecurityTokenIssued(payload, issued);
	}

	static @NonNull OAuthTokenExchangeResult fromEndpoint(@NonNull OAuthErrorResponseException failure) {
		return new Rejected(OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse("")), failure.getStatus());
	}

	/**
	 * Returns the outcome kind with all values redacted.
	 *
	 * @return redacted description
	 * @since 1.2.0
	 */
	@Override public final @NonNull String toString() {
		return "OAuthTokenExchangeResult{outcome=" + getClass().getSimpleName() + ", data=<redacted>}";
	}

	/**
	 * The authorization server issued an access token.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class AccessTokenIssued extends OAuthTokenExchangeResult {
		private final @NonNull TokenResponse tokens;
		private AccessTokenIssued(@NonNull TokenResponse tokens) { this.tokens = requireNonNull(tokens); }

		/**
		 * Returns the issued tokens. They belong to the subject of this one request: never hand them to another user.
		 *
		 * @return the token response
		 * @since 1.2.0
		 */
		public @NonNull TokenResponse getTokens() { return this.tokens; }
	}

	/**
	 * The authorization server issued a token of the requested type that is not an access token, such as an ID-JAG.
	 * No API accepts it in an {@code Authorization} header, whatever {@code token_type} the server reported.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class SecurityTokenIssued extends OAuthTokenExchangeResult {
		private final @NonNull SecurityToken securityToken;
		private final @Nullable Instant expiresAt;
		private final @Nullable Set<@NonNull String> grantedScopes;
		private SecurityTokenIssued(@NonNull TokenEndpointPayload payload, @NonNull SecurityTokenType type) {
			this.securityToken = SecurityToken.fromValue(type, payload.accessToken());
			this.expiresAt = payload.expiresAt();
			this.grantedScopes = payload.grantedScopes();
		}

		/**
		 * Returns the issued token, ready for {@link OAuthClient#requestJwtBearerResult} or another exchange.
		 *
		 * @return the issued token and its type
		 * @since 1.2.0
		 */
		public @NonNull SecurityToken getSecurityToken() { return this.securityToken; }

		/**
		 * Explicitly releases the secret token value, for a protocol that Revetsec does not send it with.
		 *
		 * @return the token value
		 * @since 1.2.0
		 */
		public @NonNull String getValue() { return this.securityToken.value(); }

		/**
		 * Returns when the token expires, counted from the start of the request, if the server said.
		 *
		 * @return the expiry
		 * @since 1.2.0
		 */
		public @NonNull Optional<@NonNull Instant> getExpiresAt() { return Optional.ofNullable(this.expiresAt); }

		/**
		 * Returns the granted scopes. When the response has no scope, these are the scopes that the request named, if it
		 * named any.
		 *
		 * @return the scopes when known
		 * @since 1.2.0
		 */
		public @NonNull Optional<@NonNull Set<@NonNull String>> getGrantedScopes() { return Optional.ofNullable(this.grantedScopes); }
	}

	/**
	 * The token endpoint returned a non-transient client error, or an OAuth error with HTTP 200. No response body or
	 * credential is retained.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class Rejected extends OAuthTokenExchangeResult {
		private final @NonNull OAuthEndpointError error;
		private final int status;
		private Rejected(@NonNull OAuthEndpointError error, int status) {
			this.error = requireNonNull(error);
			this.status = status;
		}

		/**
		 * Returns the fixed endpoint error; unrecognized or absent codes use the same fallback.
		 *
		 * @return fixed endpoint error
		 * @since 1.2.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }

		/**
		 * Returns the endpoint's HTTP status. It is 200 when the provider sends its errors with that status.
		 *
		 * @return endpoint status
		 * @since 1.2.0
		 */
		public @NonNull Integer getStatus() { return this.status; }
	}
}
