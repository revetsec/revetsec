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

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;
import static java.util.Objects.requireNonNull;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.jose.JoseException;
import org.jspecify.annotations.Nullable;
import java.util.Optional;

/**
 * The result of an OIDC token refresh.
 * A refused check and a non-transient endpoint client error return fixed rejections. A check that could not be finished
 * after the provider answered returns {@link Unverified}. Failures without an accepted token response remain exceptions:
 * transport, metadata, unavailable keys or an unusable client secret before the request, malformed responses and
 * transient endpoint failures.
 * <p>
 * Many providers accept a refresh token once and return its replacement. {@link Rejected} and {@link Unverified}
 * therefore both give access to the refresh token that is now current, but for opposite uses: revoke the one from
 * {@link Rejected}, and store the one from {@link Unverified}.
 * Applications receive outcomes from the operation and cannot construct them. A later release may add variants;
 * consuming switches should include a rejecting default branch.
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public abstract sealed class OidcRefreshResult permits OidcRefreshResult.Succeeded, OidcRefreshResult.Rejected, OidcRefreshResult.Unverified,
		OidcRefreshResult.RejectedEndpoint {
	OidcRefreshResult() { }
	static @NonNull OidcRefreshResult fromRefresh(@NonNull OidcRefresh value) { return new Succeeded(requireNonNull(value)); }
	static @NonNull OidcRefreshResult fromRejection(@NonNull OidcValidationException failure, @Nullable RefreshToken latest) {
		return new Rejected(failure.getReason(), failure.getJoseReason().orElse(null), latest);
	}
	static @NonNull OidcRefreshResult fromUnverified(@NonNull RefreshToken latest, @NonNull UnverifiedReason reason) {
		return new Unverified(latest, reason);
	}
	static @NonNull OidcRefreshResult fromEndpoint(@NonNull OAuthErrorResponseException failure) {
		return new RejectedEndpoint(OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse("")), failure.getStatus());
	}
	/**
	 * Returns the outcome kind with all values redacted.
	 * @return redacted description
	 * @since 1.0.0
	 */
	@Override
	public final @NonNull String toString() {
		return "OidcRefreshResult{outcome=" + getClass().getSimpleName() + ", data=<redacted>}";
	}
	/**
	 * The refresh completed and any returned ID token passed continuity checks.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Succeeded extends OidcRefreshResult {
		private final @NonNull OidcRefresh value;
		private Succeeded(@NonNull OidcRefresh value) { this.value = requireNonNull(value); }
		/**
		 * Returns the value released after all operation checks passed.
		 * @return checked value
		 * @since 1.0.0
		 */
		public @NonNull OidcRefresh getRefresh() { return this.value; }
	}
	/**
	 * A local OIDC check refused the operation: the saved session belongs to another issuer or client, or the provider's
	 * response does not continue that session. End the session and ask the user to sign in again. No access token, ID
	 * token or claim is released.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class Rejected extends OidcRefreshResult {
		private final OidcValidationException.@NonNull Reason reason;
		private final JoseException.@Nullable Reason joseReason;
		private final @Nullable RefreshToken refreshTokenToRevoke;
		private Rejected(OidcValidationException.@NonNull Reason reason, JoseException.@Nullable Reason joseReason,
				@Nullable RefreshToken refreshTokenToRevoke) {
			this.reason = requireNonNull(reason); this.joseReason = joseReason; this.refreshTokenToRevoke = refreshTokenToRevoke;
		}
		/**
		 * Returns the fixed OIDC rejection reason.
		 * @return rejection reason
		 * @since 1.0.0
		 */
		public OidcValidationException.@NonNull Reason getReason() { return this.reason; }
		/**
		 * Returns the fixed lower-layer reason when JOSE rejected the input.
		 * @return optional JOSE reason
		 * @since 1.0.0
		 */
		public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() {
			return Optional.ofNullable(this.joseReason);
		}
		/**
		 * Returns the refresh token with which the refused grant can still be revoked: the replacement that the provider
		 * returned, or the token that was sent when it returned none. Pass its value to
		 * {@link com.revetsec.oauth.OAuthClient#revokeResult(String, com.revetsec.oauth.TokenTypeHint)} of a client with
		 * the same registration.
		 * <p>
		 * Do not store this token for the session or refresh with it. The refused response may belong to another user, and a
		 * later refresh that returns no ID token would not show that.
		 * @return the token to revoke, or empty if no request was sent because the saved session belongs to another issuer
		 * or client
		 * @since 1.2.0
		 */
		public @NonNull Optional<@NonNull RefreshToken> getRefreshTokenToRevoke() {
			return Optional.ofNullable(this.refreshTokenToRevoke);
		}
	}
	/**
	 * The provider returned tokens, but the client could not finish checking the ID token. Either the provider's keys,
	 * the tenant decision or the clock was not available, or the time limit or an interruption ended the check. Nothing was
	 * refused and nothing was confirmed, so no access token, ID token or claim is released.
	 * <p>
	 * Save {@link #getRefreshToken()} in place of the token that was sent, which the provider may no longer accept. Do not
	 * treat the session as refreshed. Refresh again later, with the same session reference; an ID token returned then is
	 * checked as usual. A later response without an ID token succeeds, but says nothing about the one that could not be
	 * checked. If the outcome repeats, end the session and revoke the token.
	 * <p>
	 * An unknown signing key has this outcome too. The provider may have published the key a moment ago, and the key source
	 * limits how often it asks for keys that it does not have.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class Unverified extends OidcRefreshResult {
		private final @NonNull RefreshToken refreshToken;
		private final @NonNull UnverifiedReason reason;
		private Unverified(@NonNull RefreshToken refreshToken, @NonNull UnverifiedReason reason) {
			this.refreshToken = requireNonNull(refreshToken); this.reason = requireNonNull(reason);
		}
		/**
		 * Returns the refresh token to store and to use next: the replacement that the provider returned, or the token
		 * that was sent when it returned none.
		 * @return refresh credential to retain securely
		 * @since 1.2.0
		 */
		public @NonNull RefreshToken getRefreshToken() { return this.refreshToken; }
		/**
		 * Returns what stopped the check. The observer receives the details of a failed key-set request, as for any other.
		 * @return the reason
		 * @since 1.2.0
		 */
		public @NonNull UnverifiedReason getReason() { return this.reason; }
	}
	/**
	 * What kept the client from finishing the check of a refreshed ID token. A later release may add constants.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public enum UnverifiedReason {
		/** There was no key to check the signature with: the key set could not be loaded, or it lacks the key that the ID
		 * token names. */ SIGNING_KEY_UNAVAILABLE,
		/** The issuer policy could not decide, for example because the application's tenant predicate threw. */ ISSUER_POLICY_UNAVAILABLE,
		/** The time limit, an interruption or another local failure ended the check. After an interruption, the thread's
		 * interrupt status is still set. */ CHECK_INCOMPLETE
	}
	/**
	 * The token endpoint returned a non-transient client error, or an OAuth error with HTTP 200. No response body or
	 * credential is retained.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@Immutable
	public static final class RejectedEndpoint extends OidcRefreshResult {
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
