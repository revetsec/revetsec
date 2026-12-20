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

package com.revetsec.oauth.server;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import com.revetsec.jose.JoseException;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.BearerError;

/**
 * The outcome of checking an access token that a client got for itself, without a user. Only the library creates it.
 * A success names the client and no user, and it is not a {@link com.revetsec.oauth.VerifiedAccessToken}, so code that
 * needs a user cannot accept a machine by mistake. Failures of the store, the client repository or the signing keys are
 * exceptions, never a rejection: answer them with HTTP 503, because a 401 tells the client that its token is bad.
 * Later releases can add outcomes, so reject in the default branch of a switch.
 * @since 1.2.0
 */
@Immutable
public abstract sealed class OAuthIssuerClientAccessTokenResult
	permits OAuthIssuerClientAccessTokenResult.Succeeded, OAuthIssuerClientAccessTokenResult.Rejected {
	OAuthIssuerClientAccessTokenResult() {}
	/** Only for claims that were verified and confirmed against the stored record. */
	static @NonNull OAuthIssuerClientAccessTokenResult fromSucceeded(@NonNull JsonObject claims) { return new Succeeded(claims); }
	static @NonNull OAuthIssuerClientAccessTokenResult fromRejection(OAuthServerException.@NonNull Reason reason,
		JoseException.@Nullable Reason joseReason) {
		requireNonNull(reason).requireKind(OAuthServerException.Kind.VALIDATION);
		return new Rejected(reason,joseReason);
	}
	/** Returns a fixed redacted description.
	 * @return fixed redacted description
	 * @since 1.2.0
	 */
	@Override public final @NonNull String toString() { return "OAuthIssuerClientAccessTokenResult{<redacted>}"; }
	/** The token is genuine and current, and its client may still use it.
	 * @since 1.2.0
	 */
	@Immutable public static final class Succeeded extends OAuthIssuerClientAccessTokenResult {
		private final @NonNull String clientId;
		private final @NonNull String resource;
		private final @NonNull Set<@NonNull String> scopes;
		private final @NonNull Instant issuedAt;
		private final @NonNull Instant expiresAt;
		private Succeeded(@NonNull JsonObject claims) {
			this.clientId=text(claims,"client_id");this.resource=text(claims,"aud");this.scopes=Set.of(text(claims,"scope").split(" ",-1));
			this.issuedAt=time(claims,"iat");this.expiresAt=time(claims,"exp");
		}
		private static @NonNull String text(@NonNull JsonObject claims, @NonNull String name) {
			return OAuthStoreFormat.stringMember(claims,name).orElseThrow(OAuthStoreFormat::invalid);
		}
		private static @NonNull Instant time(@NonNull JsonObject claims, @NonNull String name) {
			return Instant.ofEpochSecond(OAuthStoreFormat.longMember(claims,name).orElseThrow(OAuthStoreFormat::invalid));
		}
		/** Returns the client that authenticated and got this token. Take the tenant from this ID and from nothing else in
		 * the request; a tenant in the URL or in the body is only something to compare with it.
		 * @return the exact client identifier
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull String getClientId() { return this.clientId; }
		/** Returns the resource that the token is for, as you configured it.
		 * @return the exact resource identifier
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull String getResource() { return this.resource; }
		/** Returns the scopes of the token. Each is still permitted by the registration and by the issuer.
		 * @return the scopes, never empty
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Set<@NonNull String> getScopes() { return this.scopes; }
		/** Returns when the token was issued, in whole seconds.
		 * @return the issue time
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Instant getIssuedAt() { return this.issuedAt; }
		/** Returns when the token expires, in whole seconds.
		 * @return the expiry
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Instant getExpiresAt() { return this.expiresAt; }
	}
	/** The token must not be accepted. This carries no part of the token.
	 * @since 1.2.0
	 */
	@Immutable public static final class Rejected extends OAuthIssuerClientAccessTokenResult {
		private final OAuthServerException.@NonNull Reason reason;
		private final JoseException.@Nullable Reason joseReason;
		private Rejected(OAuthServerException.@NonNull Reason reason, JoseException.@Nullable Reason joseReason) {
			this.reason=reason; this.joseReason=joseReason;
		}
		/** Returns the fixed reason. {@link OAuthServerException.Reason#TOKEN_REVOKED} covers every token that is not or no
		 * longer valid: forged, expired, revoked, issued to a user or for another resource, or withdrawn by a change of
		 * the client's registration.
		 * @return fixed reason
		 * @since 1.2.0
		 */
		@CheckReturnValue public OAuthServerException.@NonNull Reason getReason() { return this.reason; }
		/** Returns the fixed JOSE reason if the signature or a registered claim was refused. Keep it in server logs.
		 * @return optional fixed JOSE reason
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() { return Optional.ofNullable(this.joseReason); }
		/** Returns the error for the {@code WWW-Authenticate} header of the HTTP response.
		 * @return safe bearer error
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull BearerError getBearerError() {
			return this.reason==OAuthServerException.Reason.MALFORMED_REQUEST ? BearerError.INVALID_REQUEST : BearerError.INVALID_TOKEN;
		}
	}
}
