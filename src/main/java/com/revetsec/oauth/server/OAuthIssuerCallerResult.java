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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.jose.JoseException;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.BearerError;
import com.revetsec.oauth.DpopError;
import com.revetsec.oauth.VerifiedAccessToken;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/**
 * The result of an online issuer check for a resource that may serve users and machines.
 * Authorize the returned kind separately, including scope and tenant checks. Reject unknown
 * variants. Store, registration and signing key outages remain exceptions.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class OAuthIssuerCallerResult {
	private OAuthIssuerCallerResult() {}

	static @NonNull OAuthIssuerCallerResult fromUserResult(@NonNull OAuthIssuerAccessTokenResult result) {
		if (result instanceof OAuthIssuerAccessTokenResult.Succeeded user) return new User(user);
		var denied = (OAuthIssuerAccessTokenResult.Rejected) result;
		return new BearerRejected(denied.getReason(), denied.getAccessTokenReason().orElse(null), denied.getJoseReason().orElse(null));
	}

	static @NonNull OAuthIssuerCallerResult fromClientResult(@NonNull OAuthIssuerClientAccessTokenResult result) {
		if (result instanceof OAuthIssuerClientAccessTokenResult.Succeeded client) return new Client(client);
		var denied = (OAuthIssuerClientAccessTokenResult.Rejected) result;
		return new BearerRejected(denied.getReason(), null, denied.getJoseReason().orElse(null));
	}

	static @NonNull NotPresented absent() { return new NotPresented(); }

	static @NonNull DpopRejected proofRejection(OAuthServerException.@NonNull Reason reason) {
		DpopError error = switch (reason) {
			case MALFORMED_REQUEST -> DpopError.INVALID_REQUEST;
			case INVALID_DPOP_PROOF -> DpopError.INVALID_DPOP_PROOF;
			default -> DpopError.INVALID_TOKEN;
		};
		return new DpopRejected(reason, null, null, error);
	}

	static @NonNull OAuthIssuerCallerResult proofResult(@NonNull OAuthIssuerCallerResult result) {
		if (!(result instanceof Rejected rejected)) return result;
		return new DpopRejected(rejected.getReason(), rejected.getAccessTokenReason().orElse(null),
				rejected.getJoseReason().orElse(null), DpopError.INVALID_TOKEN);
	}

	static @NonNull BearerRejected fromRejection(OAuthServerException.@NonNull Reason reason) {
		return new BearerRejected(reason, null, null);
	}

	/** Returns a description without credentials or identifiers.
	 * @return fixed description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "OAuthIssuerCallerResult{<redacted>}"; }

	/** An active grant for a user.
	 * @since 1.3.0
	 */
	@Immutable public static final class User extends OAuthIssuerCallerResult {
		private final OAuthIssuerAccessTokenResult.@NonNull Succeeded checked;
		private User(OAuthIssuerAccessTokenResult.@NonNull Succeeded checked) { this.checked = checked; }

		/** Returns the proof checked against the grant, issuer and subject.
		 * @return verified access token
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull VerifiedAccessToken getAccessToken() { return this.checked.getAccessToken(); }

		/** Releases a sensitive issuer-local management handle. Never log it.
		 * @return grant handle scoped to this issuer
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull String getGrantValue() { return this.checked.getGrantValue(); }
	}

	/** A registered client acting on its own behalf.
	 * @since 1.3.0
	 */
	@Immutable public static final class Client extends OAuthIssuerCallerResult {
		private final OAuthIssuerClientAccessTokenResult.@NonNull Succeeded checked;
		private Client(OAuthIssuerClientAccessTokenResult.@NonNull Succeeded checked) { this.checked = checked; }

		/** Returns the checked client identifier.
		 * @return checked client identifier
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull String getClientId() { return this.checked.getClientId(); }

		/** Returns the exact audience.
		 * @return exact audience
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull String getResource() { return this.checked.getResource(); }

		/** Returns the immutable granted scopes.
		 * @return immutable granted scopes
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Set<@NonNull String> getScopes() { return this.checked.getScopes(); }

		/** Returns the issuance time.
		 * @return issuance time
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Instant getIssuedAt() { return this.checked.getIssuedAt(); }

		/** Returns the expiry time.
		 * @return expiry time
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Instant getExpiresAt() { return this.checked.getExpiresAt(); }

	}

	/** No credential or proof was presented. Challenge without an error.
	 * @since 1.3.0
	 */
	@Immutable public static final class NotPresented extends OAuthIssuerCallerResult {
		private NotPresented() {}
	}

	/** Fixed diagnostics for a refused presentation. Only the specific leaf exposes a challenge error.
	 * @since 1.3.0
	 */
	@Immutable public abstract static sealed class Rejected extends OAuthIssuerCallerResult {
		private final OAuthServerException.@NonNull Reason reason;
		private final AccessTokenValidationException.@Nullable Reason access;
		private final JoseException.@Nullable Reason jose;

		private Rejected(OAuthServerException.@NonNull Reason reason, AccessTokenValidationException.@Nullable Reason access,
				JoseException.@Nullable Reason jose) {
			reason.requireKind(OAuthServerException.Kind.VALIDATION);
			this.reason = reason;
			this.access = access;
			this.jose = jose;
		}

		/** Returns the issuer's fixed diagnostic.
		 * @return rejection reason
		 * @since 1.3.0
		 */
		@CheckReturnValue public OAuthServerException.@NonNull Reason getReason() { return this.reason; }

		/** Returns the access token diagnostic when available.
		 * @return optional access token reason
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<AccessTokenValidationException.@NonNull Reason> getAccessTokenReason() {
			return Optional.ofNullable(this.access);
		}

		/** Returns the JOSE diagnostic when available.
		 * @return optional JOSE reason
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() {
			return Optional.ofNullable(this.jose);
		}
	}

	/** A refused bearer credential.
	 * @since 1.3.0
	 */
	@Immutable public static final class BearerRejected extends Rejected {
		private BearerRejected(OAuthServerException.@NonNull Reason reason, AccessTokenValidationException.@Nullable Reason access,
				JoseException.@Nullable Reason jose) { super(reason, access, jose); }

		/** Returns the safe error for a Bearer challenge.
		 * @return challenge error
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull BearerError getBearerError() {
			return getReason() == OAuthServerException.Reason.MALFORMED_REQUEST ? BearerError.INVALID_REQUEST : BearerError.INVALID_TOKEN;
		}
	}

	/** A refused DPoP presentation.
	 * @since 1.3.0
	 */
	@Immutable public static final class DpopRejected extends Rejected {
		private final @NonNull DpopError error;

		private DpopRejected(OAuthServerException.@NonNull Reason reason, AccessTokenValidationException.@Nullable Reason access,
				JoseException.@Nullable Reason jose, @NonNull DpopError error) {
			super(reason, access, jose);
			this.error = requireNonNull(error);
		}

		/** Returns the safe error for a DPoP challenge.
		 * @return challenge error
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull DpopError getDpopError() { return this.error; }
	}
}
