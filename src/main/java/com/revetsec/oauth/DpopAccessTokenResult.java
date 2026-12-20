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

import com.revetsec.jose.JoseException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * The outcome of {@link DpopAccessTokenValidator#validateResult}. Only {@link Succeeded} releases proof.
 * Applications cannot construct outcomes. Later releases may add variants, so treat an unknown one as a refusal.
 * <p>
 * Answer {@link NotPresented} with 401 and a DPoP challenge that has no error, unless the API also accepts another
 * scheme. Answer {@link Rejected} with the status and error of {@link Rejected#getError()}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public abstract sealed class DpopAccessTokenResult permits DpopAccessTokenResult.Succeeded,
		DpopAccessTokenResult.NotPresented, DpopAccessTokenResult.Rejected, DpopAccessTokenResult.RejectedEndpoint {
	DpopAccessTokenResult() { }

	static @NonNull DpopAccessTokenResult fromToken(@NonNull VerifiedAccessToken token) { return new Succeeded(requireNonNull(token)); }
	static @NonNull DpopAccessTokenResult fromAbsent() { return new NotPresented(); }
	static @NonNull DpopAccessTokenResult fromRejection(@NonNull AccessTokenValidationException rejection) {
		return new Rejected(rejection.getReason(), rejection.getJoseReason().orElse(null));
	}
	static @NonNull DpopAccessTokenResult fromEndpoint(@NonNull OAuthErrorResponseException failure) {
		return new RejectedEndpoint(OAuthEndpointError.fromWireValue(failure.getErrorCode().orElse("")), failure.getStatus());
	}

	/**
	 * Returns the outcome kind without data.
	 * @return redacted description
	 * @since 1.2.0
	 */
	@Override
	public final @NonNull String toString() {
		return "DpopAccessTokenResult{outcome=" + getClass().getSimpleName() + ", data=<redacted>}";
	}

	/**
	 * The proof and every configured access-token check passed, the token is bound to the key that signed the proof,
	 * and the proof was used for the first time.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class Succeeded extends DpopAccessTokenResult {
		private final @NonNull VerifiedAccessToken token;
		private Succeeded(@NonNull VerifiedAccessToken token) { this.token = token; }
		/**
		 * Returns fully checked proof, without the received credential. Check its scopes and your own permissions next.
		 * @return access token
		 * @since 1.2.0
		 */
		public @NonNull VerifiedAccessToken getAccessToken() { return this.token; }
	}

	/**
	 * The request has no Authorization value, or exactly one that does not use the DPoP scheme. This says nothing
	 * about that other credential and grants nothing.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class NotPresented extends DpopAccessTokenResult {
		private NotPresented() { }
	}

	/**
	 * The credential or its proof was refused; no identity, claims, credential or exception is retained.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class Rejected extends DpopAccessTokenResult {
		private final AccessTokenValidationException.@NonNull Reason reason;
		private final JoseException.@Nullable Reason joseReason;
		private Rejected(AccessTokenValidationException.@NonNull Reason reason, JoseException.@Nullable Reason joseReason) {
			this.reason = reason; this.joseReason = joseReason;
		}
		/**
		 * Returns the fixed reason for the refusal.
		 * @return reason
		 * @since 1.2.0
		 */
		public AccessTokenValidationException.@NonNull Reason getReason() { return this.reason; }
		/**
		 * Returns the fixed lower-layer JOSE reason, when applicable. It is about the proof when
		 * {@link #getError()} is {@link DpopError#INVALID_DPOP_PROOF}, and about the access token otherwise.
		 * @return reason
		 * @since 1.2.0
		 */
		public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() { return Optional.ofNullable(this.joseReason); }
		/**
		 * Returns the error and status for the response; provider and replay-cache outages never enter this branch.
		 * @return DPoP error
		 * @since 1.2.0
		 */
		public @NonNull DpopError getError() { return DpopError.fromReason(this.reason); }
	}

	/**
	 * The introspection endpoint rejected the request with a checked, nontransient client error. This establishes
	 * no credential verdict and supplies no challenge error. No identity, credential or endpoint prose is retained.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public static final class RejectedEndpoint extends DpopAccessTokenResult {
		private final @NonNull OAuthEndpointError error;
		private final int status;
		private RejectedEndpoint(@NonNull OAuthEndpointError error, int status) { this.error = error; this.status = status; }
		/**
		 * Returns the fixed endpoint error. Extension codes have the unrecognized value.
		 * @return fixed error
		 * @since 1.2.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }
		/**
		 * Returns the endpoint's HTTP status.
		 * @return HTTP status
		 * @since 1.2.0
		 */
		public @NonNull Integer getStatus() { return this.status; }
	}
}
