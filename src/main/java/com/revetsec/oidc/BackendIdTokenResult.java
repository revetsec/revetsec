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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import com.revetsec.jose.JoseException;
import org.jspecify.annotations.Nullable;
import java.util.Optional;

/**
 * Result of checking one backend identity token. Admit only an explicit success.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class BackendIdTokenResult {
	private BackendIdTokenResult() {}

	static @NonNull Succeeded verified(@NonNull BackendIdentity identity) { return new Succeeded(identity); }
	static @NonNull Rejected reject(@NonNull Reason reason) { return new Rejected(reason, null); }
	static @NonNull Rejected rejectJose(JoseException.@NonNull Reason reason) {
		return new Rejected(switch (reason) {
			case TOKEN_TOO_LARGE, TOKEN_SYNTAX, CLAIMS, HEADER -> Reason.MALFORMED;
			case ISSUER_MISMATCH -> Reason.ISSUER;
			case AUDIENCE_MISMATCH -> Reason.RECIPIENT;
			case EXPIRED, NOT_YET_VALID, ISSUED_IN_FUTURE -> Reason.TIME;
			case MISSING_CLAIM -> Reason.PROFILE;
			default -> Reason.JOSE;
		}, reason);
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "BackendIdTokenResult{<redacted>}"; }

	/** Fixed categories with no untrusted content.
	 * @since 1.3.0
	 */
	@Immutable public enum Reason {
		/** Malformed or oversized token. */ MALFORMED,
		/** JOSE validation failed. */ JOSE,
		/** Unexpected issuer. */ ISSUER,
		/** Wrong or multiple audiences. */ RECIPIENT,
		/** Unexpected authorized party. */ PRESENTER,
		/** Invalid subject. */ SUBJECT,
		/** Invalid validity interval. */ TIME,
		/** Invalid or mismatched nonce. */ NONCE,
		/** A required claim is missing or the profile was violated. */ PROFILE,
		/** Required hosted domain did not match. */ DOMAIN
	}

	/** A verified identity for this attempt.
	 * @since 1.3.0
	 */
	@Immutable public static final class Succeeded extends BackendIdTokenResult {
		private final @NonNull BackendIdentity identity;
		private Succeeded(@NonNull BackendIdentity identity) { this.identity = identity; }

		/** Returns the verified identity.
		 * @return the verified identity
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull BackendIdentity getIdentity() { return this.identity; }
	}

	/** A denied token, without claims or submitted data.
	 * @since 1.3.0
	 */
	@Immutable public static final class Rejected extends BackendIdTokenResult {
		private final @NonNull Reason reason;
		private final JoseException.@Nullable Reason jose;
		private Rejected(@NonNull Reason reason, JoseException.@Nullable Reason jose) {
			this.reason = reason;
			this.jose = jose;
		}

		/** Returns the rejection category.
		 * @return the rejection category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }

		/** Returns the JOSE reason when verification failed there.
		 * @return the JOSE reason when verification failed there
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<JoseException.@NonNull Reason> getJoseReason() { return Optional.ofNullable(this.jose); }
	}
}
