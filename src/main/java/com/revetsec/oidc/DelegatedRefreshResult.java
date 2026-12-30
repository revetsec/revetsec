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
import com.revetsec.oauth.AccessToken;
import java.time.Duration;
import java.util.Optional;

/** Outcome of an authorized acquisition or recovery. Only Ready can supply access.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class DelegatedRefreshResult {
	private DelegatedRefreshResult() {}

	/** Fixed categories with no untrusted content.
	 * @since 1.3.0
	 */
	@Immutable public enum Reason {
		/** Required data is missing, malformed, expired or too large. */ INVALID_STORAGE,
		/** The observed generation is ahead of storage. */ GENERATION_MISMATCH,
		/** The grant or request policy changed. */ POLICY_MISMATCH,
		/** The family or account is closed. */ CLOSED,
		/** There is no such family. */ MISSING,
		/** The provider refused renewal. */ REFUSED,
		/** The provider refused the grant. */ INVALID_GRANT,
		/** A checked response cannot supply usable access. */ INVALID_RESPONSE,
		/** The provider response could not be verified. */ VERIFICATION,
		/** The provider or store effect is unknown. */ UNCERTAIN,
		/** The expected revision or ownership changed. */ CONFLICT,
		/** Required infrastructure is unavailable. */ UNAVAILABLE,
		/** The operation budget was exhausted. */ BUDGET,
		/** The single recovery attempt was exhausted. */ RECOVERY_LIMIT
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DelegatedRefreshResult{<redacted>}"; }

	static @NonNull Ready fromReady(@NonNull Long generation, @NonNull AccessToken accessToken) { return new Ready(generation, accessToken); }

	/** A current, committed access credential. Recheck application authorization before use.
	 * @since 1.3.0
	 */
	@Immutable public static final class Ready extends DelegatedRefreshResult {
		private final @NonNull Long generation;
		private final @NonNull AccessToken accessToken;

		private Ready(@NonNull Long generation, @NonNull AccessToken accessToken) {
			this.generation = generation;
			this.accessToken = accessToken;
		}

		/** Returns the committed generation.
		 * @return the committed generation
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Long getGeneration() { return this.generation; }

		/** Returns the access credential.
		 * @return the access credential
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull AccessToken getAccessToken() { return this.accessToken; }
	}

	static @NonNull InProgress fromInProgress(@NonNull Duration retryAfter) { return new InProgress(retryAfter); }

	/** Another attempt owns the family. Observe again without repeating its request.
	 * @since 1.3.0
	 */
	@Immutable public static final class InProgress extends DelegatedRefreshResult {
		private final @NonNull Duration retryAfter;

		private InProgress(@NonNull Duration retryAfter) {
			this.retryAfter = retryAfter;
		}

		/** Returns the positive delay before another observation.
		 * @return the positive delay before another observation
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Duration getRetryAfter() { return this.retryAfter; }
	}

	static @NonNull RecoveryRequired fromRecoveryRequired(@NonNull Reason reason, @NonNull Optional<@NonNull Long> resumableRevision) { return new RecoveryRequired(reason, resumableRevision); }

	/** Withhold access. Only a present revision can be considered for a separately authorized recovery.
	 * @since 1.3.0
	 */
	@Immutable public static final class RecoveryRequired extends DelegatedRefreshResult {
		private final @NonNull Reason reason;
		private final @NonNull Optional<@NonNull Long> resumableRevision;

		private RecoveryRequired(@NonNull Reason reason, @NonNull Optional<@NonNull Long> resumableRevision) {
			this.reason = reason;
			this.resumableRevision = resumableRevision;
		}

		/** Returns the fixed outcome category.
		 * @return the fixed outcome category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }

		/** Returns the exact eligible recovery revision, if any.
		 * @return the exact eligible recovery revision, if any
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<@NonNull Long> getResumableRevision() { return this.resumableRevision; }
	}

	static @NonNull ReauthenticationRequired fromReauthenticationRequired(@NonNull Reason reason) { return new ReauthenticationRequired(reason); }

	/** Require a fresh login with a new family ID if the account is active.
	 * @since 1.3.0
	 */
	@Immutable public static final class ReauthenticationRequired extends DelegatedRefreshResult {
		private final @NonNull Reason reason;

		private ReauthenticationRequired(@NonNull Reason reason) {
			this.reason = reason;
		}

		/** Returns the fixed outcome category.
		 * @return the fixed outcome category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }
	}

	static @NonNull Unavailable fromUnavailable(@NonNull Reason reason) { return new Unavailable(reason); }

	/** Unable to proceed before a possible submission.
	 * @since 1.3.0
	 */
	@Immutable public static final class Unavailable extends DelegatedRefreshResult {
		private final @NonNull Reason reason;

		private Unavailable(@NonNull Reason reason) {
			this.reason = reason;
		}

		/** Returns the fixed outcome category.
		 * @return the fixed outcome category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }
	}
}
