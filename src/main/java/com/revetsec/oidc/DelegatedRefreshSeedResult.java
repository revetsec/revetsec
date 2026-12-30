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

/** Outcome of preparing an insert. Only a separate, confirmed application transaction can admit the session.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class DelegatedRefreshSeedResult {
	private DelegatedRefreshSeedResult() {}

	/** Fixed categories with no untrusted content.
	 * @since 1.3.0
	 */
	@Immutable public enum Reason {
		/** Wrong kind of grant or client. */ WRONG_PROFILE,
		/** No refresh credential. */ MISSING_REFRESH_TOKEN,
		/** Grant does not meet the fixed policy. */ INELIGIBLE,
		/** Unable to protect a complete record. */ STORAGE
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DelegatedRefreshSeedResult{<redacted>}"; }

	static @NonNull Prepared fromPrepared(DelegatedRefreshStore.@NonNull Change change) { return new Prepared(change); }

	/** A conditional insert with no provider or store effects.
	 * @since 1.3.0
	 */
	@Immutable public static final class Prepared extends DelegatedRefreshSeedResult {
		private final DelegatedRefreshStore.@NonNull Change change;

		private Prepared(DelegatedRefreshStore.@NonNull Change change) {
			this.change = change;
		}

		/** Returns the initial conditional change.
		 * @return the initial conditional change
		 * @since 1.3.0
		 */
		@CheckReturnValue public DelegatedRefreshStore.@NonNull Change getChange() { return this.change; }
	}

	static @NonNull Rejected fromRejected(@NonNull Reason reason) { return new Rejected(reason); }

	/** No change may be installed.
	 * @since 1.3.0
	 */
	@Immutable public static final class Rejected extends DelegatedRefreshSeedResult {
		private final @NonNull Reason reason;

		private Rejected(@NonNull Reason reason) {
			this.reason = reason;
		}

		/** Returns the fixed outcome category.
		 * @return the fixed outcome category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }
	}
}
