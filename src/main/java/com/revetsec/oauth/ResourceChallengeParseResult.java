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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import java.util.List;

/**
 * Outcome of reading the ordered challenges. Reject unknown future variants.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class ResourceChallengeParseResult {
	private ResourceChallengeParseResult() {}

	static @NonNull Succeeded fromValue(@NonNull List<@NonNull ResourceChallenge> value) { return new Succeeded(value); }
	static @NonNull Rejected fromRejection(@NonNull Reason reason) { return new Rejected(reason); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "ResourceChallengeParseResult{<redacted>}"; }

	/** Fixed categories with no untrusted content.
	 * @since 1.3.0
	 */
	@Immutable public enum Reason {
		/** Malformed authentication fields. */ CHALLENGE_MALFORMED,
		/** Input exceeds a parsing limit. */ LIMIT_EXCEEDED
	}

	/** Parsed, unauthenticated information. Apply local trust policy before use.
	 * @since 1.3.0
	 */
	@Immutable public static final class Succeeded extends ResourceChallengeParseResult {
		private final @NonNull List<@NonNull ResourceChallenge> value;
		private Succeeded(@NonNull List<@NonNull ResourceChallenge> value) { this.value = List.copyOf(value); }

		/** Returns the ordered challenges.
		 * @return the ordered challenges
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull List<@NonNull ResourceChallenge> getChallenges() { return List.copyOf(this.value); }
	}

	/** No partial result is available.
	 * @since 1.3.0
	 */
	@Immutable public static final class Rejected extends ResourceChallengeParseResult {
		private final @NonNull Reason reason;
		private Rejected(@NonNull Reason reason) { this.reason = reason; }

		/** Returns the rejection category.
		 * @return the rejection category
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }
	}
}
