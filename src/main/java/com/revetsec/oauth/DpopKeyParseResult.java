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

/**
 * Outcome of opening a sealed grant key. Accept only explicit success.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class DpopKeyParseResult {
	private DpopKeyParseResult() {}
	static @NonNull Succeeded opened(@NonNull DpopKey key) { return new Succeeded(key); }
	static @NonNull Rejected invalid() { return new Rejected(); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DpopKeyParseResult{<redacted>}"; }

	/** The key opened under the expected context.
	 * @since 1.3.0
	 */
	@Immutable public static final class Succeeded extends DpopKeyParseResult {
		private final @NonNull DpopKey key;
		private Succeeded(@NonNull DpopKey key) { this.key = key; }

		/** Returns the restored key.
		 * @return the restored key
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull DpopKey getKey() { return this.key; }
	}

	/** No usable key. Never substitute another key for this grant.
	 * @since 1.3.0
	 */
	@Immutable public static final class Rejected extends DpopKeyParseResult {
		private Rejected() {}

		/** Returns the fixed rejection reason.
		 * @return the fixed rejection reason
		 * @since 1.3.0
		 */
		@CheckReturnValue public OAuthException.@NonNull Reason getReason() { return OAuthException.Reason.DPOP_KEY_INVALID; }
	}
}
