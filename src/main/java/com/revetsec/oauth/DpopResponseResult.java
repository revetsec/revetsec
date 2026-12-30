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
 * The proof handling decision for one HTTP response. Always retain the original HTTP outcome.
 * Only the application knows whether repeating the operation is safe.
 * @since 1.3.0
 */
@Immutable
public abstract sealed class DpopResponseResult {
	private DpopResponseResult() {}

	static @NonNull NoRetry done(boolean refusal) { return new NoRetry(refusal); }
	static @NonNull RetryPrepared retry(@NonNull DpopSignedRequest request) { return new RetryPrepared(request); }
	static @NonNull Rejected reject(@NonNull Reason reason) { return new Rejected(reason); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "DpopResponseResult{<redacted>}"; }

	/** Fixed categories with no untrusted content.
	 * @since 1.3.0
	 */
	@Immutable public enum Reason {
		/** Ambiguous or malformed proof response. */ MALFORMED_RESPONSE,
		/** The credential expired before the second proof could be prepared. */ TOKEN_EXPIRED,
		/** Another caller has already taken responsibility for the response. */ ALREADY_PROCESSED
	}

	/** No further request was prepared.
	 * @since 1.3.0
	 */
	@Immutable public static final class NoRetry extends DpopResponseResult {
		private final boolean nonceRefusal;
		private NoRetry(boolean nonceRefusal) { this.nonceRefusal = nonceRefusal; }
		boolean nonceRefusal() { return this.nonceRefusal; }
	}

	/** A fresh proof for the same request, available for one optional repeat.
	 * @since 1.3.0
	 */
	@Immutable public static final class RetryPrepared extends DpopResponseResult {
		private final @NonNull DpopSignedRequest request;
		private RetryPrepared(@NonNull DpopSignedRequest request) { this.request = request; }

		/** Returns the request with a fresh proof.
		 * @return the request with a fresh proof
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull DpopSignedRequest getRequest() { return this.request; }
	}

	/** Proof processing was refused. This decision says nothing about the business operation.
	 * @since 1.3.0
	 */
	@Immutable public static final class Rejected extends DpopResponseResult {
		private final @NonNull Reason reason;
		private Rejected(@NonNull Reason reason) { this.reason = reason; }

		/** Returns the proof processing failure.
		 * @return the proof processing failure
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Reason getReason() { return this.reason; }
	}
}
