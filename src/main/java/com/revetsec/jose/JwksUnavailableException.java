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

package com.revetsec.jose;

import com.revetsec.ErrorCategory;
import com.revetsec.RevetsecException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.io.IOException;

import static java.util.Objects.requireNonNull;

/**
 * Thrown when a {@link RemoteJwksSource} has no usable JSON Web Key Set for a call: the fetch failed, a
 * recent failure is still suppressing fetches, the limit of two requests per cooldown held the call back, or the
 * call's deadline ended while it waited for another caller's fetch. A warm-up also throws it when the key set holds no
 * key that its caller can use.
 * <p>
 * {@link #getReason()} says what went wrong. Each reason has a fixed category and message. A {@code NETWORK_FAILURE} or
 * {@code ATTEMPT_LIMIT} is transient, and so is an {@code ENDPOINT_ERROR} for HTTP 429 and 5xx; nothing else is. While a
 * recent failure suppresses fetches, each call gets that failure's reason again.
 * <p>
 * The message never contains the URI, a header or the response body. Only the caller
 * whose request ended in an I/O error keeps the JDK's {@link IOException} as the cause; every other instance has
 * none. Revetsec never wraps this exception: a validator that needed the key set throws it unchanged.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@NotThreadSafe
public final class JwksUnavailableException extends RevetsecException {
	/**
	 * The serialized form's version.
	 */
	private static final long serialVersionUID = 1L;

	/**
	 * Why no key set was available.
	 */
	private final @NonNull Reason reason;

	private JwksUnavailableException(@NonNull Reason reason,
																	 @NonNull Boolean transientFailure,
																	 @Nullable IOException cause) {
		// RevetsecException checks the transience and the cause against the category.
		super(reason.category, transientFailure, reason.message, cause);
		this.reason = reason;
	}

	/**
	 * Returns a new instance. Only Revetsec calls this.
	 *
	 * @param reason           why no key set was available
	 * @param transientFailure whether retrying later may succeed; only a {@link ErrorCategory#TRANSPORT} or
	 *                         {@link ErrorCategory#REMOTE_ERROR} reason may be transient
	 * @param cause            the JDK's I/O error, for the caller whose own request failed with it, or {@code null}
	 * @return a new instance
	 * @throws IllegalArgumentException if a reason that is never transient is marked transient, or a cause is given for a
	 *                                  category other than {@code TRANSPORT}
	 */
	@NonNull
	static JwksUnavailableException fromReason(@NonNull Reason reason,
																						 @NonNull Boolean transientFailure,
																						 @Nullable IOException cause) {
		return new JwksUnavailableException(requireNonNull(reason), requireNonNull(transientFailure), cause);
	}

	/**
	 * Returns why no key set was available.
	 *
	 * @return the reason
	 * @since 1.2.0
	 */
	@NonNull
	public Reason getReason() {
		return this.reason;
	}

	/**
	 * Why a {@link RemoteJwksSource} had no usable key set.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	public enum Reason {
		/**
		 * The exchange timed out or failed with an I/O error, or the call's deadline ended while it waited.
		 */
		NETWORK_FAILURE(ErrorCategory.TRANSPORT, "The JSON Web Key Set could not be fetched."),
		/**
		 * The calling thread was interrupted. Its interrupt flag is set again.
		 */
		INTERRUPTED(ErrorCategory.TRANSPORT, "The JSON Web Key Set request was interrupted."),
		/**
		 * The limit of two requests per cooldown held the call back, and no request was sent.
		 * {@link JoseObserver#didSuppressJwksFetch(java.net.URI, java.time.Duration)} reports it.
		 */
		ATTEMPT_LIMIT(ErrorCategory.TRANSPORT, "The JSON Web Key Set request is temporarily held back."),
		/**
		 * The server answered with an error status, or with a redirect, which is never followed.
		 */
		ENDPOINT_ERROR(ErrorCategory.REMOTE_ERROR, "The JSON Web Key Set endpoint answered with an error."),
		/**
		 * The response is larger than {@link RemoteJwksSource.Builder#maximumResponseBytes(Integer)} allows.
		 */
		RESPONSE_TOO_LARGE(ErrorCategory.MALFORMED_INPUT,
				"The JSON Web Key Set response is larger than RemoteJwksSource.Builder.maximumResponseBytes allows."),
		/**
		 * The key set lists more keys, usable or not, than {@link RemoteJwksSource.Builder#maximumKeys(Integer)} allows.
		 */
		TOO_MANY_KEYS(ErrorCategory.MALFORMED_INPUT,
				"The JSON Web Key Set has more keys than RemoteJwksSource.Builder.maximumKeys allows."),
		/**
		 * The response does not have exactly one {@code Content-Type}, or has one that a key set is not served with.
		 */
		UNEXPECTED_CONTENT_TYPE(ErrorCategory.MALFORMED_INPUT,
				"The JSON Web Key Set response has an unexpected content type."),
		/**
		 * The response's HTTP framing is ambiguous, or its body has a content encoding.
		 */
		RESPONSE_MALFORMED(ErrorCategory.MALFORMED_INPUT, "The JSON Web Key Set response is malformed."),
		/**
		 * The response body is not strict JSON, or is not a JSON Web Key Set.
		 */
		NOT_A_KEY_SET(ErrorCategory.MALFORMED_INPUT, "The response is not a JSON Web Key Set."),
		/**
		 * A warm-up found no key in the key set that can verify an algorithm its caller allows. Only a warm-up reports it;
		 * the validation of a token rejects that token instead.
		 */
		NO_USABLE_KEY(ErrorCategory.CONFIGURATION, "The JSON Web Key Set has no key for an allowed algorithm."),
		/**
		 * The fetch cannot run in this configuration or runtime, such as a default HTTP client that could not be created.
		 */
		HTTP_CLIENT_UNAVAILABLE(ErrorCategory.CONFIGURATION,
				"The JSON Web Key Set cannot be fetched in this configuration.");

		private final @NonNull ErrorCategory category;
		private final @NonNull String message;

		Reason(@NonNull ErrorCategory category,
					 @NonNull String message) {
			this.category = category;
			this.message = message;
		}
	}
}
