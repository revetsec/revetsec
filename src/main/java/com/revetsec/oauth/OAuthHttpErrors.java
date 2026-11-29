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

import org.jspecify.annotations.NonNull;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.RetryAfter;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.Supplier;

/** Maps checked HTTP failures to safe OAuth exceptions. */
@ThreadSafe
final class OAuthHttpErrors {
	private OAuthHttpErrors() { }

	/** Keep the received status when its optional HTTP-date retry hint cannot be timed. */
	static @NonNull Optional<@NonNull Duration> retryAfter(@NonNull RawResponse response,
			@NonNull Supplier<@NonNull Instant> dateReference) {
		try {
			return RetryAfter.parseWithClock(response.headers(), dateReference);
		} catch (OAuthConfigurationException failure) {
			if (failure.getReason() != OAuthException.Reason.CLOCK_UNAVAILABLE) throw failure;
			return Optional.empty();
		}
	}

	/** Copy only fixed failure data. Throwable diagnostics and transport causes belong to their original caller. */
	static @NonNull OAuthException copyForCaller(@NonNull OAuthException failure) {
		return copyForCaller(failure, 0L);
	}

	static @NonNull OAuthException copyForCaller(@NonNull OAuthException failure, long elapsedNanos) {
		if (failure instanceof OAuthErrorResponseException response) return response.copyForCaller(elapsedNanos);
		if (failure instanceof OAuthTransportException) return OAuthTransportException.fromReason(failure.getReason(), null);
		if (failure instanceof OAuthResponseException) return OAuthResponseException.fromReason(failure.getReason());
		if (failure instanceof OAuthValidationException) return OAuthValidationException.fromReason(failure.getReason());
		if (failure instanceof OAuthConfigurationException) return OAuthConfigurationException.fromReason(failure.getReason());
		if (failure instanceof PendingAuthorizationStoreException) return PendingAuthorizationStoreException.fromReason(failure.getReason());
		if (failure instanceof AuthorizationErrorException authorization)
			return AuthorizationErrorException.fromErrorCode(authorization.getErrorCode().orElse(""));
		throw new IllegalArgumentException("Unsupported OAuth failure type.");
	}

	static @NonNull OAuthException fromExchange(@NonNull HttpExchangeException exception) {
		return switch (exception.getKind()) {
			case TIMEOUT -> OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
			case IO -> OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE,
					exception.getCause() instanceof IOException io ? io : null);
			case INTERRUPTED -> OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
			case DEFAULT_CLIENT_UNAVAILABLE, PINNED_TLS_UNAVAILABLE -> OAuthTransportException.fromReason(
					OAuthException.Reason.HTTP_CLIENT_UNAVAILABLE, null);
			case URI_REJECTED -> OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
			case REDIRECT -> OAuthResponseException.fromReason(OAuthException.Reason.REDIRECT_NOT_FOLLOWED);
			case TOO_LARGE -> OAuthResponseException.fromReason(OAuthException.Reason.TOO_LARGE);
			case MEDIA_TYPE -> OAuthResponseException.fromReason(OAuthException.Reason.UNEXPECTED_CONTENT_TYPE);
			case CONTENT_ENCODING, FRAMING ->
					OAuthResponseException.fromReason(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED);
		};
	}
}
