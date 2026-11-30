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

package com.revetsec.internal.oauth;

import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.RetryAfter;
import com.revetsec.oauth.OAuthConfigurationException;
import com.revetsec.oauth.OAuthException;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/** Reads the application clock at an OAuth dependency boundary. */
@ThreadSafe
public final class OAuthClock {
	private OAuthClock() { }

	/** Reads a retry hint while preserving the received status if the clock is unavailable.
	 * @param response the received response
	 * @param dateReference the clock reading used for an HTTP-date hint
	 * @return the retry duration when available
	 */
	public static @NonNull Optional<@NonNull Duration> retryAfter(@NonNull RawResponse response,
			@NonNull Supplier<@NonNull Instant> dateReference) {
		try {
			return RetryAfter.parseWithClock(response.headers(), dateReference);
		} catch (OAuthConfigurationException failure) {
			if (failure.getReason() != OAuthException.Reason.CLOCK_UNAVAILABLE) throw failure;
			return Optional.empty();
		}
	}

	/** Returns the instant or a fixed, cause-free clock failure.
	 * @param clock the application's clock
	 * @return the sampled instant
	 */
	public static @NonNull Instant read(@NonNull Clock clock) {
		try {
			return requireNonNull(clock.instant());
		} catch (VirtualMachineError fatal) {
			throw fatal;
		} catch (RuntimeException | Error unavailable) {
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.CLOCK_UNAVAILABLE);
		}
	}
}
