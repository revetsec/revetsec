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

import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.oauth.OAuthException;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;

/**
 * One validated discovery document with the bounds on its use. Wall-clock time and elapsed time each end its freshness
 * and its staleness, whichever comes first, so a paused clock cannot extend either.
 *
 * @param metadata the checked document
 * @param address the well-known address that served it, without a query
 * @param fetchedAt the wall-clock time it was received
 * @param expiresAt the wall-clock end of its freshness
 * @param usableUntil the wall-clock end of its use after a failed refetch
 * @param expiresNanos the elapsed-time end of its freshness
 * @param usableUntilNanos the elapsed-time end of its use after a failed refetch
 * @param <T> the checked document's type
 */
@Immutable
public record DiscoverySnapshot<T>(@NonNull T metadata, @NonNull URI address, @NonNull Instant fetchedAt,
		@NonNull Instant expiresAt, @NonNull Instant usableUntil, long expiresNanos, long usableUntilNanos) {

	/** Starts a document's lifetime at its receipt. Zero staleness ends its use when it expires. */
	public static <T> @NonNull DiscoverySnapshot<@NonNull T> fromDocument(@NonNull T metadata, @NonNull URI address,
			@NonNull Instant fetchedAt, long receivedNanos, @NonNull Duration lifetime, @NonNull Duration maximumStaleness) {
		Instant expiresAt = fetchedAt.plus(lifetime);
		long expiresNanos = receivedNanos + lifetime.toNanos();
		return new DiscoverySnapshot<>(metadata, address, fetchedAt, expiresAt, expiresAt.plus(maximumStaleness),
				expiresNanos, expiresNanos + maximumStaleness.toNanos());
	}

	/** Whether the document answers without a refetch. */
	public boolean isFresh(@NonNull Instant now, long nowNanos) {
		return isWithin(now, nowNanos, this.expiresAt, this.expiresNanos);
	}

	/** Whether the document is fresh, or still answers while refetches fail or are held back. */
	public boolean isUsable(@NonNull Instant now, long nowNanos) {
		return isWithin(now, nowNanos, this.usableUntil, this.usableUntilNanos);
	}

	/** How long a usable document may still answer if no refetch succeeds. */
	public @NonNull Duration remainingUse(@NonNull Instant now, long nowNanos) {
		Duration wall = Duration.between(now, this.usableUntil);
		Duration elapsed = Duration.ofNanos(this.usableUntilNanos - nowNanos);
		return wall.compareTo(elapsed) < 0 ? wall : elapsed;
	}

	/**
	 * Whether a failed refetch leaves an expired document in use: the provider could not be reached in time, or
	 * answered 429 or 5xx. Every other failure is an answer about the document, and ends its use.
	 */
	public static boolean survives(@NonNull OAuthException failure) {
		if (failure instanceof OAuthErrorResponseException response)
			return response.getStatus() == 429 || (response.getStatus() >= 500 && response.getStatus() < 600);
		return failure.getReason() == OAuthException.Reason.NETWORK_FAILURE;
	}

	private boolean isWithin(@NonNull Instant now, long nowNanos, @NonNull Instant end, long endNanos) {
		return !now.isBefore(this.fetchedAt) && now.isBefore(end) && nowNanos - endNanos < 0;
	}

	@Override public @NonNull String toString() { return "DiscoverySnapshot{data=<redacted>}"; }
}
