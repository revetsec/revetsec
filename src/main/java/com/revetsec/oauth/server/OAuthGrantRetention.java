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

package com.revetsec.oauth.server;

import com.revetsec.internal.Limit;
import com.revetsec.internal.Limits;
import org.jspecify.annotations.NonNull;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import static java.util.Objects.requireNonNull;

/**
 * Checked retention arithmetic. The public metadata HTTP cache max-age contributes to the physical-retention
 * margin; retention never grants credential validity or extends a pinned lifetime.
 */
final class OAuthGrantRetention {
	private final @NonNull Duration maximumAccessLifetime;
	private final @NonNull Duration margin;
	/** For access tokens that act for a user. */
	OAuthGrantRetention(@NonNull Duration maximumAccessLifetime, @NonNull Duration skew,
			@NonNull Duration totalDeadline, @NonNull Duration publicMetadataHttpCacheMaxAge) {
		this(maximumAccessLifetime, Limits.AS_ACCESS_TOKEN_LIFETIME, skew, totalDeadline, publicMetadataHttpCacheMaxAge);
	}
	/** For access tokens that clients get for themselves. They may live longer, but are kept past their end by the same margin. */
	static @NonNull OAuthGrantRetention forClientTokens(@NonNull Duration maximumAccessLifetime, @NonNull Duration skew,
			@NonNull Duration totalDeadline, @NonNull Duration publicMetadataHttpCacheMaxAge) {
		return new OAuthGrantRetention(maximumAccessLifetime, Limits.AS_CLIENT_ACCESS_TOKEN_LIFETIME, skew, totalDeadline, publicMetadataHttpCacheMaxAge);
	}
	private OAuthGrantRetention(@NonNull Duration maximumAccessLifetime, @NonNull Limit range, @NonNull Duration skew,
			@NonNull Duration totalDeadline, @NonNull Duration publicMetadataHttpCacheMaxAge) {
		this.maximumAccessLifetime = duration(maximumAccessLifetime, range.getFloorDuration(), range.getCapDuration());
		duration(skew, Duration.ZERO, Duration.ofSeconds(60));
		duration(totalDeadline, Duration.ofSeconds(1), Duration.ofSeconds(60));
		duration(publicMetadataHttpCacheMaxAge, Duration.ZERO, Duration.ofMinutes(5));
		if (skew.compareTo(maximumAccessLifetime.dividedBy(2)) > 0) throw OAuthStoreFormat.invalid();
		this.margin = skew.plus(totalDeadline).plus(publicMetadataHttpCacheMaxAge);
	}
	/** Called at first redemption: the caller persists this H and the maximum lifetime in the same issuance commit. */
	@NonNull Instant horizon(@NonNull Instant lastFamilyOrFirstTokenExpiry) {
		return add(lastFamilyOrFirstTokenExpiry, this.maximumAccessLifetime.plus(this.margin), true);
	}
	@NonNull Instant accessRetention(@NonNull Instant accessExpiry) { return add(accessExpiry, this.margin, true); }
	/**
	 * Expiry for another access token of an existing grant. The grant stored its maximum access lifetime and horizon at
	 * first redemption, possibly under other settings; current settings can only shorten the token. Its retention under the
	 * current margin ends by that horizon, so the grant's revocation and replay records outlive it. Absent when less than
	 * the shortest configurable lifetime is left.
	 */
	@NonNull Optional<@NonNull Instant> continuedAccessExpiry(@NonNull Instant issued, @NonNull Duration configuredLifetime,
			@NonNull Duration storedMaximumLifetime, @NonNull Instant storedHorizon) {
		Duration lifetime = configuredLifetime.compareTo(storedMaximumLifetime) < 0 ? configuredLifetime : storedMaximumLifetime;
		Instant byLifetime = expiry(issued, lifetime), byHorizon = add(storedHorizon, this.margin.negated(), false);
		Instant expiry = byHorizon.isBefore(byLifetime) ? byHorizon : byLifetime;
		return expiry.isBefore(expiry(issued, Limits.AS_ACCESS_TOKEN_LIFETIME.getFloorDuration())) ? Optional.empty() : Optional.of(expiry);
	}
	@NonNull Duration maximumAccessLifetime() { return this.maximumAccessLifetime; }
	void requireAccessLifetime(@NonNull Duration value) {
		if (requireNonNull(value).isZero() || value.isNegative() || value.compareTo(this.maximumAccessLifetime) > 0)
			throw OAuthStoreFormat.invalid();
	}
	/** Validity rounds down; physical retention rounds up. Neither uses unchecked epoch-second addition. */
	static @NonNull Instant expiry(@NonNull Instant now, @NonNull Duration lifetime) {
		if (requireNonNull(lifetime).isZero() || lifetime.isNegative()) throw OAuthStoreFormat.invalid();
		Instant expiry = add(now, lifetime, false);
		if (!expiry.isAfter(now)) throw OAuthStoreFormat.invalid();
		return expiry;
	}
	static @NonNull Instant retain(@NonNull Instant expiry) { return add(expiry, Duration.ZERO, true); }
	static @NonNull Duration duration(@NonNull Duration value, @NonNull Duration minimum, @NonNull Duration maximum) {
		if (requireNonNull(value).compareTo(minimum) < 0 || value.compareTo(maximum) > 0) throw OAuthStoreFormat.invalid();
		return value;
	}
	private static @NonNull Instant add(@NonNull Instant instant, @NonNull Duration amount, boolean ceiling) {
		try {
			Instant exact = requireNonNull(instant).plus(amount), whole = exact.truncatedTo(ChronoUnit.SECONDS);
			Instant result = ceiling && !exact.equals(whole) ? whole.plusSeconds(1) : whole;
			if (!result.isBefore(OAuthStoreFormat.PERMANENT)) throw OAuthStoreFormat.invalid();
			return result;
		} catch (ArithmeticException | DateTimeException failure) { throw OAuthStoreFormat.invalid(); }
	}
	@Override public @NonNull String toString() { return "OAuthGrantRetention{<redacted>}"; }
}
