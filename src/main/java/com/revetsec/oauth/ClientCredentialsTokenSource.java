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

import com.revetsec.internal.Limits;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * A bounded caller-thread cache for confidential client-credentials access tokens. One caller renews; callers may continue
 * using a valid cached token during early renewal, while callers without one share the renewal result. When the renewing
 * caller is interrupted or runs out of time, a waiting caller renews under its own deadline instead.
 * A rejected cached token is cleared only when {@link #invalidate(AccessToken)} receives that exact instance.
 * No expired or rejected token is returned.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@ThreadSafe
public final class ClientCredentialsTokenSource {
	private static final Duration MAXIMUM_BACKOFF = Duration.ofMinutes(5);
	private final @NonNull LongSupplier ticker;
	private final @NonNull OAuthClient client;
	private final @NonNull TokenRequestOptions options;
	private final @NonNull Duration fallbackCacheDuration;
	private final @NonNull Duration maximumCacheDuration;
	private final @NonNull Duration renewBefore;
	private final @NonNull Clock clock;
	private final ReentrantLock observationLock = new ReentrantLock();
	private final ReentrantLock lock = new ReentrantLock();
	private @Nullable Cached cached;
	private @Nullable CompletableFuture<@NonNull AccessTokenAcquisitionResult> flight;
	private @Nullable OAuthException lastFailure;
	private AccessTokenAcquisitionResult.@Nullable Rejected lastRejection;
	private @NonNull Backoff backoff = Backoff.NONE;
	private @Nullable Instant lastClock;

	private ClientCredentialsTokenSource(@NonNull Builder builder, @NonNull LongSupplier ticker) {
		this.ticker = ticker;
		this.client = builder.client;
		TokenRequestOptions.Builder optionsBuilder = TokenRequestOptions.builder().scopes(builder.scopes);
		if (builder.resourcesOverridden) optionsBuilder = optionsBuilder.resources(builder.resources);
		optionsBuilder = optionsBuilder.additionalParameters(builder.additionalParameters);
		this.options = optionsBuilder.build();
		this.fallbackCacheDuration = builder.fallbackCacheDuration;
		this.maximumCacheDuration = builder.maximumCacheDuration;
		this.renewBefore = builder.renewBefore;
		this.clock = builder.client.clock();
	}

	/**
	 * Starts a source using the client's configured token endpoint and deadline.
	 *
	 * @param client a confidential OAuth client
	 * @return the builder
	 * @since 1.0.0
	 */
	public static @NonNull Builder withClient(@NonNull OAuthClient client) {
		return new Builder(requireNonNull(client));
	}

	/**
	 * Gets a valid access token or a fixed endpoint client rejection, renewing in the calling thread when needed.
	 * An early renewal rejection or failure may serve the still-valid previous token, except after invalidation.
	 * Without a usable token, non-transient endpoint client rejections remain result values through shared renewal
	 * and backoff. Infrastructure failures remain exceptions.
	 *
	 * @return the acquisition outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull AccessTokenAcquisitionResult getAccessTokenResult() {
		Deadline callDeadline = Deadline.fromNow(this.client.totalDeadline());
		for (;;) {
			AccessTokenAcquisitionResult result = getAccessTokenOnce(callDeadline);
			if (result != null) {
				// Clock reads, shared renewals, and fallback selection can exhaust this caller's budget.
				requireActive(callDeadline);
				return result;
			}
		}
	}

	// Only the caller that installed this exact future may publish or clear its flight.
	@SuppressWarnings("ReferenceEquality")
	private @Nullable AccessTokenAcquisitionResult getAccessTokenOnce(@NonNull Deadline callDeadline) {
		requireActive(callDeadline);
		CompletableFuture<AccessTokenAcquisitionResult> mine = null;
		CompletableFuture<AccessTokenAcquisitionResult> waitFor = null;
		Cached old;
		this.lock.lock();
		try {
			// With no fallback token, a retained endpoint outcome needs only the cooldown's ticker.
			requireActive(callDeadline);
			if (this.cached == null) {
				AccessTokenAcquisitionResult retained = outcomeDuringBackoff(null, this.ticker.getAsLong());
				if (retained != null) return retained;
			}
		} finally {
			this.lock.unlock();
		}
		boolean clockAvailable = observeClockIfAvailable(callDeadline);
		this.lock.lock();
		try {
			requireActive(callDeadline);
			long nowNanos = this.ticker.getAsLong();
			old = clockAvailable ? usableCached(nowNanos) : null;
			if (old != null && requireNonNull(this.lastClock).isBefore(old.renewAt) && nowNanos - old.renewNanos < 0)
				return AccessTokenAcquisitionResult.fromAccessToken(old.token);
			AccessTokenAcquisitionResult retained = outcomeDuringBackoff(old, nowNanos);
			if (retained != null) return retained;
			if (!clockAvailable) throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
			if (this.flight != null) {
				if (old != null) return AccessTokenAcquisitionResult.fromAccessToken(old.token);
				waitFor = this.flight;
			} else {
				mine = new CompletableFuture<>();
				this.flight = mine;
			}
		} finally {
			this.lock.unlock();
		}
		if (waitFor != null) {
			AccessTokenAcquisitionResult shared = await(waitFor, callDeadline);
			if (shared == null) return null;
			if (shared instanceof AccessTokenAcquisitionResult.Rejected) return shared;
			AccessToken token = ((AccessTokenAcquisitionResult.Succeeded) shared).getAccessToken();
			observeClock(callDeadline);
			this.lock.lock();
			try {
				Cached current = usableCached(this.ticker.getAsLong());
				if (current != null && current.token == token) return shared;
			} finally {
				this.lock.unlock();
			}
			return null;
		}
		CompletableFuture<AccessTokenAcquisitionResult> leader = requireNonNull(mine);
		boolean outOfTime = false;
		try {
			OAuthTokenRequestResult requested = this.client.requestClientCredentialsResult(this.options, callDeadline);
			if (requested instanceof OAuthTokenRequestResult.Rejected rejected)
				return retainRejection(leader, rejected, old, callDeadline);
			TokenResponse response = ((OAuthTokenRequestResult.Succeeded) requested).getTokens();
			AccessToken token = response.getAccessToken();
			observeClock(callDeadline);
			this.lock.lock();
			try {
				Instant now = requireNonNull(this.lastClock);
				long nowNanos = this.ticker.getAsLong();
				Duration lifetime = response.remainingAccessTokenLifetime(() -> now).orElse(this.fallbackCacheDuration);
				if (lifetime.isNegative() || lifetime.isZero())
					throw OAuthValidationException.fromReason(OAuthException.Reason.TOKEN_EXPIRED);
				if (lifetime.compareTo(this.maximumCacheDuration) > 0) lifetime = this.maximumCacheDuration;
				Duration lead = Limits.clientCredentialsRenewalLeadTime(this.renewBefore, lifetime);
				Instant expiresAt = now.plus(lifetime);
				if (this.flight == leader) {
					long expiresNanos = nowNanos + lifetime.toNanos();
					this.cached = new Cached(token, now, expiresAt, expiresAt.minus(lead),
							expiresNanos, expiresNanos - lead.toNanos());
					this.flight = null;
					clearBackoff();
				}
			} finally {
				this.lock.unlock();
			}
			AccessTokenAcquisitionResult result = AccessTokenAcquisitionResult.fromAccessToken(token);
			leader.complete(result);
			return result;
		} catch (OAuthException failure) {
			boolean interrupted = failure.getReason() == OAuthException.Reason.INTERRUPTED
					|| Thread.currentThread().isInterrupted();
			if (interrupted) Thread.currentThread().interrupt();
			boolean endpointResponse = failure instanceof OAuthErrorResponseException;
			outOfTime = OAuthTransportException.isCallerDeadlineTimeout(failure);
			// Without a response, this observation throws when only this caller was interrupted or ran out of time.
			if (!endpointResponse) observeClock(callDeadline);
			this.lock.lock();
			try {
				if (this.flight == leader && !outOfTime) {
					if (failure.getReason() == OAuthException.Reason.ATTEMPT_LIMIT
							|| failure.getReason() == OAuthException.Reason.CLOCK_UNAVAILABLE
							|| (failure instanceof OAuthErrorResponseException metadata && metadata.isMetadataResponse())) {
						// Discovery admission and local clock failures have no token endpoint cooldown.
						clearBackoff();
					} else {
						this.lastRejection = null;
						this.lastFailure = OAuthHttpErrors.copyForCaller(failure);
						recordBackoff(failure instanceof OAuthErrorResponseException response ? response.getRetryAfter().orElse(null) : null);
					}
				}
			} finally {
				this.lock.unlock();
			}
			AccessToken fallback = fallbackAfterFailure(old, callDeadline, endpointResponse);
			if (fallback != null) {
				AccessTokenAcquisitionResult result = AccessTokenAcquisitionResult.fromAccessToken(fallback);
				leader.complete(result);
				return result;
			}
			if (!outOfTime) leader.completeExceptionally(OAuthHttpErrors.copyForCaller(failure));
			requireActive(callDeadline);
			throw failure;
		} catch (RuntimeException failure) {
			boolean interrupted = Thread.currentThread().isInterrupted();
			boolean callerLocal = interrupted || callDeadline.isExpired();
			OAuthException safe = OAuthTransportException.fromReason(
					interrupted ? OAuthException.Reason.INTERRUPTED : OAuthException.Reason.NETWORK_FAILURE, null);
			this.lock.lock();
			try {
				if (this.flight == leader) {
					this.flight = null;
					if (!callerLocal) {
						this.lastFailure = OAuthHttpErrors.copyForCaller(safe);
						this.lastRejection = null;
						recordBackoff(null);
					}
				}
			} finally {
				this.lock.unlock();
			}
			if (!callerLocal) leader.completeExceptionally(OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null));
			throw safe;
		} finally {
			// An Error from an injected clock, credential supplier or transport must not strand every later caller.
			this.lock.lock();
			try {
				if (this.flight == leader) this.flight = null;
			} finally {
				this.lock.unlock();
			}
			if (!leader.isDone()) {
				// This caller's interruption or expired deadline says nothing about the provider, so a waiter renews itself.
				if (outOfTime || Thread.currentThread().isInterrupted() || callDeadline.isExpired()) leader.cancel(false);
				else leader.completeExceptionally(OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null));
			}
		}
	}

	// A checked endpoint rejection follows the same single-flight/backoff and valid-token fallback policy as a
	// failed renewal, while remaining an explicit value for callers that have no usable cached token.
	@SuppressWarnings("ReferenceEquality")
	private @NonNull AccessTokenAcquisitionResult retainRejection(
			@NonNull CompletableFuture<@NonNull AccessTokenAcquisitionResult> leader,
			OAuthTokenRequestResult.@NonNull Rejected rejection, @Nullable Cached old, @NonNull Deadline deadline) {
		AccessTokenAcquisitionResult.Rejected rejected = AccessTokenAcquisitionResult.fromRejection(rejection);
		this.lock.lock();
		try {
			if (this.flight == leader) {
				this.lastFailure = null;
				this.lastRejection = rejected;
				recordBackoff(rejection.retryAfter());
			}
		} finally {
			this.lock.unlock();
		}
		AccessToken fallback = fallbackAfterFailure(old, deadline, true);
		AccessTokenAcquisitionResult result = fallback == null ? rejected : AccessTokenAcquisitionResult.fromAccessToken(fallback);
		leader.complete(result);
		return result;
	}

	private @Nullable AccessToken fallbackAfterFailure(@Nullable Cached old, @NonNull Deadline deadline, boolean needsClockObservation) {
		if (old == null || (needsClockObservation && !observeClockIfAvailable(deadline))) return null;
		this.lock.lock();
		try {
			Cached current = usableCached(this.ticker.getAsLong());
			return current == null ? null : current.token;
		} finally {
			this.lock.unlock();
		}
	}

	// A failed observation disqualifies cached tokens. Provider outcomes and cooldowns use monotonic time alone.
	private boolean observeClockIfAvailable(@NonNull Deadline deadline) {
		try {
			observeClock(deadline);
			return true;
		} catch (OAuthTransportException unavailable) {
			return false;
		}
	}

	// Called under the state lock with a successful clock observation.
	private @Nullable Cached usableCached(long nowNanos) {
		Instant now = requireNonNull(this.lastClock);
		Cached current = currentCached(now, nowNanos);
		return current != null && now.isBefore(current.expiresAt) ? current : null;
	}

	// Called under the state lock. A null result leaves the caller free to renew.
	private @Nullable AccessTokenAcquisitionResult outcomeDuringBackoff(@Nullable Cached fallback, long nowNanos) {
		long elapsed = nowNanos - this.backoff.startedNanos;
		if (this.backoff.failures == 0 || elapsed >= this.backoff.delayNanos) return null;
		if (fallback != null) return AccessTokenAcquisitionResult.fromAccessToken(fallback.token);
		if (this.lastRejection != null) return this.lastRejection;
		throw OAuthHttpErrors.copyForCaller(requireNonNull(this.lastFailure), elapsed);
	}

	// Called under the state lock once a failure no longer governs renewal.
	private void clearBackoff() {
		this.lastFailure = null;
		this.lastRejection = null;
		this.backoff = Backoff.NONE;
	}

	// Called under the state lock after a failed renewal.
	private void recordBackoff(@Nullable Duration retryAfter) {
		int failures = Math.min(5, this.backoff.failures + 1);
		long local = Duration.ofSeconds(30).toNanos() << (failures - 1);
		long requested = retryAfter == null ? 0
				: (retryAfter.compareTo(MAXIMUM_BACKOFF) >= 0 ? MAXIMUM_BACKOFF.toNanos() : retryAfter.toNanos());
		long delay = Math.min(MAXIMUM_BACKOFF.toNanos(), Math.max(local, requested));
		this.backoff = new Backoff(failures, this.ticker.getAsLong(), delay, requested);
	}

	// Publish clock readings in order. Cache decisions use the latest published reading under the state lock.
	// Renewal cleanup and invalidation never need to wait for an application clock.
	private void observeClock(@NonNull Deadline deadline) {
		requireActive(deadline);
		try {
			if (!this.observationLock.tryLock(deadline.remainingNanos(), TimeUnit.NANOSECONDS))
				throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
		}
		try {
			requireActive(deadline);
			Instant now;
			try {
				now = requireNonNull(this.clock.instant());
			} catch (RuntimeException unavailable) {
				throw OAuthTransportException.fromReason(Thread.currentThread().isInterrupted()
						? OAuthException.Reason.INTERRUPTED : OAuthException.Reason.NETWORK_FAILURE, null);
			}
			this.lock.lock();
			try {
				if (this.lastClock != null && now.isBefore(this.lastClock))
					this.cached = null;
				this.lastClock = now;
			} finally {
				this.lock.unlock();
			}
			requireActive(deadline);
		} finally {
			this.observationLock.unlock();
		}
	}

	// Called only under lock. A backward clock step must not make an earlier token usable again.
	private @Nullable Cached currentCached(@NonNull Instant now, long nowNanos) {
		Cached current = this.cached;
		if (current != null && (now.isBefore(current.fetchedAt) || nowNanos - current.expiresNanos >= 0)) {
			this.cached = null;
			return null;
		}
		return current;
	}

	/**
	 * Clears a rejected cached instance. An old 401 cannot evict a replacement token.
	 *
	 * @param rejectedToken the exact instance rejected by a resource server
	 * @since 1.0.0
	 */
	public void invalidate(@NonNull AccessToken rejectedToken) {
		requireNonNull(rejectedToken);
		this.lock.lock();
		try {
			if (this.cached != null && this.cached.token == rejectedToken) {
				this.cached = null;
				if (this.backoff.requestedNanos == 0 || this.ticker.getAsLong() - this.backoff.startedNanos >= this.backoff.requestedNanos) {
					clearBackoff();
				}
			}
		} finally {
			this.lock.unlock();
		}
	}

	/** Returns the shared outcome, or null when the leading caller gave up and this one may renew under its own deadline. */
	private static @Nullable AccessTokenAcquisitionResult await(@NonNull CompletableFuture<@NonNull AccessTokenAcquisitionResult> future,
			@NonNull Deadline deadline) {
		try {
			long remaining = deadline.remainingNanos();
			if (remaining <= 0) throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
			return future.get(remaining, TimeUnit.NANOSECONDS);
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
		} catch (CancellationException abandoned) {
			return null;
		} catch (TimeoutException timeout) {
			throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
		} catch (ExecutionException failure) {
			if (failure.getCause() instanceof OAuthException oauth) throw OAuthHttpErrors.copyForCaller(oauth);
			throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
		}
	}

	private static void requireActive(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted())
			throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
		if (deadline.isExpired())
			throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
	}

	private record Backoff(int failures, long startedNanos, long delayNanos, long requestedNanos) {
		private static final Backoff NONE = new Backoff(0, 0, 0, 0);
	}

	private record Cached(@NonNull AccessToken token, @NonNull Instant fetchedAt, @NonNull Instant expiresAt,
			@NonNull Instant renewAt, long expiresNanos, long renewNanos) { }

	/**
	 * Configures a source without network I/O.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull OAuthClient client;
		private @Nullable Set<@NonNull String> scopes;
		private @NonNull List<@NonNull URI> resources = List.of();
		private @NonNull Map<@NonNull String, @NonNull String> additionalParameters = Map.of();
		private boolean resourcesOverridden;
		private @NonNull Duration fallbackCacheDuration = Limits.CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION.getDefaultDuration();
		private @NonNull Duration maximumCacheDuration = Limits.CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION.getDefaultDuration();
		private @NonNull Duration renewBefore = Limits.CLIENT_CREDENTIALS_RENEW_BEFORE.getDefaultDuration();

		private Builder(@NonNull OAuthClient client) { this.client = client; }

		/**
		 * Replaces the complete scope set; null uses the client's default.
		 *
		 * @param value scopes or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder scopes(@Nullable Set<@NonNull String> value) {
			this.scopes = value == null ? null : TokenRequestOptions.builder().scopes(value).build().getScopes().orElseThrow();
			return this;
		}

		/**
		 * Replaces the complete resource list.
		 *
		 * @param value resources, or null which restores inheritance
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder resources(@Nullable List<@NonNull URI> value) {
			this.resources = TokenRequestOptions.builder().resources(value).build().getResources();
			this.resourcesOverridden = value != null;
			return this;
		}

		/**
		 * Replaces provider-specific nonreserved token form parameters.
		 *
		 * @param value parameters, or null to clear them
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder additionalParameters(@Nullable Map<@NonNull String, @NonNull String> value) {
			this.additionalParameters = TokenRequestOptions.builder().additionalParameters(value).build().getAdditionalParameters();
			return this;
		}

		/**
		 * Sets the fallback cache lifetime when expires_in is absent.
		 *
		 * @param value fallback duration, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder fallbackCacheDuration(@Nullable Duration value) {
			this.fallbackCacheDuration = value == null ? Limits.CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION.getDefaultDuration() : Limits.CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION.require(value);
			return this;
		}

		/**
		 * Sets the maximum cache lifetime.
		 *
		 * @param value maximum duration, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder maximumCacheDuration(@Nullable Duration value) {
			this.maximumCacheDuration = value == null ? Limits.CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION.getDefaultDuration() : Limits.CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION.require(value);
			return this;
		}

		/**
		 * Sets the renewal lead time, clipped to half the actual lifetime. Reaching the renewal time
		 * on either the client clock or the monotonic clock makes the token eligible for renewal.
		 *
		 * @param value lead time, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder renewBefore(@Nullable Duration value) {
			this.renewBefore = value == null ? Limits.CLIENT_CREDENTIALS_RENEW_BEFORE.getDefaultDuration() : Limits.CLIENT_CREDENTIALS_RENEW_BEFORE.require(value);
			return this;
		}

		/**
		 * Builds the source without I/O, secret/key-provider callbacks or a worker thread.
		 * Rejects public-client authentication locally; provider capability and endpoint checks occur when requesting.
		 *
		 * @return the source
		 * @throws IllegalArgumentException if the client has no confidential authentication strategy
		 * @since 1.0.0
		 */
		public @NonNull ClientCredentialsTokenSource build() {
			return build(System::nanoTime);
		}

		@NonNull ClientCredentialsTokenSource build(@NonNull LongSupplier ticker) {
			if (!this.client.supportsClientCredentials())
				throw new IllegalArgumentException("A client-credentials token source requires confidential authentication.");
			Limits.requireFallbackWithinMaximumCacheDuration(this.fallbackCacheDuration, this.maximumCacheDuration);
			Limits.requireRenewBeforeBelowMaximumCacheDuration(this.renewBefore, this.maximumCacheDuration);
			return new ClientCredentialsTokenSource(this, ticker);
		}
	}
}
