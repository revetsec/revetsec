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

import static java.util.Objects.requireNonNull;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.oauth.DiscoveryAdmission;
import com.revetsec.internal.oauth.DiscoveryBackoff;
import com.revetsec.internal.oauth.DiscoverySnapshot;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.http.CacheLifetime;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeRequest;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.ResponseProfile;
import com.revetsec.internal.http.UriChecks;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Lazy discovery with one in-flight role-specific discovery sequence, a failure backoff and a two-flight cooldown ceiling.
 * An expired document keeps answering for a bounded time while the provider cannot be reached or answers 429 or 5xx.
 */
@ThreadSafe
final class ResourceServerMetadataCache<T> {

	private final ReentrantLock observations = new ReentrantLock();
	private final ReentrantLock lock = new ReentrantLock();

	private final ArrayDeque<Long> attemptTimes = new ArrayDeque<>();

	private final URI issuer;

	private final ResourceServerMetadata.Role role;

	private final HttpExchange exchange;

	private final OutboundUriPolicy outboundPolicy;

	private final boolean allowLoopback;

	private final Duration requestTimeout;

	private final Clock clock;

	private final OAuthObserver observer;

	private final Duration minimumTtl;

	private final Duration defaultTtl;

	private final Duration maximumTtl;

	private final Duration cooldown;

	private final Duration maximumStaleness;

	private final Function<ResourceServerMetadata, T> validate;

	private final Consumer<T> publish;

	private final LongSupplier nanoTime;

	@Nullable
	private DiscoverySnapshot<@NonNull T> snapshot;

	@Nullable
	private Instant lastClock;

	private int waiters;

	private final java.util.concurrent.locks.Condition waiterChanged = this.lock.newCondition();

	@Nullable
	private Flight<T> flight;

	@Nullable
	private OAuthException lastFailure;

	private long lastFailureNanos;

	private long failureBackoffNanos;

	private int consecutiveFailures;

	ResourceServerMetadataCache(@NonNull URI issuer, ResourceServerMetadata.@NonNull Role role, @NonNull HttpExchange exchange, @NonNull OutboundUriPolicy outboundPolicy, boolean allowLoopback, @NonNull Duration requestTimeout, @NonNull Clock clock, @NonNull OAuthObserver observer, @NonNull Duration minimumTtl, @NonNull Duration defaultTtl, @NonNull Duration maximumTtl, @NonNull Duration cooldown, @NonNull Duration maximumStaleness, @NonNull Function<@NonNull ResourceServerMetadata, @NonNull T> validate, @NonNull LongSupplier nanoTime) {
		this(issuer, role, exchange, outboundPolicy, allowLoopback, requestTimeout, clock, observer, minimumTtl, defaultTtl, maximumTtl, cooldown, maximumStaleness, validate, nanoTime, value -> {
		});
	}

	ResourceServerMetadataCache(@NonNull URI issuer, ResourceServerMetadata.@NonNull Role role, @NonNull HttpExchange exchange, @NonNull OutboundUriPolicy outboundPolicy, boolean allowLoopback, @NonNull Duration requestTimeout, @NonNull Clock clock, @NonNull OAuthObserver observer, @NonNull Duration minimumTtl, @NonNull Duration defaultTtl, @NonNull Duration maximumTtl, @NonNull Duration cooldown, @NonNull Duration maximumStaleness, @NonNull Function<@NonNull ResourceServerMetadata, @NonNull T> validate, @NonNull LongSupplier nanoTime, @NonNull Consumer<@NonNull T> publish) {
		this.issuer = issuer;
		this.role = role;
		this.exchange = exchange;
		this.outboundPolicy = outboundPolicy;
		this.allowLoopback = allowLoopback;
		this.requestTimeout = requestTimeout;
		this.clock = clock;
		this.observer = observer;
		this.minimumTtl = minimumTtl;
		this.defaultTtl = defaultTtl;
		this.maximumTtl = maximumTtl;
		this.cooldown = cooldown;
		this.maximumStaleness = maximumStaleness;
		this.validate = validate;
		this.nanoTime = nanoTime;
		this.publish = publish;
	}

	/** Returns the current document, or an expired one while refetches fail, are held back or are under way. */
	@NonNull T get(@NonNull Deadline deadline) {
		return find(deadline, true);
	}

	/** Requires a current document, so an expired one never passes a readiness check. */
	@NonNull T warmUp(@NonNull Deadline deadline) {
		return find(deadline, false);
	}

	private @NonNull T find(@NonNull Deadline deadline, boolean staleAllowed) {
		T result;
		do {
			result = findOnce(deadline, staleAllowed);
		} while (result == null);
		return result;
	}

	/** A cancelled discovery flight lets a waiter compete again under its own deadline. */
	private @Nullable T findOnce(@NonNull Deadline deadline, boolean staleAllowed) {
		requireActive(deadline);
		Flight<T> mine = null;
		Flight<T> waitFor = null;
		DiscoverySnapshot<T> stale;
		Duration staleRemaining = null;
		try (DiscoveryAdmission admission = DiscoveryAdmission.enter(this.observations, this.lock, this.clock, deadline)) {
			requireActive(deadline);
			Instant now = admission.now();
			long nowNanos = this.nanoTime.getAsLong();
			DiscoverySnapshot<T> held = observe(now, nowNanos);
			if (held != null && held.isFresh(now, nowNanos))
				return held.metadata();
			stale = staleAllowed ? held : null;
			if (this.flight != null && nowNanos - this.flight.startedNanos > this.flight.overdueAfterNanos) {
				this.flight.future.cancel(false);
				this.flight = null;
			}
			if (this.flight != null) {
				if (stale != null)
					return stale.metadata();
				waitFor = this.flight;
				this.waiters++;
				this.waiterChanged.signalAll();
			} else {
				OAuthException heldBack = this.lastFailure != null && nowNanos - this.lastFailureNanos < this.failureBackoffNanos
						? OAuthHttpErrors.copyForCaller(this.lastFailure, nowNanos - this.lastFailureNanos) : chargeAttempt(nowNanos);
				if (heldBack == null) {
					mine = new Flight<>(nowNanos, AuthorizationServerCache.overdueAfterNanos(this.issuer, deadline, this.requestTimeout), held, staleAllowed);
					this.flight = mine;
				} else if (stale == null) {
					throw heldBack;
				} else {
					staleRemaining = stale.remainingUse(now, nowNanos);
				}
			}
		}
		if (stale != null && staleRemaining != null)
			return serveStale(stale, staleRemaining);
		if (waitFor != null) {
			try {
				return await(waitFor.future, deadline);
			} finally {
				this.lock.lock();
				try {
					this.waiters--;
					this.waiterChanged.signalAll();
				} finally {
					this.lock.unlock();
				}
			}
		}
		Flight<T> leader = requireNonNull(mine);
		try {
			DiscoverySnapshot<T> found = fetch(deadline, leader);
			requireActive(deadline);
			boolean current;
			this.lock.lock();
			try {
				requireActive(deadline);
				current = this.flight == leader;
				if (current) {
					// Superseded flights cannot replace the role's current endpoint/key source.
					this.publish.accept(found.metadata());
					this.snapshot = found;
					this.lastFailure = null;
					this.consecutiveFailures = 0;
					this.flight = null;
				}
			} finally {
				this.lock.unlock();
			}
			if (!current)
				throw failure(OAuthException.Reason.NETWORK_FAILURE);
			leader.future.complete(found.metadata());
			return found.metadata();
		} catch (OAuthException failure) {
			boolean interrupted = failure.getReason() == OAuthException.Reason.INTERRUPTED || Thread.currentThread().isInterrupted();
			boolean clockUnavailable = failure.getReason() == OAuthException.Reason.CLOCK_UNAVAILABLE;
			boolean documentSurvives = interrupted || clockUnavailable || DiscoverySnapshot.survives(failure);
			// While a document is still in use, a timeout counts as a failure whichever deadline ended it. Otherwise
			// each caller in turn would spend its own time on a provider that never answers.
			boolean callerLocal = interrupted || (leader.held == null && (leader.callerDeadlineTimeout || deadline.isExpired()));
			if (interrupted) Thread.currentThread().interrupt();
			this.lock.lock();
			try {
				if (this.flight == leader) {
					if (!documentSurvives) this.snapshot = null;
					if (!callerLocal && !clockUnavailable) {
						this.lastFailure = OAuthHttpErrors.copyForCaller(failure);
						this.lastFailureNanos = this.nanoTime.getAsLong();
						this.consecutiveFailures = Math.min(5, this.consecutiveFailures + 1);
						this.failureBackoffNanos = DiscoveryBackoff.delayNanos(this.cooldown, this.consecutiveFailures, failure);
					}
					this.flight = null;
				}
			} finally {
				this.lock.unlock();
			}
			if (callerLocal) leader.future.cancel(false);
			else leader.future.completeExceptionally(OAuthHttpErrors.copyForCaller(failure));
			if (interrupted) throw failure(OAuthException.Reason.INTERRUPTED);
			T fallback = leader.mayAnswerStale() && DiscoverySnapshot.survives(failure) ? staleAfterFailure(deadline) : null;
			if (fallback != null) return fallback;
			throw failure;
		} catch (RuntimeException failure) {
			boolean interrupted = Thread.currentThread().isInterrupted();
			boolean callerLocal = interrupted || deadline.isExpired();
			OAuthException safe = interrupted ? failure(OAuthException.Reason.INTERRUPTED) : failure(OAuthException.Reason.NETWORK_FAILURE);
			this.lock.lock();
			try {
				if (this.flight == leader) {
					this.flight = null;
					if (!interrupted) this.snapshot = null;
					if (!callerLocal) {
						this.lastFailure = OAuthHttpErrors.copyForCaller(safe);
						this.lastFailureNanos = this.nanoTime.getAsLong();
						this.failureBackoffNanos = this.cooldown.toNanos();
					}
				}
			} finally {
				this.lock.unlock();
			}
			if (callerLocal) leader.future.cancel(false);
			else leader.future.completeExceptionally(failure(OAuthException.Reason.NETWORK_FAILURE));
			throw safe;
		}
	}

	// Called under lock. A backward clock step, or the end of its use, drops the document for good.
	private @Nullable DiscoverySnapshot<@NonNull T> observe(@NonNull Instant now, long nowNanos) {
		boolean rollback = this.lastClock != null && now.isBefore(this.lastClock);
		this.lastClock = now;
		if (this.snapshot != null && (rollback || !this.snapshot.isUsable(now, nowNanos)))
			this.snapshot = null;
		return this.snapshot;
	}

	// Called under lock. Charges one attempt, or refuses a third one within the cooldown.
	private @Nullable OAuthException chargeAttempt(long nowNanos) {
		while (!this.attemptTimes.isEmpty() && nowNanos - this.attemptTimes.peekFirst() >= this.cooldown.toNanos()) this.attemptTimes.removeFirst();
		if (this.attemptTimes.size() >= 2)
			return failure(OAuthException.Reason.ATTEMPT_LIMIT);
		this.attemptTimes.addLast(nowNanos);
		return null;
	}

	/** Answers the caller whose refetch failed from the document still in use, or returns null when there is none. */
	private @Nullable T staleAfterFailure(@NonNull Deadline deadline) {
		DiscoverySnapshot<T> held;
		Duration remaining;
		try (DiscoveryAdmission admission = DiscoveryAdmission.enter(this.observations, this.lock, this.clock, deadline)) {
			long nowNanos = this.nanoTime.getAsLong();
			held = observe(admission.now(), nowNanos);
			if (held == null) return null;
			if (held.isFresh(admission.now(), nowNanos)) return held.metadata();
			remaining = held.remainingUse(admission.now(), nowNanos);
		} catch (OAuthException unavailable) {
			// Without time or a clock the document cannot be checked; the caller gets the refetch failure instead.
			if (unavailable.getReason() == OAuthException.Reason.INTERRUPTED) throw unavailable;
			return null;
		}
		return serveStale(held, remaining);
	}

	private @NonNull T serveStale(@NonNull DiscoverySnapshot<@NonNull T> held, @NonNull Duration remaining) {
		ObserverDispatch.dispatch(this.observer, observer -> observer.didServeStaleMetadata(held.address(), remaining));
		return held.metadata();
	}

	/** The address that served the document in use no longer does, which ends that document whatever comes next. */
	private void endHeldDocument(@NonNull Flight<@NonNull T> leader) {
		leader.held = null;
		this.lock.lock();
		try {
			if (this.flight == leader) this.snapshot = null;
		} finally {
			this.lock.unlock();
		}
	}

	boolean awaitWaitersForTests(int expected, @NonNull Duration timeout) throws InterruptedException {
		long remaining = timeout.toNanos();
		this.lock.lock();
		try {
			while (this.waiters < expected && remaining > 0) remaining = this.waiterChanged.awaitNanos(remaining);
			return this.waiters >= expected;
		} finally {
			this.lock.unlock();
		}
	}

	private static void requireActive(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted()) throw failure(OAuthException.Reason.INTERRUPTED);
		if (deadline.isExpired()) throw failure(OAuthException.Reason.NETWORK_FAILURE);
	}

	private static <T> @Nullable T await(@NonNull CompletableFuture<@NonNull T> future, @NonNull Deadline deadline) {
		try {
			long remaining = deadline.remainingNanos();
			if (remaining <= 0)
				throw failure(OAuthException.Reason.NETWORK_FAILURE);
			requireActive(deadline);
			T result = future.get(remaining, TimeUnit.NANOSECONDS);
			requireActive(deadline);
			return result;
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw failure(OAuthException.Reason.INTERRUPTED);
		} catch (CancellationException abandoned) {
			return null;
		} catch (TimeoutException timeout) {
			throw failure(OAuthException.Reason.NETWORK_FAILURE);
		} catch (ExecutionException failure) {
			requireActive(deadline);
			if (failure.getCause() instanceof OAuthException oauth)
				throw OAuthHttpErrors.copyForCaller(oauth);
			throw failure(OAuthException.Reason.NETWORK_FAILURE);
		}
	}

	/**
	 * Tries the well-known addresses in order. Unlike the OAuth client's cache, a document from a later address needs no
	 * comparison with the last one: this role takes only an endpoint and its authentication methods from a document, and
	 * every address belongs to the configured issuer.
	 */
	private @NonNull DiscoverySnapshot<@NonNull T> fetch(@NonNull Deadline deadline, @NonNull Flight<@NonNull T> leader) {
		// A caller that can fall back to an expired document keeps half of its time for the work that needs it.
		Deadline refetchDeadline = deadline.boundedBy(Duration.ofNanos(Math.max(0, deadline.remainingNanos() / 2)));
		OAuthException refusal = null;
		for (URI candidate : AuthorizationServerCache.candidates(this.issuer)) {
			if (!UriChecks.isPermitted(candidate, this.outboundPolicy, this.allowLoopback))
				throw failure(OAuthException.Reason.METADATA_INVALID);
			URI safe = reduced(candidate);
			ObserverDispatch.dispatch(this.observer, observer -> observer.willRequestEndpoint(OAuthEndpoint.METADATA, safe));
			long started = this.nanoTime.getAsLong();
			RawResponse response;
			try {
				response = this.exchange.execute(new HttpExchangeRequest(candidate, ResponseProfile.METADATA, null, Map.of(), 256 * 1_024, 16 * 1_024, this.requestTimeout),
						leader.mayAnswerStale() ? refetchDeadline : deadline);
			} catch (HttpExchangeException cause) {
				leader.callerDeadlineTimeout = cause.isCallerDeadlineTimeout();
				OAuthException mapped = OAuthHttpErrors.fromExchange(cause);
				Duration elapsed = Duration.ofNanos(this.nanoTime.getAsLong() - started);
				ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(OAuthEndpoint.METADATA, safe, mapped, elapsed));
				throw mapped;
			}
			long receivedNanos = this.nanoTime.getAsLong();
			Duration elapsed = Duration.ofNanos(receivedNanos - started);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didRequestEndpoint(OAuthEndpoint.METADATA, safe, response.status(), elapsed));
			byte[] bytes = response.body();
			try {
				if (AuthorizationServerCache.hasNoDocument(response.status())) {
					if (leader.held != null && leader.held.address().equals(safe)) endHeldDocument(leader);
					if (refusal == null && !AuthorizationServerCache.isUsualAbsence(response.status()))
						refusal = OAuthErrorResponseException.fromMetadataResponse(response.status(), OAuthClock.retryAfter(response, () -> OAuthClock.read(this.clock)));
					continue;
				}
				if (response.status() != 200)
					throw OAuthErrorResponseException.fromMetadataResponse(response.status(), OAuthClock.retryAfter(response, () -> OAuthClock.read(this.clock)));
				ResourceServerMetadata metadata = ResourceServerMetadata.parse(this.issuer.toString(), bytes, this.role);
				T checked = this.validate.apply(metadata);
				Instant now = OAuthClock.read(this.clock);
				Duration lifetime = CacheLifetime.timeToLive(response.headers(), now, this.minimumTtl, this.defaultTtl, this.maximumTtl);
				return DiscoverySnapshot.fromDocument(checked, safe, now, receivedNanos, lifetime, this.maximumStaleness);
			} finally {
				java.util.Arrays.fill(bytes, (byte) 0);
			}
		}
		throw refusal != null ? refusal : OAuthErrorResponseException.fromMetadataResponse(404, java.util.Optional.empty());
	}

	private static @NonNull OAuthException failure(OAuthException.@NonNull Reason reason) {
		return switch(reason) {
			case METADATA_INVALID ->
				OAuthValidationException.fromReason(reason);
			case DOCUMENT_MALFORMED ->
				OAuthResponseException.fromReason(reason);
			default ->
				OAuthTransportException.fromReason(reason, null);
		};
	}

	static @NonNull URI reduced(@NonNull URI uri) {
		String authority = uri.getRawAuthority();
		if (authority == null)
			throw new IllegalArgumentException("An endpoint URI needs an authority.");
		int userInfoEnd = authority.lastIndexOf('@');
		if (userInfoEnd >= 0)
			authority = authority.substring(userInfoEnd + 1);
		return URI.create(uri.getScheme() + "://" + authority + (uri.getRawPath() == null ? "" : uri.getRawPath()));
	}

	private static final class Flight<T> {

		private final CompletableFuture<T> future = new CompletableFuture<>();

		private final long startedNanos;

		private final long overdueAfterNanos;

		private final boolean staleAllowed;

		// Written and read only by this flight's leader.
		@Nullable
		private DiscoverySnapshot<@NonNull T> held;

		private boolean callerDeadlineTimeout;

		private Flight(long startedNanos, long overdueAfterNanos, @Nullable DiscoverySnapshot<@NonNull T> held, boolean staleAllowed) {
			this.startedNanos = startedNanos;
			this.overdueAfterNanos = overdueAfterNanos;
			this.held = held;
			this.staleAllowed = staleAllowed;
		}

		private boolean mayAnswerStale() {
			return this.staleAllowed && this.held != null;
		}
	}
}
