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

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.Limits;
import com.revetsec.internal.oauth.DiscoveryAdmission;
import com.revetsec.internal.oauth.DiscoveryBackoff;
import com.revetsec.internal.oauth.DiscoverySnapshot;
import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.http.CacheLifetime;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeRequest;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.ResponseProfile;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.internal.http.UriChecks;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * Lazy discovery with one in-flight candidate sequence, a failure backoff and a two-flight cooldown ceiling.
 * An expired document keeps answering for a bounded time while the provider cannot be reached or answers 429 or 5xx.
 */
@ThreadSafe
final class AuthorizationServerCache {
	private final ReentrantLock observations = new ReentrantLock();
	private final ReentrantLock lock = new ReentrantLock();
	private final ArrayDeque<Long> attemptTimes = new ArrayDeque<>();
	private final URI issuer;
	private final HttpExchange exchange;
	private final OutboundUriPolicy outboundPolicy;
	private final boolean allowLoopback;
	private final Duration requestTimeout;
	private final Clock clock;
	private final LongSupplier nanoTime;
	private final OAuthObserver observer;
	private final Duration minimumTtl;
	private final Duration defaultTtl;
	private final Duration maximumTtl;
	private final Duration cooldown;
	private final Duration maximumStaleness;
	private @Nullable DiscoverySnapshot<@NonNull AuthorizationServerMetadata> snapshot;
	private @Nullable Protections protections;
	private @Nullable Flight flight;
	private @Nullable OAuthException lastFailure;
	private long lastFailureNanos;
	private long failureBackoffNanos;
	private int consecutiveFailures;
	private @Nullable Instant lastClock;

	AuthorizationServerCache(@NonNull URI issuer, @NonNull HttpExchange exchange, @NonNull OutboundUriPolicy outboundPolicy,
			boolean allowLoopback, @NonNull Duration requestTimeout, @NonNull Clock clock, @NonNull OAuthObserver observer,
			@NonNull Duration minimumTtl, @NonNull Duration defaultTtl, @NonNull Duration maximumTtl, @NonNull Duration cooldown,
			@NonNull Duration maximumStaleness) {
		this(issuer, exchange, outboundPolicy, allowLoopback, requestTimeout, clock, observer,
				minimumTtl, defaultTtl, maximumTtl, cooldown, maximumStaleness, System::nanoTime);
	}

	AuthorizationServerCache(@NonNull URI issuer, @NonNull HttpExchange exchange, @NonNull OutboundUriPolicy outboundPolicy,
			boolean allowLoopback, @NonNull Duration requestTimeout, @NonNull Clock clock, @NonNull OAuthObserver observer,
			@NonNull Duration minimumTtl, @NonNull Duration defaultTtl, @NonNull Duration maximumTtl, @NonNull Duration cooldown,
			@NonNull Duration maximumStaleness, @NonNull LongSupplier nanoTime) {
		this.nanoTime = nanoTime;
		this.issuer = issuer;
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
	}

	/** Returns the current document, or an expired one while refetches fail, are held back or are under way. */
	@NonNull AuthorizationServerMetadata get(@NonNull Deadline deadline) { return find(deadline, true); }

	/** Requires a current document, so an expired one never passes a readiness check. */
	@NonNull AuthorizationServerMetadata warmUp(@NonNull Deadline deadline) { return find(deadline, false); }

	private @NonNull AuthorizationServerMetadata find(@NonNull Deadline deadline, boolean staleAllowed) {
		AuthorizationServerMetadata result;
		do {
			result = findOnce(deadline, staleAllowed);
		} while (result == null);
		return result;
	}

	/** A cancelled discovery flight lets a waiter compete again under its own deadline. */
	private @Nullable AuthorizationServerMetadata findOnce(@NonNull Deadline deadline, boolean staleAllowed) {
		requireActive(deadline);
		Flight mine = null;
		Flight waitFor = null;
		DiscoverySnapshot<AuthorizationServerMetadata> stale;
		Duration staleRemaining = null;
		try (DiscoveryAdmission admission = DiscoveryAdmission.enter(this.observations, this.lock, this.clock, deadline)) {
			requireActive(deadline);
			Instant now = admission.now();
			long nowNanos = this.nanoTime.getAsLong();
			DiscoverySnapshot<AuthorizationServerMetadata> held = observe(now, nowNanos);
			if (held != null && held.isFresh(now, nowNanos)) return held.metadata();
			stale = staleAllowed ? held : null;
			if (this.flight != null && nowNanos - this.flight.startedNanos > this.flight.overdueAfterNanos) {
				this.flight.future.cancel(false);
				this.flight = null;
			}
			if (this.flight != null) {
				if (stale != null) return stale.metadata();
				waitFor = this.flight;
			} else {
				OAuthException heldBack = this.lastFailure != null && nowNanos - this.lastFailureNanos < this.failureBackoffNanos
						? OAuthHttpErrors.copyForCaller(this.lastFailure, nowNanos - this.lastFailureNanos) : chargeAttempt(nowNanos);
				if (heldBack == null) {
					mine = new Flight(nowNanos, overdueAfterNanos(this.issuer, deadline, this.requestTimeout), held, staleAllowed, this.protections);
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
		if (waitFor != null)
			return await(waitFor.future, deadline);
		Flight leader = requireNonNull(mine);
		try {
			DiscoverySnapshot<AuthorizationServerMetadata> found = fetch(deadline, leader);
			requireActive(deadline);
			boolean current;
			this.lock.lock();
			try {
				requireActive(deadline);
				current = this.flight == leader;
				if (current) {
					this.snapshot = found;
					this.protections = leader.found;
					this.lastFailure = null;
					this.consecutiveFailures = 0;
					this.flight = null;
				}
			} finally {
				this.lock.unlock();
			}
			if (!current)
				throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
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
			if (interrupted) throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
			AuthorizationServerMetadata fallback = leader.mayAnswerStale() && DiscoverySnapshot.survives(failure)
					? staleAfterFailure(deadline) : null;
			if (fallback != null) return fallback;
			throw failure;
		} catch (RuntimeException failure) {
			boolean interrupted = Thread.currentThread().isInterrupted();
			boolean callerLocal = interrupted || deadline.isExpired();
			OAuthException safe = interrupted ? OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null) : OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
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
			else leader.future.completeExceptionally(OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null));
			throw safe;
		}
	}

	// Called under lock. A backward clock step, or the end of its use, drops the document for good.
	private @Nullable DiscoverySnapshot<@NonNull AuthorizationServerMetadata> observe(@NonNull Instant now, long nowNanos) {
		boolean rollback = this.lastClock != null && now.isBefore(this.lastClock);
		this.lastClock = now;
		if (this.snapshot != null && (rollback || !this.snapshot.isUsable(now, nowNanos)))
			this.snapshot = null;
		return this.snapshot;
	}

	// Called under lock. Charges one attempt, or refuses a third one within the cooldown.
	private @Nullable OAuthException chargeAttempt(long nowNanos) {
		while (!this.attemptTimes.isEmpty()
				&& nowNanos - this.attemptTimes.peekFirst() >= this.cooldown.toNanos())
			this.attemptTimes.removeFirst();
		if (this.attemptTimes.size() >= 2)
			return OAuthTransportException.fromReason(OAuthException.Reason.ATTEMPT_LIMIT, null);
		this.attemptTimes.addLast(nowNanos);
		return null;
	}

	/** Answers the caller whose refetch failed from the document still in use, or returns null when there is none. */
	private @Nullable AuthorizationServerMetadata staleAfterFailure(@NonNull Deadline deadline) {
		DiscoverySnapshot<AuthorizationServerMetadata> held;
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

	private @NonNull AuthorizationServerMetadata serveStale(@NonNull DiscoverySnapshot<@NonNull AuthorizationServerMetadata> held,
			@NonNull Duration remaining) {
		ObserverDispatch.dispatch(this.observer, observer -> observer.didServeStaleMetadata(held.address(), remaining));
		return held.metadata();
	}

	/** The address that served the document in use no longer does, which ends that document whatever comes next. */
	private void endHeldDocument(@NonNull Flight leader) {
		leader.held = null;
		this.lock.lock();
		try {
			if (this.flight == leader) this.snapshot = null;
		} finally {
			this.lock.unlock();
		}
	}

	private static void requireActive(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted()) throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
		if (deadline.isExpired()) throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
	}

	private static @Nullable AuthorizationServerMetadata await(@NonNull CompletableFuture<@NonNull AuthorizationServerMetadata> future,
			@NonNull Deadline deadline) {
		try {
			long remaining = deadline.remainingNanos();
			if (remaining <= 0)
				throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
			requireActive(deadline);
			AuthorizationServerMetadata result = future.get(remaining, TimeUnit.NANOSECONDS);
			requireActive(deadline);
			return result;
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
		} catch (CancellationException abandoned) {
			return null;
		} catch (TimeoutException timeout) {
			throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
		} catch (ExecutionException failure) {
			requireActive(deadline);
			if (failure.getCause() instanceof OAuthException oauth) throw OAuthHttpErrors.copyForCaller(oauth);
			throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE, null);
		}
	}

	private @NonNull DiscoverySnapshot<@NonNull AuthorizationServerMetadata> fetch(@NonNull Deadline deadline, @NonNull Flight leader) {
		// A caller that can fall back to an expired document keeps half of its time for the work that needs it.
		Deadline refetchDeadline = deadline.boundedBy(Duration.ofNanos(Math.max(0, deadline.remainingNanos() / 2)));
		List<URI> candidates = candidates(this.issuer);
		OAuthException refusal = null;
		for (int position = 0; position < candidates.size(); position++) {
			URI candidate = candidates.get(position);
			try {
				UriChecks.requirePermitted(candidate, this.outboundPolicy, this.allowLoopback);
			} catch (IllegalArgumentException rejection) {
				throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
			}
			URI safe = reduced(candidate);
			ObserverDispatch.dispatch(this.observer, observer -> observer.willRequestEndpoint(OAuthEndpoint.METADATA, safe));
			long started = this.nanoTime.getAsLong();
			RawResponse response;
			try {
				response = this.exchange.execute(new HttpExchangeRequest(candidate, ResponseProfile.METADATA,
						null, Map.of(), 256 * 1_024, 16 * 1_024, this.requestTimeout),
						leader.mayAnswerStale() ? refetchDeadline : deadline);
			} catch (HttpExchangeException failure) {
				leader.callerDeadlineTimeout = failure.isCallerDeadlineTimeout();
				OAuthException mapped = OAuthHttpErrors.fromExchange(failure);
				Duration elapsed = Duration.ofNanos(this.nanoTime.getAsLong() - started);
				ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(
						OAuthEndpoint.METADATA, safe, mapped, elapsed));
				throw mapped;
			}
			long receivedNanos = this.nanoTime.getAsLong();
			Duration elapsed = Duration.ofNanos(receivedNanos - started);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didRequestEndpoint(
					OAuthEndpoint.METADATA, safe, response.status(), elapsed));
			if (hasNoDocument(response.status())) {
				if (leader.held != null && leader.held.address().equals(safe)) endHeldDocument(leader);
				if (refusal == null && !isUsualAbsence(response.status()))
					refusal = OAuthErrorResponseException.fromMetadataResponse(response.status(),
							OAuthClock.retryAfter(response, () -> OAuthClock.read(this.clock)));
				continue;
			}
			if (response.status() != 200)
				throw OAuthErrorResponseException.fromMetadataResponse(response.status(),
						OAuthClock.retryAfter(response, () -> OAuthClock.read(this.clock)));
			byte[] bytes = response.body();
			try {
				AuthorizationServerMetadataParseResult parsed = AuthorizationServerMetadata.fromJsonResult(this.issuer.toString(),
						StrictUtf8.decode(bytes));
				if (!(parsed instanceof AuthorizationServerMetadataParseResult.Succeeded success)) {
					OAuthException.Reason reason = ((AuthorizationServerMetadataParseResult.Rejected) parsed).getReason();
					if (reason == OAuthException.Reason.DOCUMENT_MALFORMED) throw OAuthResponseException.fromReason(reason);
					if (reason == OAuthException.Reason.ISSUER_MISMATCH) throw OAuthConfigurationException.fromReason(reason);
					throw OAuthValidationException.fromReason(reason);
				}
				AuthorizationServerMetadata metadata = success.getMetadata();
				for (URI endpoint : allEndpoints(metadata))
					if (!UriChecks.isPermitted(endpoint, this.outboundPolicy, this.allowLoopback))
						throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
				if (leader.previous != null && leader.previous.forbids(position, metadata, receivedNanos)) continue;
				Instant now = OAuthClock.read(this.clock);
				Duration lifetime = CacheLifetime.timeToLive(response.headers(), now, this.minimumTtl,
						this.defaultTtl, this.maximumTtl);
				leader.found = Protections.fromMetadata(position, metadata, receivedNanos + lifetime.toNanos());
				return DiscoverySnapshot.fromDocument(metadata, safe, now, receivedNanos, lifetime, this.maximumStaleness);
			} catch (EncodingException invalid) {
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			} finally {
				java.util.Arrays.fill(bytes, (byte) 0);
			}
		}
		throw refusal != null ? refusal : OAuthErrorResponseException.fromMetadataResponse(404, java.util.Optional.empty());
	}

	/** Whether a well-known address answered that it serves no document: any 4xx except 429, which asks for patience. */
	static boolean hasNoDocument(int status) { return status >= 400 && status < 500 && status != 429; }

	/** Whether a status says only that nothing is at the address, so another address's refusal explains more. */
	static boolean isUsualAbsence(int status) { return status == 404 || status == 405 || status == 410; }

	/**
	 * How long a lookup may run before other callers take it as hung: long enough to ask every address in turn within
	 * the leader's deadline, and one request timeout more.
	 */
	static long overdueAfterNanos(@NonNull URI issuer, @NonNull Deadline deadline, @NonNull Duration requestTimeout) {
		long lookup = requestTimeout.toNanos() * candidates(issuer).size();
		return Math.min(Math.max(0, deadline.remainingNanos()), lookup) + requestTimeout.toNanos();
	}

	static @NonNull List<@NonNull URI> candidates(@NonNull URI issuer) {
		String origin = issuer.getScheme() + "://" + issuer.getRawAuthority();
		String path = issuer.getRawPath() == null ? "" : issuer.getRawPath();
		String insertedPath = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
		LinkedHashSet<URI> candidates = new LinkedHashSet<>();
		candidates.add(URI.create(origin + "/.well-known/oauth-authorization-server" + insertedPath));
		candidates.add(URI.create(origin + "/.well-known/openid-configuration" + insertedPath));
		candidates.add(URI.create(issuer.toASCIIString() + (path.endsWith("/") ? "" : "/")
				+ ".well-known/openid-configuration"));
		return List.copyOf(candidates);
	}

	static @NonNull List<@NonNull URI> allEndpoints(@NonNull AuthorizationServerMetadata metadata) {
		List<URI> endpoints = new ArrayList<>();
		metadata.getBrowserAuthorizationEndpoint().ifPresent(endpoints::add);
		metadata.getPushedAuthorizationRequestEndpoint().ifPresent(endpoints::add);
		metadata.getDeviceAuthorizationEndpoint().ifPresent(endpoints::add);
		endpoints.add(metadata.getTokenEndpoint());
		metadata.getRevocationEndpoint().ifPresent(endpoints::add);
		metadata.getJwksUri().ifPresent(endpoints::add);
		metadata.getIntrospectionEndpoint().ifPresent(endpoints::add);
		return endpoints;
	}

	static @NonNull URI reduced(@NonNull URI uri) {
		String authority = uri.getRawAuthority();
		if (authority == null)
			throw new IllegalArgumentException("An endpoint URI needs an authority.");
		int userInfoEnd = authority.lastIndexOf('@');
		if (userInfoEnd >= 0)
			authority = authority.substring(userInfoEnd + 1);
		return URI.create(uri.getScheme() + "://" + authority
				+ (uri.getRawPath() == null ? "" : uri.getRawPath()));
	}

	/**
	 * What this client enforces only because the last accepted document announced it: the callback's {@code iss}
	 * parameter and pushed authorization requests. While these last, a document found only after an earlier address
	 * stopped answering may not drop either one. They outlive the document's own use, and do not depend on
	 * {@code discoveryMaximumStaleness}, so that choosing zero cannot weaken them.
	 */
	private record Protections(int position, boolean callbackIssuer, boolean pushedRequests, long untilNanos) {
		static @NonNull Protections fromMetadata(int position, @NonNull AuthorizationServerMetadata metadata, long expiresNanos) {
			return new Protections(position, metadata.isAuthorizationResponseIssuerSupported(),
					metadata.isPushedAuthorizationRequestsRequired(),
					expiresNanos + Limits.DISCOVERY_MAXIMUM_STALENESS.getCapDuration().toNanos());
		}

		boolean forbids(int position, @NonNull AuthorizationServerMetadata metadata, long nowNanos) {
			return position > this.position && nowNanos - this.untilNanos < 0
					&& ((this.callbackIssuer && !metadata.isAuthorizationResponseIssuerSupported())
					|| (this.pushedRequests && !metadata.isPushedAuthorizationRequestsRequired()));
		}
	}
	private static final class Flight {
		private final CompletableFuture<AuthorizationServerMetadata> future = new CompletableFuture<>();
		private final long startedNanos;
		private final long overdueAfterNanos;
		private final boolean staleAllowed;
		private final @Nullable Protections previous;
		// Written and read only by this flight's leader.
		private @Nullable DiscoverySnapshot<@NonNull AuthorizationServerMetadata> held;
		private @Nullable Protections found;
		private boolean callerDeadlineTimeout;
		private Flight(long startedNanos, long overdueAfterNanos, @Nullable DiscoverySnapshot<@NonNull AuthorizationServerMetadata> held,
				boolean staleAllowed, @Nullable Protections previous) {
			this.startedNanos = startedNanos;
			this.overdueAfterNanos = overdueAfterNanos;
			this.held = held;
			this.staleAllowed = staleAllowed;
			this.previous = previous;
		}
		private boolean mayAnswerStale() { return this.staleAllowed && this.held != null; }
	}
}
