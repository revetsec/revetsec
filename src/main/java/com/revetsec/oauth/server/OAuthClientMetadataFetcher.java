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

import com.revetsec.OutboundUriPolicy;
import com.revetsec.StateSealer;
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.ClientMetadataFreshness;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeRequest;
import com.revetsec.internal.http.PinnedHttpsTransport;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.ResponseProfile;
import com.revetsec.internal.jwks.RemoteKeySourceAccess;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.concurrent.atomic.AtomicReference;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INFRASTRUCTURE;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.UNKNOWN_CLIENT;

/** Synchronous optional reuse/fetch coordination, outside authoritative transactions; owns no threads. */
final class OAuthClientMetadataFetcher {
 @FunctionalInterface interface Transport {
  @NonNull RawResponse fetch(@NonNull URI uri, @NonNull Deadline deadline) throws HttpExchangeException;
  /** The same for a key set, which may be larger. */
  default @NonNull RawResponse fetchKeys(@NonNull URI uri, @NonNull Deadline deadline) throws HttpExchangeException { return fetch(uri, deadline); }
 }
 private static final class PinnedTransport implements Transport {
  private final @NonNull OAuthClientMetadataPolicy policy;
  private final @NonNull Duration requestTimeout;
  private PinnedTransport(@NonNull OAuthClientMetadataPolicy policy, @NonNull Duration requestTimeout) {
   this.policy=requireNonNull(policy);this.requestTimeout=requireNonNull(requestTimeout);
   if(requestTimeout.isNegative() || requestTimeout.isZero()) throw OAuthServerConfiguration.invalid();
  }
  @Override public @NonNull RawResponse fetch(@NonNull URI uri, @NonNull Deadline deadline) throws HttpExchangeException {
   return PinnedHttpsTransport.fetch(uri,this.policy.getAddressResolver().orElseThrow()::resolve,
    this.policy.getMaximumResolvedAddresses(),this.policy.getMaximumDocumentBytes(),this.requestTimeout,deadline);
  }
  @Override public @NonNull RawResponse fetchKeys(@NonNull URI uri, @NonNull Deadline deadline) throws HttpExchangeException {
   return PinnedHttpsTransport.fetch(uri,ResponseProfile.JWKS,this.policy.getAddressResolver().orElseThrow()::resolve,
    this.policy.getMaximumResolvedAddresses(),Limits.CIMD_KEY_SET_BYTES.getDefaultIntValue(),this.requestTimeout,deadline);
  }
 }
 private final @NonNull OAuthClientMetadataPolicy policy;
 private final @NonNull OAuthClientMetadataCache cache;
 private final @NonNull OAuthClientMetadataCacheCodec codec;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull OutboundUriPolicy outbound;
 private final @NonNull Clock clock;
 private final @NonNull Transport transport;
 private final boolean nativeLoopback, localhost, localhostAnyPort;
 private final @NonNull Set<@NonNull JwsAlgorithm> assertionAlgorithms;
 private final @NonNull Duration requestTimeout;
 private final @NonNull HttpExchange keyExchange;
 /** One source for each key-set address. */
 private final @NonNull OAuthKeySourceCache<@NonNull URI> keySources = new OAuthKeySourceCache<>(Limits.CIMD_CACHED_KEY_SETS.getDefaultIntValue());
 private final @NonNull Semaphore fetches;
 private final @NonNull Semaphore authorizationFetches;
 private final @NonNull AtomicReference<@Nullable Instant> observedTime = new AtomicReference<>();
 OAuthClientMetadataFetcher(@NonNull String issuer, @NonNull StateSealer sealer, @NonNull OAuthClientMetadataPolicy policy,
   @NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhost,
   @NonNull OutboundUriPolicy outbound, @NonNull Clock clock, @NonNull Duration requestTimeout) {
  this(issuer, sealer, policy, limits, nativeLoopback, localhost, false, outbound, clock, requestTimeout);
 }
 OAuthClientMetadataFetcher(@NonNull String issuer, @NonNull StateSealer sealer, @NonNull OAuthClientMetadataPolicy policy,
   @NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhost, boolean localhostAnyPort,
   @NonNull OutboundUriPolicy outbound, @NonNull Clock clock, @NonNull Duration requestTimeout) {
  this(issuer, sealer, policy, limits, nativeLoopback, localhost, localhostAnyPort, outbound, clock, requestTimeout, new PinnedTransport(policy,requestTimeout), Set.of());
 }
 // Package-private deterministic transport seam; production constructor always selects the pinned driver.
 OAuthClientMetadataFetcher(@NonNull String issuer, @NonNull StateSealer sealer, @NonNull OAuthClientMetadataPolicy policy,
   @NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhost,
   @NonNull OutboundUriPolicy outbound, @NonNull Clock clock, @NonNull Transport transport) {
  this(issuer, sealer, policy, limits, nativeLoopback, localhost, false, outbound, clock, transport);
 }
 OAuthClientMetadataFetcher(@NonNull String issuer, @NonNull StateSealer sealer, @NonNull OAuthClientMetadataPolicy policy,
   @NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhost, boolean localhostAnyPort,
   @NonNull OutboundUriPolicy outbound, @NonNull Clock clock, @NonNull Transport transport) {
  this(issuer, sealer, policy, limits, nativeLoopback, localhost, localhostAnyPort, outbound, clock, Limits.AS_REQUEST_TIMEOUT.getDefaultDuration(), transport, Set.of());
 }
 /**
  * @param transport null for the pinned driver
  * @param assertionAlgorithms the algorithms this issuer accepts for client assertions; empty if every document client is public
  */
 OAuthClientMetadataFetcher(@NonNull String issuer, @NonNull StateSealer sealer, @NonNull OAuthClientMetadataPolicy policy,
   @NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhost, boolean localhostAnyPort,
   @NonNull OutboundUriPolicy outbound, @NonNull Clock clock, @NonNull Duration requestTimeout, @Nullable Transport transport,
   @NonNull Set<@NonNull JwsAlgorithm> assertionAlgorithms) {
  this.policy = requireNonNull(policy); this.limits = requireNonNull(limits);
  this.assertionAlgorithms = Set.copyOf(assertionAlgorithms); this.requestTimeout = requireNonNull(requestTimeout);
  this.codec = new OAuthClientMetadataCacheCodec(issuer, sealer, policy, limits, nativeLoopback, localhost, localhostAnyPort, this.assertionAlgorithms);
  this.cache = policy.cacheForEngine(); this.nativeLoopback = nativeLoopback; this.localhost = localhost; this.localhostAnyPort = localhostAnyPort;
  this.outbound = requireNonNull(outbound); this.clock = requireNonNull(clock);
  this.transport = transport == null ? new PinnedTransport(policy, requestTimeout) : transport;
  this.keyExchange = HttpExchange.fromTransport(this::fetchKeys, outbound);
  int maximum = policy.getMaximumConcurrentFetches();
  this.fetches = new Semaphore(maximum, true);
  // Keep one engine-wide fetch slot available to credential transitions when the configured bound permits it.
  this.authorizationFetches = new Semaphore(Math.max(1, maximum - 1), true);
 }
 /** For a sign-in, which anyone can start. */
 @NonNull OAuthClientMetadataDocument reusable(@NonNull String clientId, @NonNull Deadline deadline) {
  return retrieve(clientId, deadline, false, false, () -> true).orElseThrow();
 }
 /** For a request that something already vouches for, and for which a document is current as long as it is fresh. */
 @NonNull Optional<@NonNull OAuthClientMetadataDocument> reusableIfEligible(@NonNull String clientId, @NonNull Deadline deadline,
   @NonNull BooleanSupplier admission) {
  return retrieve(clientId, deadline, false, true, admission);
 }
 // A bypass returns admitted metadata, not a transferable credential-transition capability.
 @NonNull OAuthClientMetadataDocument fresh(@NonNull String clientId, @NonNull Deadline deadline) { return freshIfEligible(clientId, deadline, () -> true).orElseThrow(); }
 @NonNull Optional<@NonNull OAuthClientMetadataDocument> freshIfEligible(@NonNull String clientId, @NonNull Deadline deadline,
   @NonNull BooleanSupplier admission) {
  Optional<OAuthClientMetadataDocument> fresh;
  try { fresh = retrieve(clientId, deadline, true, true, admission); }
  catch (OAuthServerAdmissionFailure failure) {
   // The client's host answered, but no longer with a document that the cached copy could stand for.
   if (failure.reason() == INVALID_CLIENT) dropCached(clientId, null, deadline);
   throw failure;
  }
  if (fresh.isPresent()) dropCached(clientId, fresh.orElseThrow(), deadline);
  return fresh;
 }
 /**
  * How the client of this document must authenticate. Nothing is fetched here: a key set is fetched only when an assertion
  * is checked with it.
  * @param known whether a live code or token vouched for the request. Anyone can start a sign-in, and that must not push the
  * keys of other clients out of the bounded cache.
  */
 @NonNull OAuthServerClientAuthentication authentication(@NonNull OAuthClientMetadataDocument document, boolean known) {
  OAuthClientMetadataDocument.Keys keys = document.keys();
  if (keys == null) return OAuthServerClientAuthentication.publicClientInstance();
  JwksSource source = keys.inline();
  if (source == null) { URI uri = requireNonNull(keys.uri()); source = known ? this.keySources.get(uri, this::keySource) : keySource(uri); }
  return OAuthServerClientAuthentication.fromJwksSource(source, keys.algorithm());
 }
 private @NonNull JwksSource keySource(@NonNull URI uri) {
  // Twice the time of one fetch, so that waiting for a slot does not count against it. The operation's deadline still applies.
  return RemoteKeySourceAccess.get().remoteSource(uri, this.keyExchange, this.clock, this.requestTimeout.multipliedBy(2),
   Limits.CIMD_KEY_SET_BYTES.getDefaultIntValue(), RemoteKeySourceAccess.StaleKeys.NEVER);
 }
 /** Key sets use the same transport and share the same fetch slots as documents. */
 private @NonNull RawResponse fetchKeys(@NonNull HttpExchangeRequest request, @NonNull Deadline deadline) throws HttpExchangeException {
  return OAuthKeyFetch.run(this.fetches, this.requestTimeout, deadline, bounded -> this.transport.fetchKeys(request.uri(), bounded));
 }
 /** Removes a cached copy that the fresh answer contradicts, so that the next consent page shows the current document. */
 private void dropCached(@NonNull String clientId, @Nullable OAuthClientMetadataDocument fresh, @NonNull Deadline deadline) {
  OAuthClientMetadataCacheKey key = this.codec.key(clientId);
  try {
   Optional<OAuthClientMetadataCacheEntry> cached = requireNonNull(this.cache.read(key, remaining(deadline)));
   if (cached.isEmpty() || (fresh != null && this.codec.authenticated(clientId, cached.orElseThrow()).filter(entry -> fresh.sameAs(entry.document())).isPresent())) return;
   // Only the version just read is removed, never a replacement stored in the meantime.
   requireNonNull(this.cache.compareAndSet(key, cached.orElseThrow().getVersion(), null, remaining(deadline)));
  }
  catch (OAuthClientMetadataCacheException failure) { interrupted(failure); }
  catch (RuntimeException failure) { /* Optional cache fault; the copy then lasts until it expires. */ }
 }
 /**
  * @param bypass ignore a cached copy, and leave the cache alone
  * @param vouched whether the request may use the last fetch slot, which is kept from sign-ins
  */
 private @NonNull Optional<@NonNull OAuthClientMetadataDocument> retrieve(@NonNull String clientId, @NonNull Deadline deadline,
   boolean bypass, boolean vouched, @NonNull BooleanSupplier admission) {
  remaining(deadline); URI uri;
  try { uri = OAuthClientMetadataUri.clientId(clientId, this.policy, this.limits.clientIdLength); }
  catch (IllegalArgumentException failure) { throw fail(UNKNOWN_CLIENT); }
  if (!this.outbound.permits(uri)) throw fail(UNKNOWN_CLIENT);
  // Local credential facts authorize only spending fetch capacity, never an issuance or revocation.
  if (!admission.getAsBoolean()) { remaining(deadline); return Optional.empty(); }
  OAuthClientMetadataCacheKey key = this.codec.key(clientId);
  ClockSample started = observeTime(deadline); Instant before = started.current(); boolean rollback = started.rollback();
  Optional<OAuthClientMetadataCacheEntry> old = Optional.empty(); boolean observed = false;
  if (!bypass) {
   try { old = requireNonNull(this.cache.read(key, remaining(deadline))); observed = true; }
   catch (OAuthClientMetadataCacheException failure) { interrupted(failure); }
   catch (RuntimeException failure) { /* Optional cache fault; no backend diagnostics escape. */ }
   remaining(deadline); ClockSample checkedTime = observeTime(deadline); Instant checked = checkedTime.current(); rollback |= checkedTime.rollback();
   if (!rollback && old.isPresent()) {
    Optional<OAuthClientMetadataCacheCodec.Cached> cached = this.codec.open(clientId, old.get(), checked);
    if (cached.isPresent()) { remaining(deadline); ClockSample releaseTime = observeTime(deadline); Instant released = releaseTime.current();
     rollback |= releaseTime.rollback();
     if (!rollback && !released.isBefore(checked) && released.isBefore(cached.get().expiresAt())) return Optional.of(cached.get().document());
    }
   }
  }
  remaining(deadline);
  boolean authorizationPermit = false, fetchPermit = false;
  try {
   if (!vouched) {
    acquire(this.authorizationFetches, deadline); authorizationPermit = true;
   }
   acquire(this.fetches, deadline); fetchPermit = true;
   remaining(deadline); RawResponse response;
   try { response = requireNonNull(this.transport.fetch(uri, deadline)); }
   catch (HttpExchangeException | RuntimeException failure) { throw fail(INFRASTRUCTURE); }
   remaining(deadline); ClockSample fetched = observeTime(deadline); Instant fetchedAt = fetched.first();
   rollback |= fetched.rollback() || fetchedAt.isBefore(before);
   checkResponseStatus(response.status());
   byte[] body = response.body();
   try {
    OAuthClientMetadataDocument document = OAuthClientMetadataDocument.parse(clientId, body, this.policy,
      this.limits, this.nativeLoopback, this.localhost, this.localhostAnyPort, this.assertionAlgorithms);
    Duration ttl = ClientMetadataFreshness.remaining(response, fetchedAt, this.policy.getMaximumFreshness());
    boolean newer = old.flatMap(entry -> this.codec.authenticatedFetchedAt(clientId, entry))
      .map(time -> time.isAfter(fetchedAt)).orElse(false);
    if (!bypass && observed && !rollback && !newer) {
     ClockSample publication = observeTime(deadline);
     if (publication.rollback() || publication.current().isBefore(fetchedAt)) return Optional.of(document);
     OAuthClientMetadataCacheEntry replacement = null;
     if (!ttl.isZero()) {
      try { Instant expires = Instant.ofEpochSecond(fetchedAt.plus(ttl).getEpochSecond());
       if (publication.current().isBefore(expires)) replacement = this.codec.seal(clientId, body, fetchedAt, expires);
      } catch (IllegalArgumentException | IllegalStateException | java.time.DateTimeException | ArithmeticException failure) { /* Successful fetch may skip optional storage. */ }
     }
     // CAS is against the pre-fetch observation only: a slow older fetch cannot replace any intervening write.
     // Invalid/no-reuse success deletes only that observed version, never a concurrent replacement.
     if (old.isPresent() || replacement != null) {
      try { if (!requireNonNull(this.cache.compareAndSet(key, old.map(OAuthClientMetadataCacheEntry::getVersion).orElse(null), replacement, remaining(deadline)))) remaining(deadline); }
      catch (OAuthClientMetadataCacheException failure) { interrupted(failure); }
      catch (RuntimeException failure) { /* Optional write may have applied; never retry blindly. */ }
     }
    }
    remaining(deadline); observeTime(deadline); return Optional.of(document);
   } finally { Arrays.fill(body, (byte)0); }
  } finally {
   if (fetchPermit) this.fetches.release();
   if (authorizationPermit) this.authorizationFetches.release();
  }
 }
 // CIMD is anonymous: protected, refused, missing or gone metadata rejects this client identity.
 // Other statuses remain unavailable; no response grants a redirect, credential retry or fallback.
 private static void checkResponseStatus(int status) {
  if (status == 200) return;
  if (status == 401 || status == 403 || status == 404 || status == 410) throw fail(INVALID_CLIENT);
  throw fail(INFRASTRUCTURE);
 }
 private static void acquire(@NonNull Semaphore semaphore, @NonNull Deadline deadline) {
  try {
   if (!semaphore.tryAcquire(remaining(deadline).toNanos(), TimeUnit.NANOSECONDS)) throw fail(INFRASTRUCTURE);
  } catch (InterruptedException interrupted) {
   Thread.currentThread().interrupt(); throw fail(INFRASTRUCTURE);
  }
 }
 private @NonNull Instant now(@NonNull Deadline deadline) {
  remaining(deadline);
  try { Instant result = requireNonNull(this.clock.instant()); remaining(deadline); return result; }
  catch (RuntimeException failure) { throw fail(INFRASTRUCTURE); }
 }
 private record ClockSample(@NonNull Instant first, @NonNull Instant current, boolean rollback) {}
 private @NonNull ClockSample observeTime(@NonNull Deadline deadline) {
  @Nullable Instant first = null;
  for (;;) {
   Instant previous = this.observedTime.get();
   Instant sampled = now(deadline);
   if (first == null) first = sampled;
   boolean rollback = sampled.isBefore(first) || (previous != null && sampled.isBefore(previous));
   Instant highest = first;
   if (previous != null && previous.isAfter(highest)) highest = previous;
   if (sampled.isAfter(highest)) highest = sampled;
   // A competing publication invalidates this ordering observation, not the clock. Resample outside locks.
   if (this.observedTime.compareAndSet(previous, highest)) return new ClockSample(first, sampled, rollback);
  }
 }
 private static void interrupted(@NonNull OAuthClientMetadataCacheException failure) {
  if (failure.getReason() == OAuthClientMetadataCacheException.Reason.INTERRUPTED) {
   Thread.currentThread().interrupt(); throw fail(INFRASTRUCTURE);
  }
 }
 private static @NonNull Duration remaining(@NonNull Deadline deadline) { return OAuthServerClientAdmission.remaining(deadline); }
 private static @NonNull OAuthServerAdmissionFailure fail(OAuthServerAdmissionFailure.@NonNull Reason reason) { return OAuthServerClientAdmission.failure(reason); }
}
