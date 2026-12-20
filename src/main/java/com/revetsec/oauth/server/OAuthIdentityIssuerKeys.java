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
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.CacheLifetime;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeRequest;
import com.revetsec.internal.http.PinnedHttpsTransport;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.ResponseProfile;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.internal.jwks.RemoteKeySourceAccess;
import com.revetsec.jose.JwksSource;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicReference;
import static java.util.Objects.requireNonNull;

/**
 * The keys of identity providers that bring no key source of their own, found through their discovery documents. Customers
 * choose these addresses, so every fetch uses the pinned transport with the application's resolver.
 * <p>
 * An entry of the bounded cache is made only for an issuer that the
 * application has just said it trusts, never for one that a request merely names.
 */
final class OAuthIdentityIssuerKeys {
 @FunctionalInterface interface Transport {
  @NonNull RawResponse fetch(@NonNull URI uri, @NonNull ResponseProfile profile, @NonNull Deadline deadline) throws HttpExchangeException;
 }
 private final @Nullable Transport transport;
 private final @NonNull OutboundUriPolicy outbound;
 private final @NonNull Clock clock;
 private final @NonNull Duration requestTimeout, totalDeadline;
 /**
  * A fetch that had this long and got no answer shows that the provider is down, and expired keys may take its place: the
  * request timeout, or half of the total deadline if that is less. A fetch that began with less time, because the client or the
  * provider's other document took long, says nothing about the provider.
  */
 private final @NonNull Duration enoughTime;
 private final @NonNull Semaphore fetches;
 private final @NonNull OAuthKeySourceCache<@NonNull String> sources;
 /** @param transport null for the pinned driver */
 OAuthIdentityIssuerKeys(@NonNull OAuthIdentityAssertionPolicy policy, @NonNull OutboundUriPolicy outbound, @NonNull Clock clock,
   @NonNull Duration requestTimeout, @NonNull Duration totalDeadline, @Nullable Transport transport) {
  this.outbound = requireNonNull(outbound); this.clock = requireNonNull(clock);
  this.requestTimeout = requireNonNull(requestTimeout); this.totalDeadline = requireNonNull(totalDeadline);
  Duration half = totalDeadline.dividedBy(2); this.enoughTime = requestTimeout.compareTo(half) < 0 ? requestTimeout : half;
  this.fetches = new Semaphore(policy.getMaximumConcurrentFetches(), true); this.sources = new OAuthKeySourceCache<>(policy.getMaximumCachedKeySets());
  this.transport = transport != null ? transport : policy.getAddressResolver().<Transport>map(resolver -> (uri, profile, deadline) ->
   PinnedHttpsTransport.fetch(uri, profile, resolver::resolve, Limits.CIMD_MAXIMUM_RESOLVED_ADDRESSES.getDefaultIntValue(),
    Limits.AS_IDENTITY_ISSUER_RESPONSE_BYTES.getDefaultIntValue(), this.requestTimeout, deadline)).orElse(null);
 }
 /** The keys of an issuer that the application trusts. Nothing is fetched here. */
 @NonNull JwksSource keys(@NonNull String issuer) {
  Transport selected = this.transport;
  // The application trusts this issuer, so it has to say how its keys can be reached.
  if (selected == null) throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.CONFIGURATION);
  return this.sources.get(issuer, name -> {
   URI location;
   try {
    if (name.indexOf('?') >= 0) throw OAuthServerConfiguration.invalid();
    location = address((name.endsWith("/") ? name.substring(0, name.length() - 1) : name) + "/.well-known/openid-configuration");
   } catch (IllegalArgumentException unusable) { throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.CONFIGURATION); }
   // The operation's deadline bounds both fetches together; each of them is bounded by the request timeout as well.
   return RemoteKeySourceAccess.get().remoteSource(location, HttpExchange.fromTransport(new Discovered(name, selected)::fetch, this.outbound), this.clock,
    this.totalDeadline, Limits.AS_IDENTITY_ISSUER_RESPONSE_BYTES.getDefaultIntValue(), RemoteKeySourceAccess.StaleKeys.TEMPORARY_FAILURES_ONLY);
  });
 }
 private @NonNull URI address(@NonNull String value) {
  URI uri = OAuthClientMetadataUri.wellFormed(value, OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
  if (!this.outbound.permits(uri)) throw OAuthServerConfiguration.invalid();
  return uri;
 }
 private record Discovery(@NonNull URI keys, @NonNull Instant fetched, @NonNull Instant expires) {}
 /**
  * Answers a request for the key set of one issuer: it reads the discovery document, unless a current one is at hand, and then the
  * key set that the document names. The key cache around it lets one request at a time do this. If the time ran out before the
  * keys arrived, a document that was just read stays until it expires, so that the next attempt may need the keys only.
  */
 private final class Discovered {
  private final @NonNull String issuer;
  private final @NonNull Transport transport;
  private final @NonNull AtomicReference<@Nullable Discovery> discovery = new AtomicReference<>();
  private Discovered(@NonNull String issuer, @NonNull Transport transport) { this.issuer = issuer; this.transport = transport; }
  @NonNull RawResponse fetch(@NonNull HttpExchangeRequest request, @NonNull Deadline deadline) throws HttpExchangeException {
   Discovery current = this.discovery.get(); Instant now = OAuthIdentityIssuerKeys.this.clock.instant(); boolean justRead = false;
   if (current == null || now.isBefore(current.fetched()) || !now.isBefore(current.expires())) {
    // Whatever the answer is, an expired document does not come back, not even if this clock is set back.
    if (current != null) this.discovery.compareAndSet(current, null);
    RawResponse document = get(request.uri(), ResponseProfile.METADATA, deadline);
    if (!document.isSuccessful()) return document;
    current = read(document, OAuthIdentityIssuerKeys.this.clock.instant()); this.discovery.set(current); justRead = true;
   }
   boolean keep = false;
   try {
    RawResponse keys = get(current.keys(), ResponseProfile.JWKS, deadline);
    keep = keys.isSuccessful(); return keys;
   } catch (HttpExchangeException failure) {
    keep = failure.getKind() == HttpExchangeException.Kind.INTERRUPTED || (justRead && failure.getKind() == HttpExchangeException.Kind.TIMEOUT); throw failure;
   }
   // The keys may have moved, so after any other failure the next attempt reads the document again.
   finally { if (!keep) this.discovery.compareAndSet(current, null); }
  }
  private @NonNull RawResponse get(@NonNull URI uri, @NonNull ResponseProfile profile, @NonNull Deadline deadline) throws HttpExchangeException {
   return OAuthKeyFetch.run(OAuthIdentityIssuerKeys.this.fetches, OAuthIdentityIssuerKeys.this.enoughTime, deadline,
    bounded -> this.transport.fetch(uri, profile, bounded));
  }
  private @NonNull Discovery read(@NonNull RawResponse response, @NonNull Instant received) throws HttpExchangeException {
   byte[] body = response.body();
   try {
    if (!(JsonCodec.parse(body, JsonLimits.protocolDocument(Limits.AS_IDENTITY_ISSUER_RESPONSE_BYTES.getDefaultIntValue())) instanceof JsonObject document)
      || !this.issuer.equals(text(document, "issuer"))) throw wrong();
    URI keys = address(requireNonNull(text(document, "jwks_uri")));
    Duration lifetime = CacheLifetime.timeToLive(response.headers(), received, Limits.JWKS_MINIMUM_TIME_TO_LIVE.getDefaultDuration(),
     Limits.JWKS_DEFAULT_TIME_TO_LIVE.getDefaultDuration(), Limits.JWKS_MAXIMUM_TIME_TO_LIVE.getDefaultDuration());
    return new Discovery(keys, received, received.plus(lifetime));
   } catch (JsonParseException | RuntimeException failure) { throw wrong(); }
   finally { Arrays.fill(body, (byte) 0); }
  }
  private static @Nullable String text(@NonNull JsonObject document, @NonNull String member) {
   JsonValue value = document.getMembers().get(member);
   return value instanceof JsonString string ? string.getValue() : null;
  }
  /** The key source reports this as a malformed answer, not as an unreachable site. */
  private static @NonNull HttpExchangeException wrong() { return new HttpExchangeException(HttpExchangeException.Kind.FRAMING); }
 }
}
