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

import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static com.revetsec.oauth.server.OAuthIdentityAssertionFixture.*;
import static com.revetsec.oauth.server.OAuthServerException.Reason.IDENTITY_ISSUER_UNAVAILABLE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.KEY_OR_SIGNATURE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Recovery from outages, slow requests, moved key addresses and clock corrections through the public token endpoint.
 * The tests about time use a provider that really takes it, because the deadline of a request does not follow the test clock.
 */
@Timeout(60)
final class OAuthIdentityIssuerKeyRecoveryTests {
 private static final String MOVED = PROVIDER_KEYS + "/new";
 private static final Map<String, List<String>> MINUTE = Map.of("Cache-Control", List.of("max-age=60"));
 private final OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();

 private static @NonNull ClientAssertionFixture newKey(@NonNull OAuthIdentityAssertionFixture f) {
  return f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next");
 }

 private static @NonNull OAuthIdentityAssertionFixture timeoutThenMove() {
  OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
  f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, PROVIDER_KEYS), MINUTE));
  f.web.put(PROVIDER_KEYS, () -> { throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); });
  f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
  f.advance(Duration.ofMinutes(2)); f.fetched.clear();
  f.serve(DISCOVERY, discovery(PROVIDER, MOVED));
  f.serve(MOVED, ClientAssertionFixture.keySet(ATTACKER, "next"));
  return f;
 }

 /** Whatever the old address serves, it is not asked once the document that named it has expired. */
 @Test void expiredDocumentIsReadAgainBeforeAnyKeyIsFetched() throws HttpExchangeException {
  for (String old : List.of(ClientAssertionFixture.keySet(KEY, "provider-key"), "{}")) {
   OAuthIdentityAssertionFixture f = timeoutThenMove(); f.serve(PROVIDER_KEYS, old);
   f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED);
   assertEquals(List.of(DISCOVERY, MOVED), f.fetched); f.fetched.clear();
   f.issued(newKey(f)); assertEquals(List.of(), f.fetched);
  }
 }

 @Test void discoveryRefusalSurvivesSmallWorkerClockCorrection() {
  AtomicInteger lag = new AtomicInteger();
  f.server = f.builder().clock(new Clock() {
   @Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
   @Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
   @Override public @NonNull Instant instant() { return f.store.authorityNow.minusSeconds(lag.get()); }
  }).build();
  f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, PROVIDER_KEYS), MINUTE));
  f.web.put(PROVIDER_KEYS, () -> response(200, ClientAssertionFixture.keySet(KEY, "provider-key"), MINUTE));
  f.issued(f.assertion()); f.advance(Duration.ofSeconds(60)); f.fetched.clear();
  f.web.put(DISCOVERY, () -> response(410, "", Map.of()));
  f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
  assertEquals(List.of(DISCOVERY), f.fetched); f.fetched.clear();
  lag.set(2); f.advance(Duration.ofSeconds(1));
  f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
  assertEquals(List.of(DISCOVERY), f.fetched);
 }

 /**
  * A server whose requests last at most {@code total}, and each fetch at most {@code each}. Once {@code started}, looking up
  * the client named "client" takes {@code lookup}, and each address takes its time from {@code needs}.
  */
 private void timed(long total, long each, long lookup, @NonNull Map<@NonNull String, @NonNull Long> needs, @NonNull AtomicBoolean started) {
  f.clients.put("fast", client("fast").build());
  f.server = f.builder().totalDeadline(Duration.ofMillis(total)).requestTimeout(Duration.ofMillis(each)).clientRepository((id, budget) -> {
   if (started.get() && id.equals("client")) pause(lookup);
   return Optional.ofNullable(f.clients.get(id));
  }).identityIssuerTransport((uri, profile, deadline) -> {
   String address = uri.toString(); f.fetched.add(address);
   long available = Math.min(each, deadline.remaining().toMillis()), needed = started.get() ? needs.getOrDefault(address, 0L) : 0;
   if (needed >= available) { pause(available + 1); throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); }
   pause(needed); return Objects.requireNonNull(f.web.get(address)).get();
  }).build();
  f.web.put(PROVIDER_KEYS, () -> response(200, ClientAssertionFixture.keySet(KEY, "provider-key"), MINUTE));
  f.issued(f.assertion()); f.advance(Duration.ofHours(1)); f.fetched.clear(); started.set(true);
 }
 private void replaceKey() { f.web.put(PROVIDER_KEYS, () -> response(200, ClientAssertionFixture.keySet(ATTACKER, "next"), MINUTE)); }
 private @NonNull Map<@NonNull String, @NonNull String> fast(@NonNull ClientAssertionFixture assertion) {
  return fields(assertion.claim("client_id", "fast").signed(), "client_id", "fast");
 }

 /** Looking up a client takes time in every real application. That must not turn the outage of a provider into an outage of the issuer. */
 @Test void expiredKeysAnswerDuringAnOutageAlthoughTheClientTookTime() {
  for (String down : List.of(DISCOVERY, PROVIDER_KEYS)) for (long lookup : List.of(20L, 400L)) {
   OAuthIdentityIssuerKeyRecoveryTests test = new OAuthIdentityIssuerKeyRecoveryTests(); OAuthIdentityAssertionFixture f = test.f;
   test.timed(3000, 1500, lookup, Map.of(down, Long.MAX_VALUE), new AtomicBoolean());
   for (int i = 0; i < 3; i++) f.issued(f.assertion());
   assertEquals(1, f.fetched.stream().filter(down::equals).count(), "only the first request waited");
  }
 }

 /** A request timeout shorter than half of the total deadline is all that a provider needs to have had. */
 @Test void requestTimeoutIsEnoughTimeWhenItIsTheShorterLimit() {
  timed(4000, 1000, 2500, Map.of(PROVIDER_KEYS, Long.MAX_VALUE), new AtomicBoolean());
  f.issued(f.assertion()); f.issued(f.assertion());
  assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
 }

 /** Each of the two fetches has its own time, so a slow document does not hide that the keys never come. */
 @Test void expiredKeysAnswerAlthoughTheDocumentWasSlow() {
  timed(3000, 1500, 0, Map.of(DISCOVERY, 700L, PROVIDER_KEYS, Long.MAX_VALUE), new AtomicBoolean());
  f.issued(f.assertion()); f.issued(f.assertion());
  assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
 }

 /** The client and the document left the keys too little time to show that the provider is down. The next request needs the keys only. */
 @Test void outageThatARequestCannotJudgeCostsThatRequestOnly() {
  timed(3000, 1500, 700, Map.of(DISCOVERY, 1200L, PROVIDER_KEYS, Long.MAX_VALUE), new AtomicBoolean());
  f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
  assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched); f.fetched.clear();
  f.issued(f.assertion()); f.issued(f.assertion());
  assertEquals(List.of(PROVIDER_KEYS), f.fetched);
 }

 /** The two documents together need more than half of the request. Expired keys must not outlive their replacement because of that. */
 @Test void slowProviderDoesNotKeepAReplacedKeyAlive() {
  timed(3600, 1800, 0, Map.of(DISCOVERY, 1100L, PROVIDER_KEYS, 1100L), new AtomicBoolean()); replaceKey();
  f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED);
  f.issued(newKey(f)); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
 }

 /** The provider is healthy but needs most of its time. A client that was slow does not take any of it away. */
 @Test void slowClientLeavesTheProviderItsTime() {
  timed(4000, 2000, 1500, Map.of(PROVIDER_KEYS, 1400L), new AtomicBoolean()); replaceKey();
  f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED);
  f.issued(fast(newKey(f))); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
 }

 /** Here the client left less time than the provider needs. That request fails, and the next one is not affected. */
 @Test void oneRequestWithTooLittleTimeLeftAffectsNoOtherClient() {
  timed(4000, 2000, 2700, Map.of(DISCOVERY, 0L, PROVIDER_KEYS, 1500L), new AtomicBoolean()); replaceKey();
  f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE); f.fetched.clear();
  f.refused(fast(f.assertion()), OAuthServerException.Reason.INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION " + KEY_OR_SIGNATURE);
  f.issued(fast(newKey(f))); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
 }
}
