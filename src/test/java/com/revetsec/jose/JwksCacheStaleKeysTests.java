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

package com.revetsec.jose;

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeException.Kind;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.jose.KeySelection;
import com.revetsec.internal.jwks.RemoteKeySourceAccess.StaleKeys;
import com.revetsec.jose.JwksUnavailableException.Reason;
import com.revetsec.testing.TestClock;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * When expired keys of other sites may still answer: the {@link StaleKeys} policies of the key set cache. The server here
 * is a script, and the clock moves only when a test moves it.
 */
@Timeout(60)
final class JwksCacheStaleKeysTests {
	private static final @NonNull Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
	private static final @NonNull Duration EXPIRED = Duration.ofHours(1);

	@FunctionalInterface
	private interface Answer {
		@NonNull RawResponse get() throws HttpExchangeException;
	}

	private final @NonNull TestClock clock = TestClock.fromInstant(JwksCacheTests.START);
	private final @NonNull ConcurrentLinkedDeque<@NonNull Answer> script = new ConcurrentLinkedDeque<>();
	private final @NonNull AtomicInteger sent = new AtomicInteger();

	JwksCacheStaleKeysTests() { }

	private static @NonNull Answer status(int status) {
		return () -> new RawResponse(status, HttpHeaders.of(Map.of(), (name, value) -> true), new byte[0], null, false, Duration.ZERO);
	}

	private static @NonNull Answer keys(@NonNull String @NonNull ... keyIds) {
		byte[] body = JwksCacheTests.keySetJson(keyIds).getBytes(StandardCharsets.UTF_8);
		return () -> new RawResponse(200, HttpHeaders.of(Map.of(), (name, value) -> true), body, null, false, Duration.ZERO);
	}

	private static @NonNull Answer failure(@NonNull Kind kind) {
		return () -> { throw new HttpExchangeException(kind); };
	}

	/** An answer that arrives once the test lets it. */
	private static @NonNull Answer held(@NonNull CountDownLatch asked, @NonNull CountDownLatch gate, @NonNull Answer answer) {
		return () -> {
			asked.countDown();
			try {
				gate.await();
			} catch (InterruptedException e) {
				throw new AssertionError(e);
			}
			return answer.get();
		};
	}

	/** A cache that fetched the key "known" one hour ago, so that the key has expired but could still be used. */
	private @NonNull JwksCache expired(@NonNull StaleKeys policy, @NonNull Duration requestTimeout) {
		JwksCache cache = fresh(policy, requestTimeout);
		this.clock.advance(EXPIRED);
		return cache;
	}

	private @NonNull JwksCache fresh(@NonNull StaleKeys policy, @NonNull Duration requestTimeout) {
		HttpExchange exchange = HttpExchange.fromTransport((request, deadline) -> {
			this.sent.incrementAndGet();
			return this.script.removeFirst().get();
		}, OutboundUriPolicy.defaultInstance());
		JwksCache cache = new JwksCache(JwksCacheTests.JWKS_URI, exchange, JwksSettings.fromDefaults(this.clock, requestTimeout, 65536), null, policy);
		this.script.add(keys("known"));
		assertFound(cache, "known");
		this.sent.set(0);
		return cache;
	}

	private static @NonNull KeySelection select(@NonNull JwksCache cache, @NonNull String keyId) {
		return cache.selectWithin(JwksCacheTests.rs256(keyId), Deadline.fromNow(REQUEST_TIMEOUT));
	}

	private static void assertFound(@NonNull JwksCache cache, @NonNull String keyId) {
		assertEquals(KeySelection.Kind.FOUND, select(cache, keyId).getKind());
	}

	private static void assertUnavailable(@NonNull JwksCache cache, @NonNull String keyId, @NonNull Reason reason, boolean temporary) {
		JwksUnavailableException exception = assertThrows(JwksUnavailableException.class, () -> select(cache, keyId));
		assertEquals(reason, exception.getReason());
		assertEquals(temporary, exception.isTemporaryCondition());
	}

	@Test
	void aTimeoutStartsAPauseInWhichExpiredKeysAnswer() {
		JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, REQUEST_TIMEOUT);
		this.script.add(failure(Kind.TIMEOUT));

		for (int call = 0; call < 5; ++call)
			assertFound(cache, "known");

		assertEquals(1, this.sent.get(), "the backoff holds back the other calls");
		// The second failure in a row doubles the pause.
		this.clock.advance(Duration.ofSeconds(30));
		this.script.add(failure(Kind.TIMEOUT));
		assertFound(cache, "known");
		this.clock.advance(Duration.ofSeconds(59));
		assertFound(cache, "known");
		assertEquals(2, this.sent.get());
	}

	/** The default policy keeps half of the caller's time for the caller. Exchanges with the stricter policy limit their fetches themselves. */
	@Test
	void onlyTheDefaultPolicyKeepsTimeForTheCaller() {
		for (var expected : Map.of(StaleKeys.DEFAULT, 5000.0, StaleKeys.TEMPORARY_FAILURES_ONLY, 10000.0).entrySet()) {
			AtomicLong available = new AtomicLong();
			HttpExchange exchange = HttpExchange.fromTransport((request, deadline) -> {
				available.set(deadline.remaining().toMillis());
				return this.script.removeFirst().get();
			}, OutboundUriPolicy.defaultInstance());
			JwksCache cache = new JwksCache(JwksCacheTests.JWKS_URI, exchange, JwksSettings.fromDefaults(this.clock, REQUEST_TIMEOUT, 65536), null,
					expected.getKey());
			this.script.add(keys("known"));
			assertFound(cache, "known");
			this.clock.advance(EXPIRED);
			this.script.add(failure(Kind.TIMEOUT));
			assertFound(cache, "known");
			assertEquals(expected.getValue(), (double) available.get(), 1500.0, () -> "with the policy " + expected.getKey());
			// A key that the expired set lacks has no other answer, so its fetch may take all of the time.
			this.clock.advance(Duration.ofMinutes(1));
			this.script.add(keys("new"));
			assertFound(cache, "new");
			assertEquals(10000.0, (double) available.get(), 1500.0);
		}
	}

	/** The exchange reports this if it had too little time to say anything about the server. */
	@Test
	void aFetchThatWasCutShortNeitherPausesNorLetsExpiredKeysAnswer() {
		for (StaleKeys policy : List.of(StaleKeys.TEMPORARY_FAILURES_ONLY, StaleKeys.NEVER)) {
			JwksCache cache = expired(policy, REQUEST_TIMEOUT);
			this.script.add(failure(Kind.INTERRUPTED));
			assertUnavailable(cache, "known", Reason.INTERRUPTED, false);
			// The next call may try at once. Here the key was replaced meanwhile.
			this.script.add(keys("new"));
			assertFound(cache, "new");
			assertEquals(KeySelection.Kind.UNKNOWN, select(cache, "known").getKind());
			assertEquals(2, this.sent.get());
			this.clock.advance(Duration.ofDays(2));
		}
	}

	@Test
	void anInterruptedCallerSaysNothingAboutTheServer() {
		JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, REQUEST_TIMEOUT);
		this.script.add(() -> {
			Thread.currentThread().interrupt();
			throw new HttpExchangeException(Kind.INTERRUPTED);
		});

		try {
			assertUnavailable(cache, "known", Reason.INTERRUPTED, false);
		} finally {
			assertTrue(Thread.interrupted());
		}

		this.script.add(keys("known"));
		assertFound(cache, "known");
		assertEquals(2, this.sent.get(), "no pause started");
	}

	/** Two calls without enough time can use up the attempts. That is no outage of the server, so it brings no expired key back. */
	@Test
	void theAttemptLimitDoesNotBringExpiredKeysOfOtherSitesBack() {
		for (StaleKeys policy : StaleKeys.values()) {
			JwksCache cache = expired(policy, REQUEST_TIMEOUT);

			for (int call = 0; call < 2; ++call) {
				this.script.add(failure(Kind.INTERRUPTED));
				assertUnavailable(cache, "unknown", Reason.INTERRUPTED, false);
			}

			assertUnavailable(cache, "unknown", Reason.ATTEMPT_LIMIT, true);

			if (policy == StaleKeys.DEFAULT)
				assertFound(cache, "known");
			else
				assertUnavailable(cache, "known", Reason.ATTEMPT_LIMIT, true);

			assertEquals(2, this.sent.get());
			this.clock.advance(Duration.ofDays(2));
		}
	}

	@Test
	void aRefusalLeavesFreshKeysUntilTheyExpireAndNoLonger() {
		for (int status : List.of(302, 403, 404, 410)) {
			JwksCache cache = fresh(StaleKeys.TEMPORARY_FAILURES_ONLY, REQUEST_TIMEOUT);
			this.clock.advance(Duration.ofMinutes(2));
			this.script.add(status(status));
			assertUnavailable(cache, "unknown", Reason.ENDPOINT_ERROR, false);
			assertFound(cache, "known");
			this.clock.advance(Duration.ofMinutes(8).minusNanos(1));
			assertFound(cache, "known");
			this.clock.advance(Duration.ofNanos(1));
			this.script.add(failure(Kind.IO));
			assertUnavailable(cache, "known", Reason.NETWORK_FAILURE, true);
			assertUnavailable(cache, "known", Reason.NETWORK_FAILURE, true);
			assertEquals(2, this.sent.get());
			// A new key set starts over, also with the same keys.
			this.clock.advance(Duration.ofMinutes(5));
			this.script.add(keys("known"));
			assertFound(cache, "known");
			this.clock.advance(EXPIRED);
			this.script.add(status(503));
			assertFound(cache, "known");
			this.clock.advance(Duration.ofDays(2));
		}
	}

	/** The old keys do not answer while the outcome is open, because the outcome can be that they were withdrawn. */
	@Test
	void callersWaitForTheRefreshOfExpiredKeys() throws Exception {
		for (int status : List.of(410, 503)) {
			JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, REQUEST_TIMEOUT);
			CountDownLatch asked = new CountDownLatch(1), gate = new CountDownLatch(1);
			this.script.add(held(asked, gate, status(status)));
			ExecutorService callers = Executors.newFixedThreadPool(3);

			try {
				Future<KeySelection> leader = callers.submit(() -> select(cache, "known"));
				asked.await();
				List<Future<KeySelection>> waiters = List.of(callers.submit(() -> select(cache, "known")), callers.submit(() -> select(cache, "known")));
				assertTrue(cache.awaitWaitersForTests(2, JwksCacheTests.WAIT));
				assertFalse(waiters.get(0).isDone());
				gate.countDown();

				for (Future<KeySelection> call : List.of(leader, waiters.get(0), waiters.get(1)))
					if (status == 503)
						assertEquals(KeySelection.Kind.FOUND, call.get().getKind());
					else
						assertInstanceOf(JwksUnavailableException.class, assertThrows(ExecutionException.class, call::get).getCause());
			} finally {
				gate.countDown();
				callers.shutdownNow();
			}

			assertEquals(1, this.sent.get());
			this.clock.advance(Duration.ofDays(2));
		}
	}

	/** Starts a fetch that gets no answer in time, lets another call fetch instead, and then releases the late answer. */
	private void overtake(@NonNull JwksCache cache, @NonNull Answer late, KeySelection.@Nullable Kind expected, @NonNull Runnable overtaking) throws Exception {
		CountDownLatch asked = new CountDownLatch(1), gate = new CountDownLatch(1);
		this.script.add(held(asked, gate, late));
		ExecutorService callers = Executors.newSingleThreadExecutor();

		try {
			Future<KeySelection> slow = callers.submit(() -> select(cache, "known"));
			asked.await();
			// The first fetch may take its request timeout twice. After that another call takes over.
			Thread.sleep(250);
			overtaking.run();
			gate.countDown();

			if (expected == null)
				assertInstanceOf(JwksUnavailableException.class, assertThrows(ExecutionException.class, slow::get).getCause());
			else
				assertEquals(expected, slow.get().getKind());
		} finally {
			gate.countDown();
			callers.shutdownNow();
		}
	}

	/** An answer that arrives long after its time describes the past. A newer refusal has withdrawn those keys. */
	@Test
	void aLateAnswerDoesNotBringWithdrawnKeysBack() throws Exception {
		JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, Duration.ofMillis(50));
		// Its own answer was in order when it asked.
		overtake(cache, keys("known"), KeySelection.Kind.FOUND, () -> {
			this.script.add(status(404));
			assertUnavailable(cache, "known", Reason.ENDPOINT_ERROR, false);
		});
		assertUnavailable(cache, "known", Reason.ENDPOINT_ERROR, false);
		assertEquals(2, this.sent.get());
	}

	@Test
	void aLateRefusalDoesNotEndNewerKeys() throws Exception {
		JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, Duration.ofMillis(50));
		overtake(cache, status(404), null, () -> {
			this.script.add(keys("known"));
			assertFound(cache, "known");
		});
		this.clock.advance(EXPIRED);
		this.script.add(status(503));
		assertFound(cache, "known");
		assertEquals(3, this.sent.get());
	}

	@Test
	void aLateRefusalStartsNoPause() throws Exception {
		JwksCache cache = expired(StaleKeys.TEMPORARY_FAILURES_ONLY, Duration.ofMillis(50));
		overtake(cache, status(404), null, () -> {
			this.script.add(keys("known"));
			assertFound(cache, "known");
			this.clock.advance(Duration.ofSeconds(31));
		});
		this.script.add(keys("known", "next"));
		assertFound(cache, "next");
		assertEquals(3, this.sent.get());
	}

	/** An application's own key source remembers every failure, whenever it arrives. */
	@Test
	void aLateRefusalPausesAnOrdinarySource() throws Exception {
		JwksCache cache = fresh(StaleKeys.DEFAULT, Duration.ofMillis(50));
		this.clock.advance(Duration.ofDays(2));
		overtake(cache, status(404), KeySelection.Kind.FOUND, () -> {
			this.script.add(keys("known"));
			assertFound(cache, "known");
			this.clock.advance(Duration.ofSeconds(31));
		});
		assertUnavailable(cache, "next", Reason.ENDPOINT_ERROR, false);
		assertEquals(2, this.sent.get());
	}
}
