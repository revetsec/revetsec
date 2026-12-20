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

import com.revetsec.oauth.DpopReplayCache.MarkResult;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Expiry by elapsed time, and the capacity rule, of the in-memory DPoP replay cache.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class InMemoryDpopReplayCacheTests {
	private static final Duration BUDGET = Duration.ofSeconds(5);

	/** A cache on an elapsed-time source the test moves, which starts where System.nanoTime may: just below overflow. */
	private static final class Elapsed {
		final AtomicLong nanos = new AtomicLong(Long.MAX_VALUE - 10);
		final InMemoryDpopReplayCache cache;
		Elapsed(int maximumEntries) { this.cache = new InMemoryDpopReplayCache(maximumEntries, this.nanos::get); }
		void advance(@NonNull Duration duration) { this.nanos.addAndGet(duration.toNanos()); }
		@NonNull MarkResult mark(@NonNull String key, long seconds) { return this.cache.markIfAbsent(key, Duration.ofSeconds(seconds), BUDGET); }
	}

	@Test void aKeyIsRecordedUntilItsRetentionEnds() {
		Elapsed elapsed = new Elapsed(4);
		assertEquals(MarkResult.MARKED, elapsed.mark("a", 10));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("a", 100));
		elapsed.advance(Duration.ofSeconds(10).minusNanos(1));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("a", 10), "A repeated key must not extend the first retention");
		elapsed.advance(Duration.ofNanos(1));
		assertEquals(MarkResult.MARKED, elapsed.mark("a", 10));
		elapsed.advance(Duration.ofSeconds(9));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("a", 10));
	}

	@Test void aFullCacheRefusesNewKeysAndNeverEvicts() {
		Elapsed elapsed = new Elapsed(2);
		assertEquals(MarkResult.MARKED, elapsed.mark("late", 20));
		assertEquals(MarkResult.MARKED, elapsed.mark("early", 10));
		assertEquals(MarkResult.CAPACITY_REFUSED, elapsed.mark("new", 10));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("late", 10));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("early", 10));
		elapsed.advance(Duration.ofSeconds(10));
		assertEquals(MarkResult.MARKED, elapsed.mark("new", 10), "The earliest expiry makes room, whatever the insertion order");
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.mark("late", 10));
		assertEquals(MarkResult.CAPACITY_REFUSED, elapsed.mark("early", 10));
	}

	@Test void longRetentionsAndBudgetsDoNotOverflow() {
		Elapsed elapsed = new Elapsed(2);
		Duration forever = Duration.ofSeconds(Long.MAX_VALUE);
		assertEquals(MarkResult.MARKED, elapsed.cache.markIfAbsent("a", forever, forever));
		elapsed.advance(Duration.ofDays(3_650));
		assertEquals(MarkResult.ALREADY_PRESENT, elapsed.cache.markIfAbsent("a", forever, forever));
		assertEquals(MarkResult.MARKED, elapsed.cache.markIfAbsent("b", forever, forever));
	}

	@Test void anInterruptedOrLateCallRecordsNothing() {
		InMemoryDpopReplayCache cache = InMemoryDpopReplayCache.fromLimit(2);
		Thread.currentThread().interrupt();
		assertEquals(MarkResult.UNAVAILABLE, cache.markIfAbsent("a", BUDGET, BUDGET));
		assertTrue(Thread.interrupted());
		assertEquals(MarkResult.UNAVAILABLE, cache.markIfAbsent("a", BUDGET, Duration.ZERO));
		assertEquals(MarkResult.UNAVAILABLE, cache.markIfAbsent("a", BUDGET, Duration.ofNanos(-1)));
		assertEquals(MarkResult.MARKED, cache.markIfAbsent("a", BUDGET, BUDGET));
		AtomicLong slow = new AtomicLong();
		InMemoryDpopReplayCache late = new InMemoryDpopReplayCache(2, () -> slow.getAndAdd(BUDGET.toNanos()));
		assertEquals(MarkResult.UNAVAILABLE, late.markIfAbsent("a", BUDGET, BUDGET));
	}

	// Deliberate programmer misuse: these calls verify runtime rejection of required null inputs.
	@SuppressWarnings("NullAway")
	@Test void argumentsAreChecked() {
		for (int maximum : new int[]{0, -1, 1_000_001}) assertThrows(IllegalArgumentException.class, () -> InMemoryDpopReplayCache.fromLimit(maximum));
		assertThrows(NullPointerException.class, () -> InMemoryDpopReplayCache.fromLimit(null));
		assertNotNull(InMemoryDpopReplayCache.fromLimit(1_000_000));
		InMemoryDpopReplayCache cache = InMemoryDpopReplayCache.fromDefaults();
		assertThrows(IllegalArgumentException.class, () -> cache.markIfAbsent("", BUDGET, BUDGET));
		assertThrows(IllegalArgumentException.class, () -> cache.markIfAbsent("a", Duration.ZERO, BUDGET));
		assertThrows(NullPointerException.class, () -> cache.markIfAbsent(null, BUDGET, BUDGET));
		assertThrows(NullPointerException.class, () -> cache.markIfAbsent("a", null, BUDGET));
		assertThrows(NullPointerException.class, () -> cache.markIfAbsent("a", BUDGET, null));
		assertEquals(MarkResult.MARKED, cache.markIfAbsent("a-key", BUDGET, BUDGET));
		assertFalse(cache.toString().contains("a-key"));
	}
}
