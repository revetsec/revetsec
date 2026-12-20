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
import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;
import java.util.HashSet;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * Bounded, process-local record of used DPoP proofs. It stops a replay only within one process, and a restart loses
 * its records; use a shared {@link DpopReplayCache} for more than one node.
 * <p>
 * Live entries are never evicted: a full cache refuses new proofs until entries expire. Size it for about two proof
 * windows of accepted requests, so 120 times the requests per second with the default window of 60 seconds. Entries
 * expire by elapsed time, so a correction of the system clock neither drops one early nor keeps one longer.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public final class InMemoryDpopReplayCache implements DpopReplayCache {
	private static final long MAXIMUM_WAIT_NANOS = Duration.ofSeconds(30).toNanos();

	private final @NonNull ReentrantLock lock = new ReentrantLock();
	private final @NonNull Set<@NonNull String> keys = new HashSet<>();
	private final @NonNull PriorityQueue<@NonNull Entry> expirations = new PriorityQueue<>();
	private final int maximumEntries;
	private final @NonNull LongSupplier nanoTime;
	private final long origin;

	private record Entry(@NonNull String key, long expiresAt) implements Comparable<Entry> {
		@Override public int compareTo(@NonNull Entry other) { return Long.compare(this.expiresAt, other.expiresAt); }
	}

	InMemoryDpopReplayCache(int maximumEntries, @NonNull LongSupplier nanoTime) {
		this.maximumEntries = maximumEntries;
		this.nanoTime = nanoTime;
		this.origin = nanoTime.getAsLong();
	}

	/**
	 * Creates an empty cache with an explicit entry limit.
	 * @param maximumEntries the largest number of live entries, from 1 to 1,000,000
	 * @return a new cache
	 * @throws NullPointerException if the limit is null
	 * @throws IllegalArgumentException if the limit is out of range
	 * @since 1.2.0
	 */
	public static @NonNull InMemoryDpopReplayCache fromLimit(@NonNull Integer maximumEntries) {
		return new InMemoryDpopReplayCache(Limits.DPOP_REPLAY_CACHE_ENTRIES.require(requireNonNull(maximumEntries)), System::nanoTime);
	}

	/**
	 * Creates an empty cache for 65,536 live entries.
	 * @return a new cache
	 * @since 1.2.0
	 */
	public static @NonNull InMemoryDpopReplayCache fromDefaults() {
		return fromLimit(Limits.DPOP_REPLAY_CACHE_ENTRIES.getDefaultIntValue());
	}

	/**
	 * {@inheritDoc}
	 * @throws IllegalArgumentException if the key is empty or the retention is not positive
	 */
	@Override
	public @NonNull MarkResult markIfAbsent(@NonNull String key, @NonNull Duration retention, @NonNull Duration remaining) {
		requireNonNull(key);
		requireNonNull(retention);
		requireNonNull(remaining);
		if (key.isEmpty() || retention.isNegative() || retention.isZero())
			throw new IllegalArgumentException("A DPoP replay key and a positive retention are required.");
		if (remaining.isNegative() || remaining.isZero()) return MarkResult.UNAVAILABLE;
		long started = this.nanoTime.getAsLong();
		long budget = nanos(remaining, MAXIMUM_WAIT_NANOS);
		try {
			// An interrupted thread throws here, before anything is recorded.
			if (!this.lock.tryLock(budget, TimeUnit.NANOSECONDS)) return MarkResult.UNAVAILABLE;
		} catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
			return MarkResult.UNAVAILABLE;
		}
		try {
			long now = this.nanoTime.getAsLong();
			if (now - started >= budget) return MarkResult.UNAVAILABLE;
			// Elapsed time since the cache was created, so plain comparisons are safe whatever nanoTime's origin is.
			long elapsed = now - this.origin;
			for (Entry earliest = this.expirations.peek(); earliest != null && earliest.expiresAt <= elapsed; earliest = this.expirations.peek()) {
				this.expirations.remove();
				this.keys.remove(earliest.key);
			}
			if (this.keys.contains(key)) return MarkResult.ALREADY_PRESENT;
			if (this.keys.size() >= this.maximumEntries) return MarkResult.CAPACITY_REFUSED;
			this.expirations.add(new Entry(key, elapsed + nanos(retention, Long.MAX_VALUE - elapsed)));
			this.keys.add(key);
			return MarkResult.MARKED;
		} finally {
			this.lock.unlock();
		}
	}

	/** The duration in nanoseconds, at most {@code maximum}; a duration too long for a long is the maximum. */
	private static long nanos(@NonNull Duration duration, long maximum) {
		try {
			return Math.min(duration.toNanos(), maximum);
		} catch (ArithmeticException tooLong) {
			return maximum;
		}
	}

	/**
	 * Returns a description without entries.
	 * @return description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() { return "InMemoryDpopReplayCache{entries=<redacted>}"; }
}
