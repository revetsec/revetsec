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

package com.revetsec.conformance.store;

import com.revetsec.oauth.PendingAuthorizationStore;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import javax.annotation.concurrent.NotThreadSafe;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.revetsec.oauth.PendingAuthorizationSaveResult.*;
import static org.junit.jupiter.api.Assertions.*;

/** Contract tests for opaque browser-bound records in an application-owned pending authorization store. */
@NotThreadSafe
public abstract class PendingAuthorizationStoreConformanceTests {
    private static final int CAPACITY = 16;
    private static final Duration BUDGET = Duration.ofSeconds(5);

    /** Creates a fresh empty store with the given entry capacity and space for each small record in this suite. */
    protected abstract @NonNull PendingAuthorizationStore newStore(@NonNull Integer maximumLiveEntries) throws Exception;

    /** Returns the current time observed by the fixture's store. */
    protected abstract @NonNull Instant storeTime() throws Exception;

    /** Moves the fixture's storage clock to this exact future instant before returning. */
    protected abstract void advanceStoreTimeTo(@NonNull Instant instant) throws Exception;

    @Test protected final void isolatesBindingsAndStatesAndPreservesLiveDuplicates() throws Exception {
        var store = newStore(CAPACITY);
        var expiry = storeTime().plusSeconds(300);
        assertEquals(SAVED, store.save("browser-a", "same", "original-π", expiry, BUDGET));
        assertEquals(ALREADY_PRESENT, store.save("browser-a", "same", "replacement", expiry, BUDGET));
        assertEquals(SAVED, store.save("browser-b", "same", "other browser", expiry, BUDGET));
        assertEquals(SAVED, store.save("browser-a", "different", "other state", expiry, BUDGET));
        assertTrue(store.consume("browser-b", "different", BUDGET).isEmpty());
        assertEquals(Optional.of("other browser"), store.consume("browser-b", "same", BUDGET));
        assertEquals(Optional.of("original-π"), store.consume("browser-a", "same", BUDGET));
        assertEquals(Optional.of("other state"), store.consume("browser-a", "different", BUDGET));
        assertTrue(store.consume("browser-a", "same", BUDGET).isEmpty());
    }

    @Test protected final void expiresAtTheSuppliedInstantAndAllowsReuse() throws Exception {
        var store = newStore(CAPACITY);
        var expiry = storeTime().plusSeconds(300);
        assertEquals(SAVED, store.save("browser", "old", "expired", expiry, BUDGET));
        assertEquals(SAVED, store.save("browser", "reuse", "old value", expiry, BUDGET));
        assertEquals(SAVED, store.save("browser", "live", "still live", expiry.plusNanos(1), BUDGET));
        advanceStoreTimeTo(expiry);
        assertTrue(store.consume("browser", "old", BUDGET).isEmpty());
        assertEquals(Optional.of("still live"), store.consume("browser", "live", BUDGET));
        assertEquals(SAVED, store.save("browser", "reuse", "new value", expiry.plusSeconds(60), BUDGET));
        assertEquals(Optional.of("new value"), store.consume("browser", "reuse", BUDGET));
    }

    @Test protected final void capacityRefusalPreservesEveryLiveRecord() throws Exception {
        var store = newStore(CAPACITY);
        var expiry = storeTime().plusSeconds(300);
        for (int i = 0; i < CAPACITY; i++) {
            assertEquals(SAVED, store.save("browser", "state-" + i, "value-" + i, expiry, BUDGET));
        }
        assertEquals(CAPACITY_REFUSED, store.save("browser", "extra", "extra value", expiry, BUDGET));
        assertTrue(store.consume("browser", "extra", BUDGET).isEmpty());
        assertEquals(Optional.of("value-0"), store.consume("browser", "state-0", BUDGET));
        assertEquals(SAVED, store.save("browser", "extra", "extra value", expiry, BUDGET));
        for (int i = 1; i < CAPACITY; i++) {
            assertEquals(Optional.of("value-" + i), store.consume("browser", "state-" + i, BUDGET));
        }
        assertEquals(Optional.of("extra value"), store.consume("browser", "extra", BUDGET));
    }

    @Test protected final void concurrentSavesPreserveTheWinningRecord() throws Exception {
        var store = newStore(CAPACITY);
        var expiry = storeTime().plusSeconds(300);
        var results = concurrently(
                () -> store.save("browser", "state", "first", expiry, BUDGET),
                () -> store.save("browser", "state", "second", expiry, BUDGET));
        assertTrue(results.contains(SAVED));
        assertTrue(results.contains(ALREADY_PRESENT));
        assertEquals(Optional.of(results.get(0) == SAVED ? "first" : "second"),
                store.consume("browser", "state", BUDGET));
    }

    @Test protected final void concurrentConsumersReceiveOneCopy() throws Exception {
        var store = newStore(CAPACITY);
        assertEquals(SAVED, store.save("browser", "state", "opaque", storeTime().plusSeconds(300), BUDGET));
        Callable<Optional<String>> consume = () -> store.consume("browser", "state", BUDGET);
        var results = concurrently(consume, consume);
        assertEquals(List.of("opaque"), results.stream().flatMap(Optional::stream).toList());
        assertTrue(store.consume("browser", "state", BUDGET).isEmpty());
    }

    private static <T> @NonNull List<@NonNull T> concurrently(@NonNull Callable<@NonNull T> left,
            @NonNull Callable<@NonNull T> right) throws Exception {
        var start = new CyclicBarrier(2);
        var pool = Executors.newFixedThreadPool(2);
        try {
            var first = pool.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return left.call();
            });
            var second = pool.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return right.call();
            });
            return List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS));
        } finally {
            pool.shutdownNow();
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
        }
    }
}
