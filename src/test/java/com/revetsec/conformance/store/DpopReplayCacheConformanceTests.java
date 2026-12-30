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

import com.revetsec.oauth.DpopReplayCache;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.Collections;
import static com.revetsec.oauth.DpopReplayCache.MarkResult.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Replay cache on two independently acquired views sharing one empty namespace per test.
 * @since 1.3.0
 */
public abstract class DpopReplayCacheConformanceTests {
	static final @NonNull String FIRST = "A".repeat(43);
	static final @NonNull String SECOND = "B".repeat(42) + "A";
	static final @NonNull Duration LIMIT = Duration.ofSeconds(5);
	static final @NonNull Duration RETAIN = Duration.ofMinutes(2);

	/** Opens an empty cache of exactly this capacity. */
	protected abstract @NonNull DpopReplayCache newCache(@NonNull Integer maximumEntries) throws Exception;
	/** Opens another connection to the same namespace. */
	protected abstract @NonNull DpopReplayCache secondView(@NonNull DpopReplayCache first) throws Exception;

	/** Exactly one caller gets permission to continue. */
	@Test protected final void concurrentFirstUse() throws Exception {
		var first = newCache(2);
		var second = secondView(first);
		var results = StoreRaces.concurrently(() -> first.markIfAbsent(FIRST, RETAIN, LIMIT),
				() -> second.markIfAbsent(FIRST, RETAIN, LIMIT));
		assertEquals(1, Collections.frequency(results, MARKED));
		assertEquals(1, Collections.frequency(results, ALREADY_PRESENT));
		assertEquals(ALREADY_PRESENT, second.markIfAbsent(FIRST, RETAIN, LIMIT));
		assertEquals(MARKED, second.markIfAbsent(SECOND, RETAIN, LIMIT));
	}

	/** Capacity cannot evict an existing mark. */
	@Test protected final void capacityPreservesLiveEntries() throws Exception {
		var first = newCache(1);
		var second = secondView(first);
		assertEquals(MARKED, first.markIfAbsent(FIRST, RETAIN, LIMIT));
		assertEquals(CAPACITY_REFUSED, second.markIfAbsent(SECOND, RETAIN, LIMIT));
		assertEquals(ALREADY_PRESENT, second.markIfAbsent(FIRST, RETAIN, LIMIT));
	}
}
