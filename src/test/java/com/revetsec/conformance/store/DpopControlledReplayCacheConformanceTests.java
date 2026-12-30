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

import org.junit.jupiter.api.Test;
import org.jspecify.annotations.NonNull;
import java.time.Duration;
import static com.revetsec.oauth.DpopReplayCache.MarkResult.*;
import static org.junit.jupiter.api.Assertions.*;

/** Deterministic backend time and loss of replies. No wall clock sleeps.
 * @since 1.3.0
 */
public abstract class DpopControlledReplayCacheConformanceTests extends DpopReplayCacheConformanceTests {
	/** Advances the backend clock by exactly this amount. */
	protected abstract void advanceBackendTime(@NonNull Duration by) throws Exception;
	/** Fail the next mark before changing the cache. */
	protected abstract void failNextMark() throws Exception;
	/** Persist the next mark and lose the reply. */
	protected abstract void loseNextMarkAcknowledgement() throws Exception;

	/** A fractional interval must be rounded up even at capacity. */
	@Test protected final void liveThroughLastNanosecond() throws Exception {
		var first = newCache(1);
		var second = secondView(first);
		assertEquals(MARKED, first.markIfAbsent(FIRST, RETAIN.plusNanos(1), LIMIT));
		advanceBackendTime(RETAIN);
		assertEquals(ALREADY_PRESENT, second.markIfAbsent(FIRST, RETAIN, LIMIT));
		assertEquals(CAPACITY_REFUSED, second.markIfAbsent(SECOND, RETAIN, LIMIT));
		advanceBackendTime(Duration.ofMinutes(1));
		assertEquals(MARKED, second.markIfAbsent(SECOND, RETAIN, LIMIT));
	}

	/** Indeterminacy after the write cannot authorize reuse. */
	@Test protected final void lostReplyIsDifferentFromNoEffect() throws Exception {
		var first = newCache(2);
		var second = secondView(first);
		failNextMark();
		assertEquals(UNAVAILABLE, first.markIfAbsent(FIRST, RETAIN, LIMIT));
		loseNextMarkAcknowledgement();
		assertEquals(INDETERMINATE, second.markIfAbsent(FIRST, RETAIN, LIMIT));
		assertEquals(ALREADY_PRESENT, first.markIfAbsent(FIRST, RETAIN, LIMIT));
	}
}
