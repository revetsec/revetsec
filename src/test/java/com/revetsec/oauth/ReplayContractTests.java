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

import com.revetsec.conformance.store.DpopControlledReplayCacheConformanceTests;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import org.jspecify.annotations.NonNull;

final class ReplayContractTests extends DpopControlledReplayCacheConformanceTests {
	private final @NonNull AtomicLong nanos = new AtomicLong();
	private boolean fail, lose;
	private @org.jspecify.annotations.Nullable InMemoryDpopReplayCache backend;
	@Override protected @NonNull DpopReplayCache newCache(@NonNull Integer maximumEntries) {
		this.backend = new InMemoryDpopReplayCache(maximumEntries, this.nanos::get);
		return view();
	}
	@Override protected @NonNull DpopReplayCache secondView(@NonNull DpopReplayCache first) { return view(); }
	private @NonNull DpopReplayCache view() {
		var cache = java.util.Objects.requireNonNull(this.backend);
		return (key, retention, budget) -> {
			if (this.fail) { this.fail = false; return DpopReplayCache.MarkResult.UNAVAILABLE; }
			var result = cache.markIfAbsent(key, retention, budget);
			if (this.lose) { this.lose = false; return DpopReplayCache.MarkResult.INDETERMINATE; }
			return result;
		};
	}
	@Override protected void advanceBackendTime(@NonNull Duration by) { this.nanos.addAndGet(by.toNanos()); }
	@Override protected void failNextMark() { this.fail = true; }
	@Override protected void loseNextMarkAcknowledgement() { this.lose = true; }
}
