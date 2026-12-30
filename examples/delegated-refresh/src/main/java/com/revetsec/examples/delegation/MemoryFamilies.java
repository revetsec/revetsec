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

package com.revetsec.examples.delegation;

import org.jspecify.annotations.NonNull;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.oidc.DelegatedRefreshCleanupStore;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/** One account, with all local sessions sharing one map and transaction lock.
 * @since 1.3.0
 */
@javax.annotation.concurrent.ThreadSafe
public final class MemoryFamilies implements DelegatedRefreshStore, DelegatedRefreshCleanupStore {
	private final Clock clock;
	private long account;
	private boolean active = true;
	private final Map<String, Snapshot> rows = new HashMap<>();
	private final Map<String, Long> closed = new HashMap<>();
	private final Map<String, Snapshot> queue = new HashMap<>();
	private final Map<String, Status> receipts = new HashMap<>();
	private final java.util.Set<String> inFlight = new java.util.HashSet<>();

	/** Starts a volatile store at the supplied account generation.
	 * @since 1.3.0
	 */
	public MemoryFamilies(@NonNull Clock clock, long account) {
		this.clock = clock;
		this.account = account;
	}

	/** Closes the previous generation before changing the account state.
	 * @since 1.3.0
	 */
	public synchronized void advanceAccount(boolean active) {
		for (String id : java.util.List.copyOf(this.rows.keySet())) close(id);
		this.active = active;
		this.account = Math.incrementExact(this.account);
	}

	/** Queues a snapshot for cleanup and returns the closed revision.
	 * @since 1.3.0
	 */
	public synchronized long close(@NonNull String id) {
		return this.closed.computeIfAbsent(id, key -> {
			var source = Objects.requireNonNull(this.rows.get(key));
			long tombstone = Math.incrementExact(source.getRevision());
			this.queue.put(key, this.rows.remove(key));
			return tombstone;
		});
	}

	@Override public synchronized @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
		Snapshot row = this.rows.get(id);
		if (!this.active || this.closed.containsKey(id) || (row != null && row.getAccountGeneration() != this.account))
			return ReadResult.closedInstance();
		return row == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(row, this.clock.instant());
	}

	@Override public synchronized @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
		Snapshot next = change.getReplacement();
		String id = next.getFamilyId();
		Snapshot previous = this.rows.get(id);
		Long revision = previous == null ? null : previous.getRevision();
		var job = this.queue.get(id);
		if (next.getRevision().equals(this.closed.get(id)) && job != null && !this.inFlight.contains(id)) {
			var replacement = change.cleanupForClosedSource(job);
			if (replacement.isPresent()) {
				this.queue.put(id, replacement.get());
				return ChangeStatus.CLEANUP_QUEUED;
			}
		}
		if (!this.active || this.closed.containsKey(id) || this.account != next.getAccountGeneration()
				|| previous != null && previous.getAccountGeneration() != this.account
				|| !Objects.equals(change.getExpectedRevision().orElse(null), revision)
				|| next.getRevision() != (revision == null ? 0 : Math.incrementExact(revision))) return ChangeStatus.CONFLICT;
		var now = this.clock.instant();
		if (change.getValidFrom().filter(now::isBefore).isPresent()
				|| change.getValidBefore().filter(end -> !now.isBefore(end)).isPresent()) return ChangeStatus.CONFLICT;
		this.rows.put(id, next);
		if (change.isClosingFamily()) {
			this.closed.put(id, next.getRevision());
			this.queue.put(id, this.rows.remove(id));
		}
		return ChangeStatus.APPLIED;
	}
	@Override public synchronized @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
		if (remaining.isNegative() || remaining.isZero()) return ReadResult.unavailableInstance();
		if (!revision.equals(this.closed.get(id)) || !this.queue.containsKey(id)) return ReadResult.missingInstance();
		if (!this.inFlight.add(id)) return ReadResult.missingInstance();
		return ReadResult.fromSnapshot(this.queue.get(id), this.clock.instant());
	}

	@Override public synchronized @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision, @NonNull Status status, @NonNull Duration remaining) {
		if (remaining.isNegative() || remaining.isZero() || !revision.equals(this.closed.get(id))
				|| !this.inFlight.remove(id)) return false;
		if (status != Status.UNAVAILABLE) this.queue.remove(id);
		this.receipts.put(id, status);
		return true;
	}
}
