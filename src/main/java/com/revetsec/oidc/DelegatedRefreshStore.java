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

package com.revetsec.oidc;

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/**
 * Authoritative, application-owned storage for one refresh family across all sessions and nodes.
 * Join the current active account generation and independent closure in every transaction.
 * Close each affected family when an account changes so a late successor can be queued for revocation.
 * Wait for row or file locks within the remaining budget. A busy lock alone need not end an operation.
 * Report an unavailable write only when no write began. The coordinator repeats a publication at most once.
 * Never resurrect a revision after restoration. Keep provider calls outside transactions.
 * @since 1.3.0
 */
@ThreadSafe
public interface DelegatedRefreshStore {
	/** Reads one current row. Refuse inactive accounts and invalid generations as closed.
	 * @param familyId trusted, never reused family identifier
	 * @param remaining positive budget including the read
	 * @return authoritative result and store time when found
	 * @since 1.3.0
	 */
	@CheckReturnValue @NonNull ReadResult read(@NonNull String familyId, @NonNull Duration remaining);

	/** Conditionally installs an exact replacement. Check absence including tombstones on insert, otherwise
	 * require the expected revision and next revision. In both cases require the active account generation,
	 * open family and store time bounds. Preserve a closure and its cleanup job atomically.
	 * For a separately closed family only, the original registration's isolated queue may
	 * atomically substitute {@link Change#cleanupForClosedSource(Snapshot)} for the unclaimed
	 * job at the matching tombstone. Return CLEANUP_QUEUED and leave the family closed. Never
	 * substitute on an ordinary conflict, across registrations, or after a claim. Reconcile
	 * separately if a late job cannot be saved.
	 * @param change exact predicates and replacement
	 * @param remaining positive budget including acknowledgement
	 * @return definite effect or indeterminate if a change might have committed
	 * @since 1.3.0
	 */
	@CheckReturnValue @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining);

	/** Publication outcomes. An ambiguous result never authorizes work.
	 * @since 1.3.0
	 */
	@Immutable enum ChangeStatus {
		/** Durable change, including all account or login effects. */ APPLIED,
		/** Only the closed family's cleanup payload was replaced. */ CLEANUP_QUEUED,
		/** Failed precondition without effect. */ CONFLICT,
		/** Definite refusal without effect. */ REFUSED,
		/** No write began. */ UNAVAILABLE,
		/** The write might have taken effect. */ INDETERMINATE
	}

	/** Unverified storage data. Reconstruct only from one authoritative read.
	 * @since 1.3.0
	 */
	@Immutable final class Snapshot {
		private final @NonNull String id;
		private final long revision, account;
		private final byte @NonNull [] data;

		private Snapshot(@NonNull Builder builder) {
			this.id = builder.id;
			this.revision = requireNonNull(builder.revision);
			this.account = requireNonNull(builder.account);
			this.data = requireNonNull(builder.data).clone();
			if (this.revision < 0 || this.account < 0) throw new IllegalArgumentException("Negative counter.");
		}

		/** Starts a snapshot of an existing family.
		 * @param familyId opaque family ID, 1 to 256 visible ASCII characters
		 * @return a fresh builder
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Builder withFamilyId(@NonNull String familyId) {
			if (familyId.isEmpty() || familyId.length() > 256 || !familyId.chars().allMatch(c -> c > 32 && c < 127))
				throw new IllegalArgumentException("Invalid family ID.");
			return new Builder(familyId);
		}

		/** Returns the family identifier.
		 * @return the family identifier
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull String getFamilyId() { return this.id; }

		/** Returns the revision of this snapshot.
		 * @return the revision of this snapshot
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Long getRevision() { return this.revision; }

		/** Returns the account generation.
		 * @return the account generation
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Long getAccountGeneration() { return this.account; }

		/** Returns a private copy of the protected data.
		 * @return a private copy of the protected data
		 * @since 1.3.0
		 */
		@CheckReturnValue public byte @NonNull [] getProtectedData() { return this.data.clone(); }

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "Snapshot{<redacted>}"; }

		/** Mutable snapshot data. Set all fields before building.
		 * @since 1.3.0
		 */
		@NotThreadSafe @CheckReturnValue public static final class Builder {
			private final @NonNull String id;
			private @Nullable Long revision, account;
			private byte @Nullable [] data;

			private Builder(@NonNull String id) { this.id = id; }

			/** Sets the stored revision.
			 * @param value nonnegative revision or null to clear
			 * @return this builder
			 * @since 1.3.0
			 */
			public @NonNull Builder revision(@Nullable Long value) { this.revision = value; return this; }

			/** Sets the stored account generation.
			 * @param value nonnegative generation or null to clear
			 * @return this builder
			 * @since 1.3.0
			 */
			public @NonNull Builder accountGeneration(@Nullable Long value) { this.account = value; return this; }

			/** Copies the sealed bytes.
			 * @param value one to 16384 bytes or null to clear
			 * @return this builder
			 * @since 1.3.0
			 */
			public @NonNull Builder protectedData(byte @Nullable [] value) {
				if (value != null && (value.length == 0 || value.length > 16_384)) throw new IllegalArgumentException("Invalid data length.");
				this.data = value == null ? null : value.clone();
				return this;
			}

			/** Checks the shape and copies the data.
			 * @return an unverified snapshot
			 * @since 1.3.0
			 */
			public @NonNull Snapshot build() { return new Snapshot(this); }
		}
	}

	/** One conditional write, created only by the coordinator.
	 * @since 1.3.0
	 */
	@Immutable final class Change {
		private final @NonNull Snapshot replacement;
		private final @Nullable Instant from, before;
		private final boolean close;
		private final @Nullable Snapshot source, cleanup;

		Change(@NonNull Snapshot replacement, @Nullable Instant from, @Nullable Instant before, boolean close) {
			this(replacement, from, before, close, null, null);
		}

		private Change(@NonNull Snapshot replacement, @Nullable Instant from, @Nullable Instant before,
				boolean close, @Nullable Snapshot source, @Nullable Snapshot cleanup) {
			this.source = source;
			this.cleanup = cleanup;
			this.replacement = replacement;
			this.from = from;
			this.before = before;
			this.close = close;
		}

		@NonNull Change withCleanup(@NonNull Snapshot admitted, @NonNull Snapshot job) {
			return new Change(this.replacement, this.from, this.before, this.close, admitted, job);
		}

		/** Matches the exact admitted source of a separately closed family. Under the closure
		 * lock check that the tombstone revision equals the replacement revision, that this
		 * registration alone owns the grant and that the cleanup job remains unclaimed.
		 * Never put this payload into live storage or use a change as proof of closure.
		 * @param closedSource authoritative snapshot removed by that closure
		 * @return a sealed revocation-only replacement for the original job, if applicable
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<@NonNull Snapshot> cleanupForClosedSource(@NonNull Snapshot closedSource) {
			if (this.source == null || this.source.revision != closedSource.revision
					|| this.source.account != closedSource.account || !this.source.id.equals(closedSource.id)
					|| !java.util.Arrays.equals(this.source.data, closedSource.data)) return Optional.empty();
			return Optional.ofNullable(this.cleanup);
		}

		/** Returns the expected revision or empty for initial insertion.
		 * @return the expected revision or empty for initial insertion
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<@NonNull Long> getExpectedRevision() { return this.replacement.revision == 0 ? Optional.empty() : Optional.of(this.replacement.revision - 1); }

		/** Returns the exact replacement snapshot.
		 * @return the exact replacement snapshot
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Snapshot getReplacement() { return this.replacement; }

		/** Returns the optional inclusive lower store time bound.
		 * @return the optional inclusive lower store time bound
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<@NonNull Instant> getValidFrom() { return Optional.ofNullable(this.from); }

		/** Returns the optional exclusive upper store time bound.
		 * @return the optional exclusive upper store time bound
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Optional<@NonNull Instant> getValidBefore() { return Optional.ofNullable(this.before); }

		/** Returns whether to close and queue the protected replacement for revocation only.
		 * @return whether to close and queue the protected replacement for revocation only
		 * @since 1.3.0
		 */
		@CheckReturnValue public @NonNull Boolean isClosingFamily() { return this.close; }

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "Change{<redacted>}"; }
	}

	/** Outcome of reading the family and current account in one transaction.
	 * @since 1.3.0
	 */
	@Immutable abstract sealed class ReadResult {
		private ReadResult() {}

		/** Associates the unverified snapshot with authoritative time.
		 * @param snapshot current family row
		 * @param storeTime store time in the same transaction
		 * @return the current observation
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Found fromSnapshot(@NonNull Snapshot snapshot, @NonNull Instant storeTime) {
			return new Found(requireNonNull(snapshot), requireNonNull(storeTime));
		}

		/** A current observation. The coordinator still checks the sealed state.
		 * @since 1.3.0
		 */
		@Immutable public static final class Found extends ReadResult {
			private final @NonNull Snapshot snapshot;
			private final @NonNull Instant storeTime;

			private Found(@NonNull Snapshot snapshot, @NonNull Instant storeTime) {
				this.snapshot = snapshot;
				this.storeTime = storeTime;
			}

			/** Returns the current snapshot.
			 * @return the current snapshot
			 * @since 1.3.0
			 */
			@CheckReturnValue public @NonNull Snapshot getSnapshot() { return this.snapshot; }

			/** Returns the authoritative store time.
			 * @return the authoritative store time
			 * @since 1.3.0
			 */
			@CheckReturnValue public @NonNull Instant getStoreTime() { return this.storeTime; }
		}

		/** No such family.
		 * @return the fixed outcome
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Missing missingInstance() { return new Missing(); }

		/** No such family.
		 * @since 1.3.0
		 */
		@Immutable public static final class Missing extends ReadResult { private Missing() {} }

		/** Closed family or changed or inactive account.
		 * @return the fixed outcome
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Closed closedInstance() { return new Closed(); }

		/** Closed family or changed or inactive account.
		 * @since 1.3.0
		 */
		@Immutable public static final class Closed extends ReadResult { private Closed() {} }

		/** Invalid stored data.
		 * @return the fixed outcome
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Invalid invalidInstance() { return new Invalid(); }

		/** Invalid stored data.
		 * @since 1.3.0
		 */
		@Immutable public static final class Invalid extends ReadResult { private Invalid() {} }

		/** Authoritative read unavailable.
		 * @return the fixed outcome
		 * @since 1.3.0
		 */
		@CheckReturnValue public static @NonNull Unavailable unavailableInstance() { return new Unavailable(); }

		/** Authoritative read unavailable.
		 * @since 1.3.0
		 */
		@Immutable public static final class Unavailable extends ReadResult { private Unavailable() {} }

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "ReadResult{<redacted>}"; }
	}
}
