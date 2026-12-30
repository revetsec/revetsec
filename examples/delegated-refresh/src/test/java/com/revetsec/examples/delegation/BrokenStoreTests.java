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
import java.util.Optional;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** The same inherited contracts must object to a store that skips each check. */
final class BrokenStoreTests {
	private static final class Broken extends PilotContracts {
		private MemoryFamilies store;
		boolean ignoreGeneration, ignoreTime, ignoreClose, ignoreSuspension, hideReplyLoss;
		@Override protected @NonNull MemoryFamilies view() { return this.store; }
		@Override protected void provisionFamily(@NonNull String id, @NonNull Long generation) {
			this.store = new MemoryFamilies(this.ignoreTime ? java.time.Clock.fixed(initialTime(), java.time.ZoneOffset.UTC) : this.clock, generation);
		}
		@Override protected void advanceAccountGeneration(@NonNull String id) { if (!this.ignoreGeneration) this.store.advanceAccount(true); }
		@Override protected void closeFamily(@NonNull String id) { if (!this.ignoreClose) this.store.close(id); }
		@Override protected void suspendAccount(@NonNull String id) { if (!this.ignoreSuspension) this.store.advanceAccount(false); }
		@Override protected void loseNextWriteAcknowledgement() { if (!this.hideReplyLoss) super.loseNextWriteAcknowledgement(); }

		void generation() throws Exception { this.ignoreGeneration = true; generationFenceOnInsert(); }
		void expiry() throws Exception { this.ignoreTime = true; expiredSeedCannotPublish(); }
		void close() throws Exception { this.ignoreClose = true; closureWinsAgainstAnOldOwner(); }
		void suspension() throws Exception { this.ignoreSuspension = true; suspensionStopsRefresh(); }
		void reply() throws Exception { this.hideReplyLoss = true; definitiveRefusals(); }
		void cleanup() throws Exception { this.ignoreClose = true; cleanupReservationAndOneUse(); }
		void revisions() throws Exception {
			// Replaying a stored insert as successful violates the revision and one-winner requirements.
			this.allowReplay = true;
			sharedRevisionAndAtomicOwnership();
		}

		boolean allowReplay;
		private @NonNull DelegatedRefreshStore altered(@NonNull DelegatedRefreshStore real) {
			if (!this.allowReplay) return real;
			return new DelegatedRefreshStore() {
				@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) { return real.read(id, left); }
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
					var status = real.compareAndSet(change, left);
					return status == ChangeStatus.CONFLICT ? ChangeStatus.APPLIED : status;
				}
			};
		}
		@Override protected @NonNull DelegatedRefreshStore newStore() { return altered(super.newStore()); }
		@Override protected @NonNull DelegatedRefreshStore secondView(@NonNull DelegatedRefreshStore first) {
			return altered(super.secondView(first));
		}
	}

	private enum Fault { ACCOUNT_ON_UPDATE, LOWER_BOUND, UPPER_ON_UPDATE, CLAIMED_JOB }

	// A single-row backend using a joined account check instead of eager closure.
	// Each fault omits one predicate in the write itself. The fixture still changes
	// the real account, clock, tombstone and claim state.
	private static final class FaultyStore extends PilotContracts implements DelegatedRefreshStore, DelegatedRefreshCleanupStore {
		private final Fault fault;
		private long account;
		private boolean active = true, closed, claimed;
		private Snapshot row;

		FaultyStore(@NonNull Fault fault) { this.fault = fault; }
		@Override protected @NonNull FaultyStore view() { return this; }
		@Override protected void provisionFamily(@NonNull String id, @NonNull Long generation) { this.account = generation; }
		@Override protected void advanceAccountGeneration(@NonNull String id) { this.account++; }
		@Override protected void suspendAccount(@NonNull String id) { this.active = false; }
		@Override protected void closeFamily(@NonNull String id) { this.closed = true; }

		@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
			if (!this.active || this.closed || (this.row != null && this.row.getAccountGeneration() != this.account))
				return ReadResult.closedInstance();
			return this.row == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(this.row, this.clock.instant());
		}

		@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			if (this.closed) {
				if (!this.claimed || this.fault == Fault.CLAIMED_JOB) {
					var replacement = change.cleanupForClosedSource(this.row);
					if (replacement.isPresent()) {
						this.row = replacement.orElseThrow();
						return ChangeStatus.CLEANUP_QUEUED;
					}
				}
				return ChangeStatus.CONFLICT;
			}
			if (!change.getExpectedRevision().equals(Optional.ofNullable(this.row).map(Snapshot::getRevision)))
				return ChangeStatus.CONFLICT;
			if ((this.row == null || this.fault != Fault.ACCOUNT_ON_UPDATE)
					&& (!this.active || change.getReplacement().getAccountGeneration() != this.account)) return ChangeStatus.CONFLICT;
			var now = this.clock.instant();
			if (this.fault != Fault.LOWER_BOUND && change.getValidFrom().filter(now::isBefore).isPresent())
				return ChangeStatus.CONFLICT;
			if ((this.row == null || this.fault != Fault.UPPER_ON_UPDATE)
					&& change.getValidBefore().filter(end -> !now.isBefore(end)).isPresent()) return ChangeStatus.CONFLICT;
			this.row = change.getReplacement();
			return ChangeStatus.APPLIED;
		}

		@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
			if (!this.closed || this.claimed) return ReadResult.missingInstance();
			this.claimed = true;
			return ReadResult.fromSnapshot(this.row, this.clock.instant());
		}

		@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision,
				@NonNull Status status, @NonNull Duration remaining) {
			if (!this.claimed || status != Status.UNAVAILABLE) return false;
			this.claimed = false;
			return true;
		}

		void generation() throws Exception { generationFenceOnUpdate(); }
		void suspension() throws Exception { suspensionFenceOnUpdate(); }
		void admission() throws Exception { suspensionBeforeAdmission(); }
		void lower() throws Exception { takeoverRequiresStoreTimeAtLeaseEnd(); }
		void upper() throws Exception { expiredClaimCannotApply(); }
		void lateJob() throws Exception { lateReplacementCannotChangeClaimedJob(); }
	}

	@FunctionalInterface private interface Contract { void run() throws Exception; }

	private static @NonNull String detected(@NonNull String test, @NonNull Contract contract) throws Exception {
		// Catch the original assertion before Jupiter rewrites the stack at assertThrows.
		try { contract.run(); }
		catch (AssertionError failure) {
			if (java.util.Arrays.stream(failure.getStackTrace()).anyMatch(frame ->
					frame.getClassName().startsWith("com.revetsec.conformance.store.DelegatedRefresh")
							&& frame.getMethodName().equals(test))) return failure.getMessage();
			throw failure;
		}
		return fail("Expected " + test + " to reject the store");
	}

	@Test void contractsDetectIgnoredPredicatesAndReceipts() throws Exception {
		detected("generationFenceOnInsert", new Broken()::generation);
		detected("expiredSeedCannotPublish", new Broken()::expiry);
		detected("closureWinsAgainstAnOldOwner", new Broken()::close);
		detected("suspensionStopsRefresh", new Broken()::suspension);
		detected("definitiveRefusals", new Broken()::reply);
		detected("cleanupReservationAndOneUse", new Broken()::cleanup);
		detected("sharedRevisionAndAtomicOwnership", new Broken()::revisions);
	}

	@Test void independentFaultsFailTheCorrespondingWriteCheck() throws Exception {
		assertTrue(detected("generationFenceOnUpdate", new FaultyStore(Fault.ACCOUNT_ON_UPDATE)::generation).contains("account fence on update"));
		assertTrue(detected("suspensionFenceOnUpdate", new FaultyStore(Fault.ACCOUNT_ON_UPDATE)::suspension).contains("account fence on update"));
		assertTrue(detected("suspensionBeforeAdmission", new FaultyStore(Fault.ACCOUNT_ON_UPDATE)::admission).contains("submission after suspension"));
		assertTrue(detected("takeoverRequiresStoreTimeAtLeaseEnd", new FaultyStore(Fault.LOWER_BOUND)::lower).contains("takeover before lease end"));
		assertTrue(detected("expiredClaimCannotApply", new FaultyStore(Fault.UPPER_ON_UPDATE)::upper).contains("expired claim update"));
		assertTrue(detected("lateReplacementCannotChangeClaimedJob", new FaultyStore(Fault.CLAIMED_JOB)::lateJob).contains("claimed cleanup job changed"));
	}
}
