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

import com.revetsec.oidc.*;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static com.revetsec.oidc.DelegatedRefreshStore.ChangeStatus.*;
import static org.junit.jupiter.api.Assertions.*;

/** Deterministic failure effects at the authoritative write.
 * @since 1.3.0
 */
public abstract class DelegatedRefreshControlledStoreConformanceTests extends DelegatedRefreshStoreConformanceTests {
	/** Moves the backend clock to this instant. */
	protected abstract void advanceStoreTimeTo(@NonNull Instant time) throws Exception;
	/** Persist the next conditional change but lose its acknowledgement. */
	protected abstract void loseNextWriteAcknowledgement();
	/** Report a definitive refusal with no effect. */
	protected abstract void refuseNextChange();
	/** Report an outage before starting a change. */
	protected abstract void failNextChange();

	/** Returns the isolated one-use cleanup queue for this fixture.
	 * @return the cleanup view
	 * @since 1.3.0
	 */
	protected abstract @NonNull DelegatedRefreshCleanupStore cleanupStore() throws Exception;

	/** Upper time bound is exclusive at the authoritative decision. */
	@Test protected final void expiredSeedCannotPublish() throws Exception {
		var a = fresh();
		var change = insert(a);
		advanceStoreTimeTo(change.getValidBefore().orElseThrow());
		assertEquals(CONFLICT, a.compareAndSet(change, LIMIT));
		assertInstanceOf(ReadResult.Missing.class, a.read(ID, LIMIT));
	}

	// Capture a real claim without applying it. Simulate a reader at the indicated
	// instant while the authority deciding the write retains its own clock.
	private @NonNull Change claimAt(@NonNull DelegatedRefreshStore store, @NonNull Instant observed) {
		var delayed = new AtomicReference<Change>();
		var view = new DelegatedRefreshStore() {
			@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) {
				var found = (ReadResult.Found) store.read(id, left);
				return ReadResult.fromSnapshot(found.getSnapshot(), observed);
			}
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
				delayed.set(change);
				return UNAVAILABLE;
			}
		};
		assertInstanceOf(DelegatedRefreshResult.Unavailable.class,
				coordinator(view, () -> fail("unexpected send")).getAccessTokenResult(ID, 0L, LIMIT));
		return java.util.Objects.requireNonNull(delayed.get());
	}

	private static void unchanged(@NonNull DelegatedRefreshStore store, @NonNull Snapshot expected) {
		var current = assertInstanceOf(ReadResult.Found.class, store.read(ID, LIMIT)).getSnapshot();
		assertEquals(expected.getRevision(), current.getRevision());
		assertArrayEquals(expected.getProtectedData(), current.getProtectedData());
	}

	/** Only the authority can decide whether a lease has ended. The lower bound is inclusive. */
	@Test protected final void takeoverRequiresStoreTimeAtLeaseEnd() throws Exception {
		var a = fresh();
		var b = secondView(a);
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		Instant now = this.now.updateAndGet(value -> value.plusSeconds(301));
		advanceStoreTimeTo(now);
		var first = claimAt(a, now);
		assertEquals(APPLIED, a.compareAndSet(first, LIMIT));
		Instant end = first.getValidBefore().orElseThrow();
		var takeover = claimAt(b, end);
		assertEquals(end, takeover.getValidFrom().orElseThrow());
		assertEquals(CONFLICT, b.compareAndSet(takeover, LIMIT), "takeover before lease end");
		unchanged(a, first.getReplacement());
		advanceStoreTimeTo(end);
		assertEquals(APPLIED, b.compareAndSet(takeover, LIMIT));
	}

	/** An update arriving exactly at its upper bound has no effect. */
	@Test protected final void expiredClaimCannotApply() throws Exception {
		var a = fresh();
		var seed = insert(a);
		assertEquals(APPLIED, a.compareAndSet(seed, LIMIT));
		Instant now = this.now.updateAndGet(value -> value.plusSeconds(301));
		advanceStoreTimeTo(now);
		var claim = claimAt(a, now);
		advanceStoreTimeTo(claim.getValidBefore().orElseThrow());
		assertEquals(CONFLICT, secondView(a).compareAndSet(claim, LIMIT), "expired claim update");
		unchanged(a, seed.getReplacement());
	}

	/** No-effect answers never hide a change. */
	@Test protected final void definitiveRefusals() throws Exception {
		var a = fresh();
		var b = secondView(a);
		var seed = insert(a);
		refuseNextChange();
		assertEquals(REFUSED, a.compareAndSet(seed, LIMIT));
		failNextChange();
		assertEquals(UNAVAILABLE, a.compareAndSet(seed, LIMIT));
		assertInstanceOf(ReadResult.Missing.class, b.read(ID, LIMIT));
		loseNextWriteAcknowledgement();
		assertEquals(INDETERMINATE, a.compareAndSet(seed, LIMIT));
		assertInstanceOf(ReadResult.Found.class, secondView(a).read(ID, LIMIT));
	}

	/** The losing caller returns no access. Only another authoritative read recovers a committed publication. */
	@Test protected final void publicationReplyLostAfterPost() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		advanceStoreTimeTo(this.now.updateAndGet(now -> now.plusSeconds(301)));
		var posts = new AtomicInteger();
		var c = coordinator(a, () -> {
			posts.incrementAndGet();
			loseNextWriteAcknowledgement();
		});
		assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		var after = coordinator(secondView(a), posts::incrementAndGet);
		assertEquals(1L, assertInstanceOf(DelegatedRefreshResult.Ready.class, after.getAccessTokenResult(ID, 0L, LIMIT)).getGeneration());
		assertEquals(1, posts.get());
	}

	/** An account fence installed after admission forbids late publication. */
	@Test protected final void noLatePublication() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		advanceStoreTimeTo(this.now.updateAndGet(now -> now.plusSeconds(301)));
		var c = coordinator(a, () -> {
			try { advanceAccountGeneration(ID); }
			catch (Exception failure) { throw new IllegalStateException(failure); }
		});
		assertFalse(c.getAccessTokenResult(ID, 0L, LIMIT) instanceof DelegatedRefreshResult.Ready);
		assertInstanceOf(ReadResult.Closed.class, secondView(a).read(ID, LIMIT));
	}

	/** Store expiry alone is enough to force a refresh. No advance of the local clock. */
	@Test protected final void authoritativeTimeWins() throws Exception {
		var a = fresh();
		var seed = insert(a);
		assertEquals(APPLIED, a.compareAndSet(seed, LIMIT));
		advanceStoreTimeTo(seed.getValidBefore().orElseThrow());
		var posts = new AtomicInteger();
		assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class,
				coordinator(a, posts::incrementAndGet, GrantResponseClient.Reply.REFUSE).getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(1, posts.get());
	}

	/** One exact closed revision, no concurrent delivery, and no reuse after a possible send. */
	@Test protected final void cleanupReservationAndOneUse() throws Exception {
		var store = fresh();
		assertEquals(APPLIED, store.compareAndSet(insert(store), LIMIT));
		var queue = cleanupStore();
		assertInstanceOf(ReadResult.Missing.class, queue.claim(ID, 1L, LIMIT));
		closeFamily(ID);
		assertInstanceOf(ReadResult.Missing.class, queue.claim(ID, 0L, LIMIT));
		assertInstanceOf(ReadResult.Missing.class, queue.claim("different", 1L, LIMIT));
		var job = assertInstanceOf(ReadResult.Found.class, queue.claim(ID, 1L, LIMIT)).getSnapshot();
		assertEquals(ID, job.getFamilyId());
		assertEquals(3L, job.getAccountGeneration());
		assertEquals(0L, job.getRevision());
		assertInstanceOf(ReadResult.Missing.class, cleanupStore().claim(ID, 1L, LIMIT));
		assertFalse(queue.recordDisposition(ID, 2L, DelegatedRefreshCleanupStore.Status.ACCEPTED, LIMIT));
		assertTrue(queue.recordDisposition(ID, 1L, DelegatedRefreshCleanupStore.Status.UNAVAILABLE, LIMIT));
		assertInstanceOf(ReadResult.Found.class, cleanupStore().claim(ID, 1L, LIMIT));
		assertTrue(queue.recordDisposition(ID, 1L, DelegatedRefreshCleanupStore.Status.UNCERTAIN, LIMIT));
		assertFalse(queue.recordDisposition(ID, 1L, DelegatedRefreshCleanupStore.Status.ACCEPTED, LIMIT));
		assertInstanceOf(ReadResult.Missing.class, cleanupStore().claim(ID, 1L, LIMIT));
		assertInstanceOf(ReadResult.Closed.class, store.read(ID, LIMIT));
	}

	/** A late rotation cannot replace a cleanup job already held by a worker. */
	@Test protected final void lateReplacementCannotChangeClaimedJob() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		advanceStoreTimeTo(this.now.updateAndGet(now -> now.plusSeconds(301)));
		var queue = cleanupStore();
		var claimed = new AtomicReference<Snapshot>();
		var c = coordinator(a, () -> {
			try { closeFamily(ID); }
			catch (Exception failure) { throw new IllegalStateException(failure); }
			claimed.set(((ReadResult.Found) queue.claim(ID, 3L, LIMIT)).getSnapshot());
		});
		assertFalse(c.getAccessTokenResult(ID, 0L, LIMIT) instanceof DelegatedRefreshResult.Ready);
		var original = java.util.Objects.requireNonNull(claimed.get());
		assertInstanceOf(ReadResult.Closed.class, secondView(a).read(ID, LIMIT));
		assertTrue(queue.recordDisposition(ID, 3L, DelegatedRefreshCleanupStore.Status.UNAVAILABLE, LIMIT));
		var again = assertInstanceOf(ReadResult.Found.class, cleanupStore().claim(ID, 3L, LIMIT)).getSnapshot();
		assertArrayEquals(original.getProtectedData(), again.getProtectedData(), "claimed cleanup job changed");
		assertEquals(original.getRevision(), again.getRevision());
	}

	/** The grant closes between admission and publication. Only the sealed late job survives. */
	@Test protected final void closedWhileSubmitting() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		advanceStoreTimeTo(this.now.updateAndGet(now -> now.plusSeconds(301)));
		var c = coordinator(a, () -> {
			try { closeFamily(ID); }
			catch (Exception failure) { throw new IllegalStateException(failure); }
		});
		assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		assertInstanceOf(ReadResult.Closed.class, secondView(a).read(ID, LIMIT));
		var queue = cleanupStore();
		var job = assertInstanceOf(ReadResult.Found.class, queue.claim(ID, 3L, LIMIT)).getSnapshot();
		assertEquals(3L, job.getRevision());
		assertTrue(queue.recordDisposition(ID, 3L, DelegatedRefreshCleanupStore.Status.UNAVAILABLE, LIMIT));
		var posts = new AtomicInteger();
		var worker = coordinator(secondView(a), posts::incrementAndGet);
		assertEquals(DelegatedRefreshCleanupStore.Status.ACCEPTED, worker.revokeClosedFamilyResult(ID, 3L, queue, LIMIT));
		assertEquals(DelegatedRefreshCleanupStore.Status.INELIGIBLE, worker.revokeClosedFamilyResult(ID, 3L, queue, LIMIT));
		assertEquals(1, posts.get());
	}
}
