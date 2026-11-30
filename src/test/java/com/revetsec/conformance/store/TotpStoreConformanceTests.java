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

import com.revetsec.totp.TotpStore;
import com.revetsec.totp.TotpStoreCommitReceipt;
import com.revetsec.totp.TotpStoreCommitResult;
import com.revetsec.totp.TotpStoreEntry;
import com.revetsec.totp.TotpStoreKey;
import com.revetsec.totp.TotpStoreReadResult;
import com.revetsec.totp.TotpStoreRecord;
import com.revetsec.totp.TotpStoreSnapshot;
import com.revetsec.totp.TotpStoreWrite;

import com.revetsec.StoreTemporalCondition;
import com.revetsec.StoreTimeObservation;
import com.revetsec.internal.StoreTimeAccess;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Shared transactional contract checks for TOTP stores. A future backend test can subclass this
 * suite and supply a fresh, empty scope plus its own externally controlled epoch transition. These
 * checks exercise observable atomicity and fencing; durable backends also need restart, backup
 * restore, unknown-acknowledgement and fault-injection tests specific to their transaction system.
 * @since 1.1.0
 */
@javax.annotation.concurrent.NotThreadSafe
public abstract class TotpStoreConformanceTests {
 /** @since 1.1.0 */
 protected static final @NonNull Duration BUDGET = Duration.ofSeconds(5);
 /** @since 1.1.0 */
 protected static final @NonNull String NAMESPACE = "conformance-accounts";
 /** @since 1.1.0 */
 protected static final @NonNull String FIRST_EPOCH = "conformance-epoch-one";
 /** @since 1.1.0 */
 protected static final @NonNull String SECOND_EPOCH = "conformance-epoch-two";
 /** @since 1.1.0 */
 protected static final @NonNull TotpStoreKey ROOT = TotpStoreKey.forNamespace(NAMESPACE, FIRST_EPOCH);
 /** @since 1.1.0 */
 protected static final @NonNull TotpStoreKey ACCOUNT = TotpStoreKey.forAccount(NAMESPACE, FIRST_EPOCH, "account-a");
 /** @since 1.1.0 */
 protected static final @NonNull TotpStoreKey OTHER = TotpStoreKey.forAccount(NAMESPACE, FIRST_EPOCH, "account-b");

 /** Creates a new empty store configured with the first namespace and epoch.
  * @since 1.1.0
  */
 protected abstract @NonNull TotpStore newStore();

 /** Creates a fresh scope whose permanent record capacity includes its namespace root.
  * @since 1.1.0
  */
 protected abstract @NonNull TotpStore newStoreWithEntryLimit(@NonNull Integer maximumEntries);

 /** Fences the first epoch and selects the second through the backend's recovery controller.
  * @since 1.1.0
  */
 protected abstract void provisionSecondEpoch(@NonNull TotpStore store);

 /** @since 1.1.0 */
 @Test protected final void initializationIsOneTimeAndRootIsPermanent() {
  TotpStore store = newStore();
  TotpStoreSnapshot absent = snapshot(store, Set.of(ROOT));
  assertInstanceOf(TotpStoreEntry.Absent.class, absent.getEntry(ROOT));
  TotpStoreWrite initialize = initialize(absent, ROOT, 1);
  assertEquals(TotpStoreCommitResult.COMMITTED, commit(store, initialize, BUDGET));
  TotpStoreCommitResult repeated = commit(store, initialize, BUDGET);
  assertTrue(repeated == TotpStoreCommitResult.CONFLICT || repeated == TotpStoreCommitResult.FENCED);
  assertStoredRecord(initialize.getMutations().get(0).getRecord(), snapshot(store, Set.of(ROOT)));
 }

 /** @since 1.1.0 */
 @Test protected final void comparesEveryAbsenceAndVersionBeforeApplyingAnyMutation() {
  TotpStore store = initializedStore();
  TotpStoreSnapshot observed = snapshot(store, Set.of(ROOT, ACCOUNT, OTHER));
  TotpStoreWrite first = update(observed, List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 2))));
  assertEquals(TotpStoreCommitResult.COMMITTED, commit(store, first, BUDGET));
  assertEquals(TotpStoreCommitResult.CONFLICT, commit(store, first, BUDGET));
  TotpStoreWrite staleOtherInsert = update(observed, List.of(TotpStoreWrite.Mutation.insert(record(OTHER, 3))));
  assertEquals(TotpStoreCommitResult.CONFLICT, commit(store, staleOtherInsert, BUDGET));
  assertInstanceOf(TotpStoreEntry.Absent.class, snapshot(store, Set.of(ROOT, OTHER)).getEntry(OTHER));

  TotpStoreSnapshot current = snapshot(store, Set.of(ROOT, ACCOUNT, OTHER));
  TotpStoreRecord replacement = record(ACCOUNT, 4);
  TotpStoreRecord insertion = record(OTHER, 5);
  TotpStoreWrite both = update(current, List.of(
    TotpStoreWrite.Mutation.replace(replacement), TotpStoreWrite.Mutation.insert(insertion)));
  TotpStoreCommitReceipt committed = store.compareAndCommit(both, BUDGET);
  assertEquals(TotpStoreCommitResult.COMMITTED, committed.getStatus());
  StoreTimingAssertions.assertValidated(current.getTimeObservation(), both.getTemporalCondition(), committed.getTiming().orElseThrow());
  TotpStoreSnapshot after = snapshot(store, Set.of(ROOT, ACCOUNT, OTHER));
  assertStoredRecord(replacement, after);
  assertStoredRecord(insertion, after);
  assertEquals(TotpStoreCommitResult.CONFLICT, commit(store, update(current, List.of()), BUDGET));
 }

 /** @since 1.1.0 */
 @Test protected final void simultaneousWritersToOneAbsenceHaveExactlyOneWinner() throws Exception {
  TotpStore store = initializedStore();
  TotpStoreSnapshot observed = snapshot(store, Set.of(ROOT, ACCOUNT));
  TotpStoreWrite firstWrite = update(observed, List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 2))));
  TotpStoreWrite secondWrite = update(observed, List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 3))));
  var results = StoreRaces.concurrently(() -> commit(store, firstWrite, BUDGET),
    () -> commit(store, secondWrite, BUDGET));
  assertEquals(Set.of(TotpStoreCommitResult.COMMITTED, TotpStoreCommitResult.CONFLICT), Set.copyOf(results));
 }

 /** @since 1.1.0 */
 @Test protected final void simultaneousReplacementsOfOneVersionHaveExactlyOneWinner() throws Exception {
  TotpStore store = initializedStore();
  var empty = snapshot(store, Set.of(ROOT, ACCOUNT));
  assertEquals(TotpStoreCommitResult.COMMITTED, commit(store, update(empty,
    List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 2)))), BUDGET));

  var before = snapshot(store, Set.of(ROOT, ACCOUNT));
  var first = record(ACCOUNT, 3);
  var second = record(ACCOUNT, 4);
  var left = update(before, List.of(TotpStoreWrite.Mutation.replace(first)));
  var right = update(before, List.of(TotpStoreWrite.Mutation.replace(second)));
  var results = StoreRaces.concurrently(() -> commit(store, left, BUDGET), () -> commit(store, right, BUDGET));
  assertEquals(Set.of(TotpStoreCommitResult.COMMITTED, TotpStoreCommitResult.CONFLICT), Set.copyOf(results));
  assertStoredRecord(results.get(0) == TotpStoreCommitResult.COMMITTED ? first : second, snapshot(store, Set.of(ACCOUNT)));
 }

 /** @since 1.1.0 */
 @Test protected final void conditionOnlyBarrierReturnsTimingWithoutRewritingTheRoot() {
  TotpStore store = initializedStore();
  TotpStoreSnapshot before = snapshot(store, Set.of(ROOT));
  TotpStoreWrite barrier = update(before, List.of());
  TotpStoreCommitReceipt receipt = store.compareAndCommit(barrier, BUDGET);
  assertEquals(TotpStoreCommitResult.COMMITTED, receipt.getStatus());
  StoreTimingAssertions.assertValidated(before.getTimeObservation(), barrier.getTemporalCondition(), receipt.getTiming().orElseThrow());
  TotpStoreSnapshot after = snapshot(store, Set.of(ROOT));
  assertEquals(present(before, ROOT).getVersion(), present(after, ROOT).getVersion());
  assertArrayEquals(present(before, ROOT).getSealedBytes(), present(after, ROOT).getSealedBytes());
 }

 /** @since 1.1.0 */
 @Test protected final void futureFloorAndExhaustedBudgetRefuseWithoutMutation() {
  TotpStore store = initializedStore();
  TotpStoreSnapshot before = snapshot(store, Set.of(ROOT, ACCOUNT));
  StoreTimeObservation.Healthy time = assertInstanceOf(StoreTimeObservation.Healthy.class,
    before.getTimeObservation());
  StoreTemporalCondition future = StoreTimeAccess.get().fromObservation(time,
    time.getObservedAt().plusSeconds(3600), null);
  TotpStoreWrite tooEarly = TotpStoreWrite.fromSnapshotAndMutations(TotpStoreWrite.Purpose.UPDATE,
    before, List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 6))), future);
  assertEquals(TotpStoreCommitResult.TIME_BEFORE_FLOOR, commit(store, tooEarly, BUDGET));
  assertEquals(TotpStoreCommitResult.UNAVAILABLE, commit(store, update(before,
    List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 7)))), Duration.ZERO));
  assertInstanceOf(TotpStoreReadResult.Unavailable.class, store.read(Set.of(ROOT), Duration.ZERO));
  assertInstanceOf(TotpStoreEntry.Absent.class, snapshot(store, Set.of(ROOT, ACCOUNT)).getEntry(ACCOUNT));
 }

 /** @since 1.1.0 */
 @Test protected final void capacityRefusalPreservesThePermanentRootAndConfirmedAbsence() {
  TotpStore store = newStoreWithEntryLimit(1);
  TotpStoreSnapshot empty = snapshot(store, Set.of(ROOT));
  assertEquals(TotpStoreCommitResult.COMMITTED,
    commit(store, initialize(empty, ROOT, 1), BUDGET));
  TotpStoreSnapshot before = snapshot(store, Set.of(ROOT, ACCOUNT));
  TotpStoreWrite attempted = update(before,
    List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 8))));
  assertEquals(TotpStoreCommitResult.CAPACITY_REFUSED, commit(store, attempted, BUDGET));
  TotpStoreSnapshot after = snapshot(store, Set.of(ROOT, ACCOUNT));
  assertEquals(present(before, ROOT).getVersion(), present(after, ROOT).getVersion());
  assertInstanceOf(TotpStoreEntry.Absent.class, after.getEntry(ACCOUNT));
 }

 /** @since 1.1.0 */
 @Test protected final void epochChangeFencesOldReadsAndCommitsIncludingStaleSnapshots() {
  TotpStore store = initializedStore();
  TotpStoreSnapshot oldSnapshot = snapshot(store, Set.of(ROOT, ACCOUNT));
  TotpStoreWrite oldWrite = update(oldSnapshot, List.of(TotpStoreWrite.Mutation.insert(record(ACCOUNT, 2))));
  provisionSecondEpoch(store);
  assertInstanceOf(TotpStoreReadResult.Fenced.class, store.read(Set.of(ROOT), BUDGET));
  assertEquals(TotpStoreCommitResult.FENCED, commit(store, oldWrite, BUDGET));

  TotpStoreKey newRoot = TotpStoreKey.forNamespace(NAMESPACE, SECOND_EPOCH);
  TotpStoreKey newAccount = TotpStoreKey.forAccount(NAMESPACE, SECOND_EPOCH, "account-a");
  TotpStoreSnapshot absent = snapshot(store, Set.of(newRoot));
  assertInstanceOf(TotpStoreEntry.Absent.class, absent.getEntry(newRoot));
  assertEquals(TotpStoreCommitResult.COMMITTED, commit(store, initialize(absent, newRoot, 3), BUDGET));
  assertInstanceOf(TotpStoreEntry.Absent.class, snapshot(store, Set.of(newRoot, newAccount)).getEntry(newAccount));
  assertEquals(TotpStoreCommitResult.FENCED, commit(store, oldWrite, BUDGET));
 }

 private @NonNull TotpStore initializedStore() {
  TotpStore store = newStore();
  assertEquals(TotpStoreCommitResult.COMMITTED,
    commit(store, initialize(snapshot(store, Set.of(ROOT)), ROOT, 1), BUDGET));
  return store;
 }
 /** @since 1.1.0 */
 protected static @NonNull TotpStoreSnapshot snapshot(@NonNull TotpStore store,
   @NonNull Set<@NonNull TotpStoreKey> keys) {
  TotpStoreReadResult.Available available = assertInstanceOf(TotpStoreReadResult.Available.class,
    store.read(keys, BUDGET));
  assertEquals(keys, available.getSnapshot().getEntries().keySet());
  return available.getSnapshot();
 }
 /** @since 1.1.0 */
 protected static @NonNull TotpStoreWrite initialize(@NonNull TotpStoreSnapshot snapshot,
   @NonNull TotpStoreKey key, @NonNull Integer value) {
  return TotpStoreWrite.fromSnapshotAndMutations(TotpStoreWrite.Purpose.INITIALIZE_NAMESPACE, snapshot,
    List.of(TotpStoreWrite.Mutation.insert(record(key, value))), condition(snapshot));
 }
 /** @since 1.1.0 */
 protected static @NonNull TotpStoreWrite update(@NonNull TotpStoreSnapshot snapshot,
   @NonNull List<TotpStoreWrite.@NonNull Mutation> mutations) {
  return TotpStoreWrite.fromSnapshotAndMutations(TotpStoreWrite.Purpose.UPDATE, snapshot, mutations, condition(snapshot));
 }
 /** @since 1.1.0 */
 protected static @NonNull TotpStoreRecord present(@NonNull TotpStoreSnapshot snapshot,
   @NonNull TotpStoreKey key) {
  return assertInstanceOf(TotpStoreEntry.Present.class, snapshot.getEntry(key)).getRecord();
 }
 private static void assertStoredRecord(@NonNull TotpStoreRecord expected, @NonNull TotpStoreSnapshot snapshot) {
  TotpStoreRecord stored = present(snapshot, expected.getKey());
  assertEquals(expected.getKey(), stored.getKey());
  assertEquals(expected.getVersion(), stored.getVersion());
  assertArrayEquals(expected.getSealedBytes(), stored.getSealedBytes());
 }
 /** @since 1.1.0 */
 protected static @NonNull TotpStoreRecord record(@NonNull TotpStoreKey key, @NonNull Integer value) {
  byte[] version = new byte[32];
  byte payload = value.byteValue();
  Arrays.fill(version, payload);
  return TotpStoreRecord.fromStoredForm(key, Base64.getUrlEncoder().withoutPadding().encodeToString(version),
    new byte[] {payload});
 }

 /** @since 1.1.0 */
 protected static @NonNull TotpStoreCommitResult commit(@NonNull TotpStore store, @NonNull TotpStoreWrite write,
   @NonNull Duration remainingBudget) {
  return store.compareAndCommit(write, remainingBudget).getStatus();
 }
 /** @since 1.1.0 */
 protected static @NonNull StoreTemporalCondition condition(@NonNull TotpStoreSnapshot snapshot) {
  StoreTimeObservation.Healthy time = assertInstanceOf(StoreTimeObservation.Healthy.class, snapshot.getTimeObservation());
  return StoreTimeAccess.get().fromObservation(time, time.getObservedAt(), null);
 }
}
