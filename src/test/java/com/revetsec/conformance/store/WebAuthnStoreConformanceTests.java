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

import com.revetsec.webauthn.WebAuthnStore;
import com.revetsec.webauthn.WebAuthnStoreCommitReceipt;
import com.revetsec.webauthn.WebAuthnStoreCommitResult;
import com.revetsec.webauthn.WebAuthnStoreEntry;
import com.revetsec.webauthn.WebAuthnStoreKey;
import com.revetsec.webauthn.WebAuthnStoreReadResult;
import com.revetsec.webauthn.WebAuthnStoreSnapshot;
import com.revetsec.webauthn.WebAuthnStoreWrite;

import com.revetsec.StoreTemporalCondition;
import com.revetsec.StoreTimeObservation;
import com.revetsec.internal.StoreTimeAccess;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Portable WebAuthn store contract checks; subclasses supply a fresh empty authoritative scope.
 * Durable and nonblocking progress require separate backend-specific controls.
 * @since 1.1.0
 */
@javax.annotation.concurrent.NotThreadSafe
public abstract class WebAuthnStoreConformanceTests {
 /** @since 1.1.0 */
 protected static final @NonNull Duration BUDGET=Duration.ofSeconds(5);
 /** @since 1.1.0 */
 protected static final @NonNull String NAMESPACE="conformance";
 /** @since 1.1.0 */
 protected static final @NonNull String RP_ID="login.example.com";
 /** @since 1.1.0 */
 protected static final @NonNull WebAuthnStoreKey ROOT=WebAuthnStoreKey.forNamespaceClock(NAMESPACE, RP_ID);
 /** @since 1.1.0 */
 protected static final @NonNull WebAuthnStoreKey FIRST=WebAuthnStoreKey.forCredential(NAMESPACE, RP_ID,new byte[]{1});
 /** @since 1.1.0 */
 protected static final @NonNull WebAuthnStoreKey SECOND=WebAuthnStoreKey.forCredential(NAMESPACE, RP_ID,new byte[]{2});

 /** @since 1.1.0 */
 protected abstract @NonNull WebAuthnStore newStore();
 /** @since 1.1.0 */
 protected abstract @NonNull WebAuthnStore newStoreWithEntryLimit(@NonNull Integer maximumEntries);
 /** @since 1.1.0 */
 protected abstract void advanceAuthorityPast(@NonNull WebAuthnStore store,@NonNull Instant exclusiveEnd)throws Exception;

 /** @since 1.1.0 */
 @Test protected final void completeReadSetConflictCancelsTheWholeWrite() {
  WebAuthnStore store=initialized();
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST,SECOND));
  assertEquals(Set.of(ROOT,FIRST,SECOND),before.getEntries().keySet());
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,before.getEntry(FIRST));
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,before.getEntry(SECOND));
  WebAuthnStoreWrite proposed=write(before,List.of(
    WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{11}),
    WebAuthnStoreWrite.Mutation.insert(SECOND,new byte[]{12})));
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,store.compareAndCommit(write(snapshot(store,Set.of(ROOT,SECOND)),
    List.of(WebAuthnStoreWrite.Mutation.insert(SECOND,new byte[]{22}))),BUDGET).getStatus());
  assertEquals(WebAuthnStoreCommitResult.CONFLICT,store.compareAndCommit(proposed,BUDGET).getStatus());
  WebAuthnStoreSnapshot after=snapshot(store,Set.of(ROOT,FIRST,SECOND));
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,after.getEntry(FIRST));
  assertArrayEquals(new byte[]{22},present(after,SECOND).getSealedBytes());
 }

 /** @since 1.1.0 */
 @Test protected final void changedReadOnlyCredentialInvalidatesAWriteAndABarrier() {
  WebAuthnStore store = initialized();
  WebAuthnStoreSnapshot empty = snapshot(store, Set.of(ROOT, SECOND));
  assertEquals(WebAuthnStoreCommitResult.COMMITTED, store.compareAndCommit(write(empty,
    List.of(WebAuthnStoreWrite.Mutation.insert(SECOND, new byte[]{21}))), BUDGET).getStatus());

  WebAuthnStoreSnapshot observed = snapshot(store, Set.of(ROOT, FIRST, SECOND));
  WebAuthnStoreWrite insert = write(observed, List.of(WebAuthnStoreWrite.Mutation.insert(FIRST, new byte[]{11})));
  WebAuthnStoreWrite barrier = write(observed, List.of());
  WebAuthnStoreWrite replacement = write(observed, List.of(WebAuthnStoreWrite.Mutation.replace(SECOND, new byte[]{22})));
  WebAuthnStoreCommitReceipt committed = store.compareAndCommit(replacement, BUDGET);
  assertEquals(WebAuthnStoreCommitResult.COMMITTED, committed.getStatus());
  StoreTimingAssertions.assertValidated(observed.getTimeObservation(), replacement.getTemporalCondition(), committed.getTiming().orElseThrow());

  assertEquals(WebAuthnStoreCommitResult.CONFLICT, store.compareAndCommit(insert, BUDGET).getStatus());
  assertEquals(WebAuthnStoreCommitResult.CONFLICT, store.compareAndCommit(barrier, BUDGET).getStatus());
  WebAuthnStoreSnapshot after = snapshot(store, Set.of(FIRST, SECOND));
  assertInstanceOf(WebAuthnStoreEntry.Absent.class, after.getEntry(FIRST));
  assertArrayEquals(new byte[]{22}, present(after, SECOND).getSealedBytes());
 }

 /** @since 1.1.0 */
 @Test protected final void barrierChecksPredicatesWithoutRewritingVersions() {
  WebAuthnStore store=initialized();
  WebAuthnStoreSnapshot empty=snapshot(store,Set.of(ROOT,FIRST));
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,store.compareAndCommit(write(empty,
    List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{31}))),BUDGET).getStatus());
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST));
  byte[] rootVersion=present(before,ROOT).getVersion(),firstVersion=present(before,FIRST).getVersion();
  WebAuthnStoreWrite barrier=write(before,List.of());
  WebAuthnStoreCommitReceipt receipt=store.compareAndCommit(barrier,BUDGET);
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,receipt.getStatus());
  StoreTimingAssertions.assertValidated(before.getTimeObservation(), barrier.getTemporalCondition(), receipt.getTiming().orElseThrow());
  WebAuthnStoreSnapshot after=snapshot(store,Set.of(ROOT,FIRST));
  assertArrayEquals(rootVersion,present(after,ROOT).getVersion());
  assertArrayEquals(firstVersion,present(after,FIRST).getVersion());
  assertArrayEquals(new byte[]{31},present(after,FIRST).getSealedBytes());
 }

 /** @since 1.1.0 */
 @Test protected final void futureFloorAndEmptyBudgetRefuseWithoutAnyWrite() {
  WebAuthnStore store=initialized();
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST));
  StoreTimeObservation.Healthy observed=assertInstanceOf(StoreTimeObservation.Healthy.class,before.getTimeObservation());
  StoreTemporalCondition future=StoreTimeAccess.get().fromObservation(observed,observed.getObservedAt().plusSeconds(3600),null);
  WebAuthnStoreWrite tooEarly=WebAuthnStoreWrite.fromSnapshotAndMutations(before,
    List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{41})),future);
  assertEquals(WebAuthnStoreCommitResult.TIME_BEFORE_FLOOR,store.compareAndCommit(tooEarly,BUDGET).getStatus());
  assertEquals(WebAuthnStoreCommitResult.UNAVAILABLE,store.compareAndCommit(write(before,
    List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{42}))),Duration.ZERO).getStatus());
  assertInstanceOf(WebAuthnStoreReadResult.Unavailable.class,store.read(Set.of(ROOT),Duration.ZERO));
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,snapshot(store,Set.of(FIRST)).getEntry(FIRST));
 }

 /** @since 1.1.0 */
 @Test protected final void expiredExclusiveWindowRefusesWithoutMutation() throws Exception {
  WebAuthnStore store=initialized();
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST));
  StoreTimeObservation.Healthy observed=assertInstanceOf(StoreTimeObservation.Healthy.class,before.getTimeObservation());
  StoreTemporalCondition expired=StoreTimeAccess.get().fromObservation(observed,
    observed.getObservedAt(),observed.getObservedAt().plusNanos(1));
  WebAuthnStoreWrite attempted=WebAuthnStoreWrite.fromSnapshotAndMutations(before,
    List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{43})),expired);
  advanceAuthorityPast(store,observed.getObservedAt().plusNanos(1));
  assertEquals(WebAuthnStoreCommitResult.TIME_EXPIRED,store.compareAndCommit(attempted,BUDGET).getStatus());
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,snapshot(store,Set.of(FIRST)).getEntry(FIRST));
 }

 /** @since 1.1.0 */
 @Test protected final void capacityRefusalPreservesTheNamespaceRoot() {
  WebAuthnStore store=newStoreWithEntryLimit(1);
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,store.compareAndCommit(write(snapshot(store,Set.of(ROOT)),
    List.of(WebAuthnStoreWrite.Mutation.insert(ROOT,new byte[]{1}))),BUDGET).getStatus());
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST));
  assertEquals(WebAuthnStoreCommitResult.CAPACITY,store.compareAndCommit(write(before,
    List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{44}))),BUDGET).getStatus());
  WebAuthnStoreSnapshot after=snapshot(store,Set.of(ROOT,FIRST));
  assertArrayEquals(present(before,ROOT).getVersion(),present(after,ROOT).getVersion());
  assertInstanceOf(WebAuthnStoreEntry.Absent.class,after.getEntry(FIRST));
 }

 /** @since 1.1.0 */
 @Test protected final void sameAbsenceHasOneWinnerAndReplacementChangesVersion() throws Exception {
  WebAuthnStore store=initialized();
  WebAuthnStoreSnapshot before=snapshot(store,Set.of(ROOT,FIRST));
  WebAuthnStoreWrite one=write(before,List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{51})));
  WebAuthnStoreWrite two=write(before,List.of(WebAuthnStoreWrite.Mutation.insert(FIRST,new byte[]{52})));
  race(store, one, two);
  WebAuthnStoreSnapshot current=snapshot(store,Set.of(ROOT,FIRST));byte[] old=present(current,FIRST).getVersion();
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,store.compareAndCommit(write(current,
    List.of(WebAuthnStoreWrite.Mutation.replace(FIRST,new byte[]{53}))),BUDGET).getStatus());
  WebAuthnStoreSnapshot after=snapshot(store,Set.of(FIRST));
  assertFalse(Arrays.equals(old,present(after,FIRST).getVersion()));
  assertArrayEquals(new byte[]{53},present(after,FIRST).getSealedBytes());
 }

 /** @since 1.1.0 */
 @Test protected final void simultaneousReplacementsOfOneCeremonyVersionHaveExactlyOneWinner() throws Exception {
  raceCeremonyMutations(false);
 }

 /** @since 1.1.0 */
 @Test protected final void simultaneousReplacementAndDeletionOfOneCeremonyHaveExactlyOneWinner() throws Exception {
  raceCeremonyMutations(true);
 }

 private void raceCeremonyMutations(boolean deleteSecond) throws Exception {
  var store = initialized();
  var key = WebAuthnStoreKey.forCeremony(NAMESPACE, RP_ID, new byte[32]);
  var empty = snapshot(store, Set.of(ROOT, key));
  var time = assertInstanceOf(StoreTimeObservation.Healthy.class, empty.getTimeObservation());
  var expiry = time.getObservedAt().plusSeconds(300);
  var insert = WebAuthnStoreWrite.Mutation.insertExpiring(key, new byte[]{1}, expiry);
  assertEquals(WebAuthnStoreCommitResult.COMMITTED, store.compareAndCommit(write(empty, List.of(insert)), BUDGET).getStatus());

  var before = snapshot(store, Set.of(ROOT, key));
  var left = WebAuthnStoreWrite.Mutation.replaceExpiring(key, new byte[]{2}, expiry);
  var right = deleteSecond ? WebAuthnStoreWrite.Mutation.delete(key)
    : WebAuthnStoreWrite.Mutation.replaceExpiring(key, new byte[]{3}, expiry);
  boolean leftWon = race(store, write(before, List.of(left)), write(before, List.of(right)));
  var after = snapshot(store, Set.of(key));
  if (deleteSecond && !leftWon) {
   assertInstanceOf(WebAuthnStoreEntry.Absent.class, after.getEntry(key));
  } else {
   assertArrayEquals(leftWon ? new byte[]{2} : new byte[]{3}, present(after, key).getSealedBytes());
   assertFalse(Arrays.equals(present(before, key).getVersion(), present(after, key).getVersion()));
   // Exercise deletion even when the replacement won the concurrent call.
   var fresh = snapshot(store, Set.of(ROOT, key));
   var delete = write(fresh, List.of(WebAuthnStoreWrite.Mutation.delete(key)));
   assertEquals(WebAuthnStoreCommitResult.COMMITTED, store.compareAndCommit(delete, BUDGET).getStatus());
   assertInstanceOf(WebAuthnStoreEntry.Absent.class, snapshot(store, Set.of(key)).getEntry(key));
  }
 }

 private static boolean race(@NonNull WebAuthnStore store, @NonNull WebAuthnStoreWrite left,
   @NonNull WebAuthnStoreWrite right) throws Exception {
  var results = StoreRaces.concurrently(() -> store.compareAndCommit(left, BUDGET).getStatus(),
    () -> store.compareAndCommit(right, BUDGET).getStatus());
  assertEquals(Set.of(WebAuthnStoreCommitResult.COMMITTED, WebAuthnStoreCommitResult.CONFLICT), Set.copyOf(results));
  return results.get(0) == WebAuthnStoreCommitResult.COMMITTED;
 }

 private @NonNull WebAuthnStore initialized(){
  WebAuthnStore store=newStore();
  assertEquals(WebAuthnStoreCommitResult.COMMITTED,store.compareAndCommit(write(snapshot(store,Set.of(ROOT)),
    List.of(WebAuthnStoreWrite.Mutation.insert(ROOT,new byte[]{1}))),BUDGET).getStatus());
  return store;
 }
 /** @since 1.1.0 */
 protected static @NonNull WebAuthnStoreSnapshot snapshot(@NonNull WebAuthnStore store,@NonNull Set<@NonNull WebAuthnStoreKey> keys){
  return assertInstanceOf(WebAuthnStoreReadResult.Available.class,store.read(keys,BUDGET)).getSnapshot();
 }
 /** @since 1.1.0 */
 protected static WebAuthnStoreEntry.@NonNull Present present(@NonNull WebAuthnStoreSnapshot snapshot,@NonNull WebAuthnStoreKey key){
  return assertInstanceOf(WebAuthnStoreEntry.Present.class,snapshot.getEntry(key));
 }
 /** @since 1.1.0 */
 protected static @NonNull WebAuthnStoreWrite write(@NonNull WebAuthnStoreSnapshot snapshot,@NonNull List<WebAuthnStoreWrite.@NonNull Mutation> mutations){
  StoreTimeObservation.Healthy observed=assertInstanceOf(StoreTimeObservation.Healthy.class,snapshot.getTimeObservation());
  return WebAuthnStoreWrite.fromSnapshotAndMutations(snapshot,mutations,
    StoreTimeAccess.get().fromObservation(observed,observed.getObservedAt(),null));
 }
}
