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

import com.revetsec.oauth.server.OAuthAuthorizationServerStore;
import com.revetsec.oauth.server.OAuthStoreCommitReceipt;
import com.revetsec.oauth.server.OAuthStoreCommitStatus;
import com.revetsec.oauth.server.OAuthStoreEntry;
import com.revetsec.oauth.server.OAuthStoreKey;
import com.revetsec.oauth.server.OAuthStoreReadResult;
import com.revetsec.oauth.server.OAuthStoreTransaction;

import com.revetsec.StoreTemporalCondition;
import com.revetsec.StoreTimeObservation;
import com.revetsec.internal.StoreTimeAccess;
import com.revetsec.internal.StoreTimeRules;
import com.revetsec.internal.issuer.IssuerStoreTransactionAccess;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Portable issuer-store transaction checks. Subclasses control an independent authority and
 * provide a fresh empty namespace; durability and cross-process progress are separate profiles.
 * @since 1.1.0
 */
@javax.annotation.concurrent.NotThreadSafe
public abstract class OAuthStoreConformanceTests {
 private static final @NonNull Duration BUDGET=Duration.ofSeconds(5);
 /** @since 1.1.0 */
 protected static final @NonNull Instant NOW=Instant.parse("2026-10-04T00:00:00Z");
 /** Encoded namespace identifier for provisioning the test backend.
  * @since 1.1.0
  */
 protected static final @NonNull String NAMESPACE=nonce(1);
 private static final @NonNull OAuthStoreKey ROOT=key(OAuthStoreKey.Kind.ISSUER_STATE,1);
 private static final @NonNull OAuthStoreKey SUBJECT=key(OAuthStoreKey.Kind.SUBJECT_STATE,2);
 private static final @NonNull OAuthStoreKey CODE=key(OAuthStoreKey.Kind.CODE,3);

 /** @since 1.1.0 */
 protected abstract @NonNull OAuthAuthorizationServerStore newStore();
 /** @since 1.1.0 */
 protected abstract @NonNull OAuthAuthorizationServerStore newStoreWithEntryLimit(@NonNull Integer maximumEntries);
 /** Change UTC availability while preserving data, operational admission and generations.
  * @since 1.1.0
  */
 protected abstract void setAuthorityHealthy(@NonNull OAuthAuthorizationServerStore store, @NonNull Boolean healthy);
 /** @since 1.1.0 */
 protected abstract void advanceAuthorityTo(@NonNull OAuthAuthorizationServerStore store,@NonNull Instant instant);
 /** Install a fresh clock generation while preserving recovery admission and stored records.
  * @since 1.1.0
  */
 protected abstract void rotateClockGeneration(@NonNull OAuthAuthorizationServerStore store);
 /** Install a fresh recovery generation while preserving the clock generation and stored records.
  * @since 1.1.0
  */
 protected abstract void rotateRecoveryGeneration(@NonNull OAuthAuthorizationServerStore store);

 /** @since 1.1.0 */
 @Test protected final void changedUnrelatedConditionCancelsTheWholeMutationSet(){
  OAuthAuthorizationServerStore store=initialized();
  StoreTimeObservation.Healthy time=healthy(store);
  OAuthStoreTransaction proposed=timed(time,List.of(present(ROOT,1),absent(CODE),absent(SUBJECT)),
    List.of(put(entry(ROOT,2)),put(entry(SUBJECT,4))));
  assertEquals(OAuthStoreCommitStatus.COMMITTED,store.commit(timed(time,List.of(present(ROOT,1),absent(CODE)),
    List.of(put(entry(CODE,5)))),BUDGET).getStatus());
  assertEquals(OAuthStoreCommitStatus.CONFLICT,store.commit(proposed,BUDGET).getStatus());
  assertTrue(available(store,SUBJECT).getEntry().isEmpty());
  assertEquals(nonce(1),available(store,ROOT).getEntry().orElseThrow().getVersion());
  assertEquals(nonce(5),available(store,CODE).getEntry().orElseThrow().getVersion());
 }

 /** @since 1.1.0 */
 @Test protected final void multiRecordTransactionCommitsEveryInsertionReplacementAndRemoval() {
  OAuthAuthorizationServerStore store = initialized();
  StoreTimeObservation.Healthy time = healthy(store);
  OAuthStoreEntry subject = entry(SUBJECT,2);
  OAuthStoreEntry code = entry(CODE,3);
  OAuthStoreTransaction insert = timed(time, List.of(present(ROOT,1), absent(SUBJECT), absent(CODE)),
    List.of(put(subject), put(code)));
  OAuthStoreCommitReceipt committed = store.commit(insert, BUDGET);
  assertEquals(OAuthStoreCommitStatus.COMMITTED, committed.getStatus());
  StoreTimingAssertions.assertValidated(time, insert.getTemporalCondition().orElseThrow(), committed.getTiming().orElseThrow());
  assertStoredEntry(store, subject);
  assertStoredEntry(store, code);

  OAuthStoreEntry replacement = entry(SUBJECT,4);
  OAuthStoreTransaction replaceAndRemove = timed(healthy(store), List.of(present(ROOT,1), present(SUBJECT,2), present(CODE,3)),
    List.of(put(replacement), IssuerStoreTransactionAccess.get().remove(CODE)));
  assertEquals(OAuthStoreCommitStatus.COMMITTED, store.commit(replaceAndRemove, BUDGET).getStatus());
  assertStoredEntry(store, replacement);
  assertTrue(available(store, CODE).getEntry().isEmpty());
 }

 /** Every record kind is an ordinary row. A backend that lists the kinds, such as a column constraint, must list them all.
  * @since 1.2.0
  */
 @Test protected final void everyRecordKindIsInsertedReadAndRemovedInOneFullTransaction() {
  OAuthAuthorizationServerStore store = initialized();
  List<OAuthStoreKey> keys = new ArrayList<>();
  for (OAuthStoreKey.Kind kind : OAuthStoreKey.Kind.values()) if (kind != OAuthStoreKey.Kind.ISSUER_STATE) keys.add(key(kind, 20 + keys.size()));
  // The contract allows eight mutations in one transaction.
  assertEquals(8, keys.size());
  List<OAuthStoreEntry> entries = keys.stream().map(key -> entry(key, 2)).toList();
  List<OAuthStoreTransaction.Condition> free = new ArrayList<>(List.of(present(ROOT, 1)));
  keys.forEach(key -> free.add(absent(key)));
  assertEquals(OAuthStoreCommitStatus.COMMITTED, store.commit(timed(healthy(store), free,
    entries.stream().map(OAuthStoreConformanceTests::put).toList()), BUDGET).getStatus());
  entries.forEach(entry -> assertStoredEntry(store, entry));
  assertEquals(OAuthStoreCommitStatus.CONFLICT, store.commit(timed(healthy(store), free,
    entries.stream().map(OAuthStoreConformanceTests::put).toList()), BUDGET).getStatus());

  List<OAuthStoreTransaction.Condition> taken = new ArrayList<>(List.of(present(ROOT, 1)));
  keys.forEach(key -> taken.add(present(key, 2)));
  assertEquals(OAuthStoreCommitStatus.COMMITTED, store.commit(timed(healthy(store), taken,
    keys.stream().map(key -> IssuerStoreTransactionAccess.get().remove(key)).toList()), BUDGET).getStatus());
  keys.forEach(key -> assertTrue(available(store, key).getEntry().isEmpty()));
 }

 private static void assertStoredEntry(@NonNull OAuthAuthorizationServerStore store, @NonNull OAuthStoreEntry expected) {
  OAuthStoreEntry stored = available(store, expected.getKey()).getEntry().orElseThrow();
  assertEquals(expected.getKey(), stored.getKey());
  assertEquals(expected.getVersion(), stored.getVersion());
  assertEquals(expected.getRetainUntil(), stored.getRetainUntil());
  assertEquals(expected.toSealedForm(), stored.toSealedForm());
 }

 /** @since 1.1.0 */
 @Test protected final void conditionOnlyBarrierReturnsTimeWithoutRewritingData(){
  OAuthAuthorizationServerStore store=initialized();
  OAuthStoreEntry before=available(store,ROOT).getEntry().orElseThrow();
  StoreTimeObservation.Healthy time=healthy(store);
  OAuthStoreTransaction barrier=timed(time,List.of(present(ROOT,1)),List.of());
  OAuthStoreCommitReceipt receipt=store.commit(barrier,BUDGET);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,receipt.getStatus());
  StoreTimingAssertions.assertValidated(time, barrier.getTemporalCondition().orElseThrow(), receipt.getTiming().orElseThrow());
  OAuthStoreEntry after=available(store,ROOT).getEntry().orElseThrow();
  assertEquals(before.getVersion(),after.getVersion());
  assertEquals(before.toSealedForm(),after.toSealedForm());
 }

 /** @since 1.1.0 */
 @Test protected final void futureFloorAndNonpositiveBudgetRefuseWithoutEffect(){
  OAuthAuthorizationServerStore store=initialized();StoreTimeObservation.Healthy time=healthy(store);
  StoreTemporalCondition future=StoreTimeAccess.get().fromObservation(time,time.getObservedAt().plusSeconds(3600),null);
  OAuthStoreTransaction tooEarly=IssuerStoreTransactionAccess.get().transaction(OAuthStoreTransaction.Purpose.TIMED,
    time.getAdmission(),future,List.of(present(ROOT,1),absent(CODE)),List.of(put(entry(CODE,6))));
  assertEquals(OAuthStoreCommitStatus.TIME_BEFORE_FLOOR,store.commit(tooEarly,BUDGET).getStatus());
  OAuthStoreTransaction valid=timed(time,List.of(present(ROOT,1),absent(CODE)),List.of(put(entry(CODE,6))));
  assertEquals(OAuthStoreCommitStatus.UNAVAILABLE,store.commit(valid,Duration.ZERO).getStatus());
  assertInstanceOf(OAuthStoreReadResult.Unavailable.class,store.read(ROOT,Duration.ZERO));
  assertTrue(available(store,CODE).getEntry().isEmpty());
 }

 /** @since 1.1.0 */
 @Test protected final void temporalBoundsAreInclusiveBelowAndExclusiveAboveAtNanosecondEdges(){
  OAuthAuthorizationServerStore store=initialized();
  StoreTimeObservation.Healthy time=healthy(store);
  StoreTemporalCondition window=StoreTimeAccess.get().fromObservation(time,
    NOW.plusNanos(1),NOW.plusNanos(3));
  OAuthStoreTransaction barrier=IssuerStoreTransactionAccess.get().transaction(OAuthStoreTransaction.Purpose.TIMED,
    time.getAdmission(),window,List.of(present(ROOT,1)),List.of());
  assertEquals(OAuthStoreCommitStatus.TIME_BEFORE_FLOOR,store.commit(barrier,BUDGET).getStatus());
  advanceAuthorityTo(store,NOW.plusNanos(1));
  OAuthStoreCommitReceipt atFloor=store.commit(barrier,BUDGET);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,atFloor.getStatus());
  StoreTimingAssertions.assertValidated(time, window, atFloor.getTiming().orElseThrow());
  assertEquals(NOW.plusNanos(1),atFloor.getTiming().orElseThrow().getValidatedTime().getObservedAt());
  advanceAuthorityTo(store,NOW.plusNanos(2));
  OAuthStoreCommitReceipt beforeEnd=store.commit(barrier,BUDGET);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,beforeEnd.getStatus());
  StoreTimingAssertions.assertValidated(time, window, beforeEnd.getTiming().orElseThrow());
  assertEquals(NOW.plusNanos(2),beforeEnd.getTiming().orElseThrow().getValidatedTime().getObservedAt());
  advanceAuthorityTo(store,NOW.plusNanos(3));
  assertEquals(OAuthStoreCommitStatus.TIME_EXPIRED,store.commit(barrier,BUDGET).getStatus());
  advanceAuthorityTo(store,NOW.plusNanos(4));
  assertEquals(OAuthStoreCommitStatus.TIME_EXPIRED,store.commit(barrier,BUDGET).getStatus());
  assertEquals(nonce(1),available(store,ROOT).getEntry().orElseThrow().getVersion());
 }

 /** @since 1.1.0 */
 @Test protected final void clockGenerationChangeFencesThePreparedTimedWrite(){
  OAuthAuthorizationServerStore store=initialized();
  OAuthStoreTransaction stale=timed(healthy(store),List.of(present(ROOT,1),absent(CODE)),
    List.of(put(entry(CODE,9))));
  rotateClockGeneration(store);
  assertEquals(OAuthStoreCommitStatus.FENCED,store.commit(stale,BUDGET).getStatus());
  assertTrue(available(store,CODE).getEntry().isEmpty());
  assertEquals(OAuthStoreCommitStatus.COMMITTED,store.commit(timed(healthy(store),
    List.of(present(ROOT,1),absent(CODE)),List.of(put(entry(CODE,9)))),BUDGET).getStatus());
 }

 /** @since 1.1.0 */
 @Test protected final void recoveryGenerationChangeFencesEvenTheClocklessPermanentMutation(){
  OAuthAuthorizationServerStore store=initialized();
  StoreTimeObservation.Healthy time=healthy(store);
  OAuthStoreTransaction stale=IssuerStoreTransactionAccess.get().transaction(OAuthStoreTransaction.Purpose.FENCE_ONLY,
    time.getAdmission(),null,List.of(present(ROOT,1)),List.of(put(entry(ROOT,10))));
  rotateRecoveryGeneration(store);
  assertEquals(OAuthStoreCommitStatus.FENCED,store.commit(stale,BUDGET).getStatus());
  assertEquals(nonce(1),available(store,ROOT).getEntry().orElseThrow().getVersion());
 }

 /** @since 1.1.0 */
 @Test protected final void capacityRefusalLeavesEveryPermanentAndAbsentFactIntact(){
  OAuthAuthorizationServerStore store=newStoreWithEntryLimit(2);
  StoreTimeObservation.Healthy time=healthy(store);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,store.commit(timed(time,List.of(absent(ROOT)),
    List.of(put(entry(ROOT,1)))),BUDGET).getStatus());
  assertEquals(OAuthStoreCommitStatus.CAPACITY,store.commit(timed(healthy(store),
    List.of(present(ROOT,1),absent(CODE),absent(SUBJECT)),
    List.of(put(entry(CODE,11)),put(entry(SUBJECT,12)))),BUDGET).getStatus());
  assertEquals(nonce(1),available(store,ROOT).getEntry().orElseThrow().getVersion());
  assertTrue(available(store,CODE).getEntry().isEmpty());
  assertTrue(available(store,SUBJECT).getEntry().isEmpty());
 }

 /** @since 1.1.0 */
 @Test protected final void utcOutageBlocksTimedWriteButAllowsNarrowPermanentFence(){
  OAuthAuthorizationServerStore store=initialized();StoreTimeObservation.Healthy time=healthy(store);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,store.commit(timed(time,List.of(present(ROOT,1),absent(SUBJECT)),
    List.of(put(entry(SUBJECT,2)))),BUDGET).getStatus());
  OAuthStoreTransaction timed=timed(time,List.of(present(ROOT,1),present(SUBJECT,2)),List.of(put(entry(SUBJECT,3))));
  OAuthStoreTransaction fence=IssuerStoreTransactionAccess.get().transaction(OAuthStoreTransaction.Purpose.FENCE_ONLY,
    time.getAdmission(),null,List.of(present(ROOT,1),present(SUBJECT,2)),List.of(put(entry(SUBJECT,3))));
  setAuthorityHealthy(store,false);
  assertEquals(OAuthStoreCommitStatus.TIME_UNAVAILABLE,store.commit(timed,BUDGET).getStatus());
  assertEquals(nonce(2),available(store,SUBJECT).getEntry().orElseThrow().getVersion());
  OAuthStoreCommitReceipt receipt=store.commit(fence,BUDGET);
  assertEquals(OAuthStoreCommitStatus.COMMITTED,receipt.getStatus());
  assertTrue(receipt.getTiming().isEmpty());
  assertTrue(StoreTimeRules.sameAdmission(fence.getExpectedAdmission(),receipt.getAdmission().orElseThrow()));
  assertEquals(nonce(3),available(store,SUBJECT).getEntry().orElseThrow().getVersion());
 }

 /** @since 1.1.0 */
 @Test protected final void simultaneousExpectedVersionHasOneWinner()throws Exception{
  OAuthAuthorizationServerStore store=initialized();StoreTimeObservation.Healthy time=healthy(store);
  OAuthStoreTransaction one=timed(time,List.of(present(ROOT,1)),List.of(put(entry(ROOT,7))));
  OAuthStoreTransaction two=timed(time,List.of(present(ROOT,1)),List.of(put(entry(ROOT,8))));
  CountDownLatch start=new CountDownLatch(1);var workers=Executors.newFixedThreadPool(2);
  try{
   var first=workers.submit(()->{start.await();return store.commit(one,BUDGET).getStatus();});
   var second=workers.submit(()->{start.await();return store.commit(two,BUDGET).getStatus();});
   start.countDown();
   List<OAuthStoreCommitStatus> results=List.of(first.get(8,TimeUnit.SECONDS),second.get(8,TimeUnit.SECONDS));
   assertEquals(1,results.stream().filter(value->value==OAuthStoreCommitStatus.COMMITTED).count());
   assertEquals(1,results.stream().filter(value->value==OAuthStoreCommitStatus.CONFLICT).count());
  }finally{workers.shutdownNow();assertTrue(workers.awaitTermination(3,TimeUnit.SECONDS));}
  String version=available(store,ROOT).getEntry().orElseThrow().getVersion();
  assertTrue(version.equals(nonce(7))||version.equals(nonce(8)));
 }

 /** Two requests that carry the same one-use assertion race to insert the same row, each with a change of its own. Exactly one of
  * them may take effect, and nothing that the other one wanted to write may remain.
  * @since 1.2.0
  */
 @Test protected final void simultaneousInsertionOfAConsumedAssertionHasOneWinner()throws Exception{
  OAuthAuthorizationServerStore store=initialized();StoreTimeObservation.Healthy time=healthy(store);
  OAuthStoreKey used=key(OAuthStoreKey.Kind.CONSUMED_ASSERTION,30);
  OAuthStoreKey firstToken=key(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN,31),secondToken=key(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN,32);
  OAuthStoreTransaction one=timed(time,List.of(present(ROOT,1),absent(used),absent(firstToken)),List.of(put(entry(used,7)),put(entry(firstToken,7))));
  OAuthStoreTransaction two=timed(time,List.of(present(ROOT,1),absent(used),absent(secondToken)),List.of(put(entry(used,8)),put(entry(secondToken,8))));
  CountDownLatch start=new CountDownLatch(1);var workers=Executors.newFixedThreadPool(2);
  try{
   var first=workers.submit(()->{start.await();return store.commit(one,BUDGET).getStatus();});
   var second=workers.submit(()->{start.await();return store.commit(two,BUDGET).getStatus();});
   start.countDown();
   List<OAuthStoreCommitStatus> results=List.of(first.get(8,TimeUnit.SECONDS),second.get(8,TimeUnit.SECONDS));
   assertEquals(1,results.stream().filter(value->value==OAuthStoreCommitStatus.COMMITTED).count());
   assertEquals(1,results.stream().filter(value->value==OAuthStoreCommitStatus.CONFLICT).count());
  }finally{workers.shutdownNow();assertTrue(workers.awaitTermination(3,TimeUnit.SECONDS));}
  boolean firstWon=available(store,used).getEntry().orElseThrow().getVersion().equals(nonce(7));
  assertEquals(firstWon,available(store,firstToken).getEntry().isPresent());
  assertEquals(!firstWon,available(store,secondToken).getEntry().isPresent());
 }

 private @NonNull OAuthAuthorizationServerStore initialized(){
  OAuthAuthorizationServerStore store=newStore();StoreTimeObservation.Healthy time=healthy(store);
  assertTrue(available(store,ROOT).getEntry().isEmpty());
  assertEquals(OAuthStoreCommitStatus.COMMITTED,store.commit(timed(time,List.of(absent(ROOT)),
    List.of(put(entry(ROOT,1)))),BUDGET).getStatus());
  return store;
 }
 private static OAuthStoreReadResult.@NonNull Available available(@NonNull OAuthAuthorizationServerStore store,@NonNull OAuthStoreKey key){
  return assertInstanceOf(OAuthStoreReadResult.Available.class,store.read(key,BUDGET));
 }
 private static StoreTimeObservation.@NonNull Healthy healthy(@NonNull OAuthAuthorizationServerStore store){
  return assertInstanceOf(StoreTimeObservation.Healthy.class,available(store,ROOT).getTimeObservation());
 }
 private static @NonNull OAuthStoreTransaction timed(StoreTimeObservation.@NonNull Healthy time,
   @NonNull List<OAuthStoreTransaction.@NonNull Condition> conditions,
   @NonNull List<OAuthStoreTransaction.@NonNull Mutation> mutations){
  StoreTemporalCondition condition=StoreTimeAccess.get().fromObservation(time,time.getObservedAt(),null);
  return IssuerStoreTransactionAccess.get().transaction(OAuthStoreTransaction.Purpose.TIMED,time.getAdmission(),condition,conditions,mutations);
 }
 private static OAuthStoreTransaction.@NonNull Condition absent(@NonNull OAuthStoreKey key){return IssuerStoreTransactionAccess.get().condition(key,null);}
 private static OAuthStoreTransaction.@NonNull Condition present(@NonNull OAuthStoreKey key,int version){return IssuerStoreTransactionAccess.get().condition(key,nonce(version));}
 private static OAuthStoreTransaction.@NonNull Mutation put(@NonNull OAuthStoreEntry entry){return IssuerStoreTransactionAccess.get().put(entry);}
 private static @NonNull OAuthStoreEntry entry(@NonNull OAuthStoreKey key,int version){
  return OAuthStoreEntry.fromStoredForm(key,nonce(version),
    key.getKind()==OAuthStoreKey.Kind.ISSUER_STATE||key.getKind()==OAuthStoreKey.Kind.SUBJECT_STATE?Instant.ofEpochSecond(Instant.MAX.getEpochSecond()):NOW.plusSeconds(3600),"opaque-"+version);
 }
 private static @NonNull OAuthStoreKey key(OAuthStoreKey.@NonNull Kind kind,int id){return OAuthStoreKey.fromStoredForm("revetsec:as:1:"+NAMESPACE+":"+kind.name()+":"+nonce(id));}
 private static @NonNull String nonce(int value){byte[] bytes=new byte[32];Arrays.fill(bytes,(byte)value);return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);}
}
