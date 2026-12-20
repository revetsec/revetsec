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

package com.revetsec.oauth.server;

import com.revetsec.jose.JwksSource;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

/** Anyone can make a server meet many names, so the number of key sources has to be a real limit. */
final class OAuthKeySourceCacheTests {
 private static @NonNull JwksSource source() { return OAuthIssuerEngineFixture.keys(); }

 @Test void theSourceUsedLongestAgoIsDroppedFirst() {
  OAuthKeySourceCache<String> cache = new OAuthKeySourceCache<>(2);
  JwksSource a = cache.get("a", name -> source()), b = cache.get("b", name -> source());
  assertSame(a, cache.get("a", name -> fail("kept")));
  JwksSource c = cache.get("c", name -> source());
  assertSame(a, cache.get("a", name -> fail("kept"))); assertSame(c, cache.get("c", name -> fail("kept")));
  assertNotSame(b, cache.get("b", name -> source()));
 }
 @Test void aSourceThatCannotBeCreatedDropsNothing() {
  OAuthKeySourceCache<String> cache = new OAuthKeySourceCache<>(1); JwksSource a = cache.get("a", name -> source());
  assertThrows(IllegalStateException.class, () -> cache.get("b", name -> { throw new IllegalStateException(); }));
  assertSame(a, cache.get("a", name -> fail("kept")));
  assertThrows(IllegalArgumentException.class, () -> new OAuthKeySourceCache<String>(0));
 }
 @Test void manyRequestsAtOnceKeepToTheLimitAndShareOneSource() throws Exception {
  OAuthKeySourceCache<Integer> cache = new OAuthKeySourceCache<>(4); AtomicInteger created = new AtomicInteger(); int threads = 8;
  ExecutorService pool = Executors.newFixedThreadPool(threads);
  try {
   CountDownLatch start = new CountDownLatch(1); List<Future<?>> all = new ArrayList<>(); Set<JwksSource> same = ConcurrentHashMap.newKeySet();
   for (int thread = 0; thread < threads; thread++) {
    int first = thread * 100;
    all.add(pool.submit(() -> {
     start.await(); same.add(cache.get(-1, name -> { created.incrementAndGet(); return source(); }));
     for (int i = 0; i < 100; i++) cache.get(first + i, name -> source());
     return null;
    }));
   }
   start.countDown(); for (Future<?> one : all) one.get(20, TimeUnit.SECONDS);
   assertEquals(created.get(), same.size());
   // Only the last four names can still be there.
   AtomicInteger kept = new AtomicInteger();
   for (int name = -1; name < threads * 100; name++) {
    boolean[] missing = {false};
    OAuthKeySourceCache<Integer> probe = cache;
    try { probe.get(name, unused -> { missing[0] = true; throw new IllegalStateException(); }); } catch (IllegalStateException absent) { assertTrue(missing[0]); }
    if (!missing[0]) kept.incrementAndGet();
   }
   assertEquals(4, kept.get());
  } finally { pool.shutdownNow(); }
 }
}
