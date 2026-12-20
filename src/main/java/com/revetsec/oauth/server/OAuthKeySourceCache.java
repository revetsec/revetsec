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

import com.revetsec.internal.GuardedBy;
import com.revetsec.jose.JwksSource;
import org.jspecify.annotations.NonNull;
import java.util.LinkedHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import static java.util.Objects.requireNonNull;

/**
 * The key sources of clients or identity providers, never more than a fixed number. The one that was used longest ago is
 * dropped first. Each source holds its keys, lifetimes and backoff, so a dropped one only costs a fetch. Creating a source
 * fetches nothing, so all of this can happen under one lock.
 */
final class OAuthKeySourceCache<K> {
 private final int maximum;
 private final @NonNull ReentrantLock lock = new ReentrantLock();
 @GuardedBy("lock") private final @NonNull LinkedHashMap<@NonNull K, @NonNull JwksSource> sources = new LinkedHashMap<>(16, 0.75f, true);
 OAuthKeySourceCache(int maximum) { if (maximum < 1) throw OAuthServerConfiguration.invalid(); this.maximum = maximum; }
 /** @param create called if there is no source yet; if it fails, nothing is kept or dropped */
 @NonNull JwksSource get(@NonNull K name, @NonNull Function<@NonNull K, @NonNull JwksSource> create) {
  requireNonNull(name);
  this.lock.lock();
  try {
   JwksSource found = this.sources.get(name);
   if (found != null) return found;
   JwksSource created = requireNonNull(create.apply(name));
   while (this.sources.size() >= this.maximum) this.sources.remove(this.sources.keySet().iterator().next());
   this.sources.put(name, created);
   return created;
  } finally { this.lock.unlock(); }
 }
 @Override public @NonNull String toString() { return "OAuthKeySourceCache{<redacted>}"; }
}
