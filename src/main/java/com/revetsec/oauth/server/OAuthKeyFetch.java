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

import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.RawResponse;
import org.jspecify.annotations.NonNull;
import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * One fetch of somebody else's keys, in one of a bounded number of slots. A request may need several fetches in a row within
 * one deadline. If that deadline leaves a fetch too little time, a timeout says nothing about the other site. It is then
 * reported as cut short, so the key cache does not start its backoff and a retry may fetch at once.
 */
final class OAuthKeyFetch {
 @FunctionalInterface interface Exchange { @NonNull RawResponse fetch(@NonNull Deadline deadline) throws HttpExchangeException; }
 private OAuthKeyFetch() {}
 /** @param enoughTime how long a site must have had for a timeout to be its own fault */
 static @NonNull RawResponse run(@NonNull Semaphore slots, @NonNull Duration enoughTime, @NonNull Deadline deadline, @NonNull Exchange exchange)
   throws HttpExchangeException {
  try {
   if (!slots.tryAcquire(Math.max(0, deadline.remainingNanos()), TimeUnit.NANOSECONDS)) throw cutShort();
  } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw cutShort(); }
  try {
   boolean shortened = deadline.remaining().compareTo(enoughTime) < 0;
   try { return exchange.fetch(deadline); }
   catch (HttpExchangeException failure) { throw shortened && failure.getKind() == HttpExchangeException.Kind.TIMEOUT ? cutShort() : failure; }
  } finally { slots.release(); }
 }
 private static @NonNull HttpExchangeException cutShort() { return new HttpExchangeException(HttpExchangeException.Kind.INTERRUPTED); }
}
