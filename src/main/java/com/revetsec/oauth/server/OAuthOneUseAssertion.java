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

import com.revetsec.internal.Limits;
import com.revetsec.internal.encoding.Base64Url;
import org.jspecify.annotations.NonNull;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import static java.util.Objects.requireNonNull;

/**
 * A checked assertion that may be used only once, and the record that proves its use. The first store commit that changes
 * something for the request writes the record, on condition that it did not exist. {@link OAuthStoreCoordinator#begin} adds it
 * to every such commit, so no grant can forget it. A request that changes nothing does not use the assertion up.
 */
final class OAuthOneUseAssertion {
 /** What the assertion was used for. It is part of the record's address, so one purpose never blocks or frees another. */
 enum Purpose {
  CLIENT_AUTHENTICATION("client_authentication"), IDENTITY_ASSERTION("identity_assertion");
  private final @NonNull String stored;
  Purpose(@NonNull String stored) { this.stored = stored; }
  @NonNull String stored() { return this.stored; }
  static void requireStored(@NonNull String stored) {
   for (Purpose purpose : values()) if (purpose.stored.equals(stored)) return;
   throw OAuthStoreFormat.invalid();
  }
 }
 private final @NonNull Purpose purpose;
 private final @NonNull String id;
 private final @NonNull Instant validBefore, retain;
 private OAuthOneUseAssertion(@NonNull Purpose purpose, @NonNull String id, @NonNull Instant expires, @NonNull Instant retain) {
  this.purpose = purpose; this.id = id; this.validBefore = expires; this.retain = retain;
 }
 // The writer may run with less skew or a shorter deadline than a reader on the same store.
 static @NonNull Instant retainUntil(@NonNull Instant rawExpiry) {
  return OAuthGrantRetention.retain(rawExpiry.plus(Limits.AS_CLOCK_SKEW.getCapDuration()).plus(Limits.AS_TOTAL_DEADLINE.getCapDuration()));
 }
 /**
  * @param expires the exclusive local acceptance bound, including skew, at full precision
  * @param retain the whole-second end of the record, covering all supported settings
  * @param identity what tells this assertion from every other one for the same purpose, in a fixed order
  */
 static @NonNull OAuthOneUseAssertion fromIdentity(@NonNull Purpose purpose, @NonNull Instant expires, @NonNull Instant retain,
   byte @NonNull [] @NonNull ... identity) {
  if (requireNonNull(identity).length == 0 || !requireNonNull(retain).isAfter(requireNonNull(expires))) throw OAuthStoreFormat.invalid();
  try {
   MessageDigest digest = MessageDigest.getInstance("SHA-256");
   // Each part follows its own length, so that moving a byte from one part to the next gives another address.
   part(digest, ("revetsec/as-one-use/v1:" + purpose.stored()).getBytes(StandardCharsets.US_ASCII));
   for (byte[] value : identity) part(digest, value);
   return new OAuthOneUseAssertion(purpose, Base64Url.encode(digest.digest()), expires, retain);
  } catch (NoSuchAlgorithmException failure) { throw new IllegalStateException("SHA-256 is unavailable."); }
 }
 private static void part(@NonNull MessageDigest digest, byte @NonNull [] value) {
  digest.update(ByteBuffer.allocate(4).putInt(value.length).array()); digest.update(value);
 }
 @NonNull Purpose purpose() { return this.purpose; }
 @NonNull String id() { return this.id; }
 @NonNull Instant validBefore() { return this.validBefore; }
 @NonNull Instant expires() { return OAuthGrantRetention.retain(this.validBefore); }
 @NonNull Instant retain() { return this.retain; }
 @NonNull OAuthAuthorizationRecord record(@NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  return OAuthAuthorizationRecord.consumedAssertion(this.id, this.purpose, expires(), this.retain, limits, subjectLimit);
 }
 @Override public @NonNull String toString() { return "OAuthOneUseAssertion{<redacted>}"; }
}
