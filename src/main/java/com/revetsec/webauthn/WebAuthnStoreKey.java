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

package com.revetsec.webauthn;

import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.webauthn.WebAuthnOrigins;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Arrays;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Typed, namespace-bound authoritative address. Binary identifiers are represented only by
 * canonical SHA-256 digests in the stored address. Constructing a key confers no protocol authority.
 * The storage form is sensitive and must not be logged.
 * @since 1.0.0
 */
@javax.annotation.concurrent.Immutable
public final class WebAuthnStoreKey {
 private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
 private static final int MAXIMUM_STORED_FORM_LENGTH = 583;
 private final @NonNull String storageKey;
 private final WebAuthnStoreKey.@NonNull Kind kind;

 private WebAuthnStoreKey(@NonNull String storageKey, WebAuthnStoreKey.@NonNull Kind kind) {
  this.storageKey = storageKey;
  this.kind = kind;
 }

 private WebAuthnStoreKey(@NonNull String namespace, @NonNull String relyingPartyId,
   WebAuthnStoreKey.@NonNull Kind kind, byte @NonNull [] identifier) {
  validateNamespace(namespace);
  validateRelyingPartyId(relyingPartyId);
  this.kind = kind;
  this.storageKey = "wa1:" + encode(namespace.getBytes(StandardCharsets.US_ASCII)) + ':'
    + encode(relyingPartyId.getBytes(StandardCharsets.US_ASCII)) + ':' + kind.name() + ':'
    + encode(sha256(identifier));
 }

 /** Address for a 32-byte random ceremony ID.
  * @param namespace the credential namespace
  * @param relyingPartyId the canonical RP ID
  * @param ceremonyId the decoded random ceremony ID
  * @return the typed address
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey forCeremony(@NonNull String namespace,
   @NonNull String relyingPartyId, byte @NonNull [] ceremonyId) {
  if (ceremonyId.length != 32) throw new IllegalArgumentException("Invalid ceremony ID");
  return new WebAuthnStoreKey(namespace, relyingPartyId, Kind.CEREMONY, ceremonyId);
 }

 /** Address for a credential ID of 1–1023 bytes.
  * @param namespace the credential namespace
  * @param relyingPartyId the canonical RP ID
  * @param credentialId the browser credential ID
  * @return the typed address
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey forCredential(@NonNull String namespace,
   @NonNull String relyingPartyId, byte @NonNull [] credentialId) {
  validateUserIdentifier(credentialId, 1023);
  return new WebAuthnStoreKey(namespace, relyingPartyId, Kind.CREDENTIAL, credentialId);
 }

 /** Address for the credential index of a 1–64-byte account handle.
  * @param namespace the credential namespace
  * @param relyingPartyId the canonical RP ID
  * @param userHandle the opaque account handle
  * @return the typed address
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey forAccountCredentialIndex(@NonNull String namespace,
   @NonNull String relyingPartyId, byte @NonNull [] userHandle) {
  validateUserIdentifier(userHandle, 64);
  return new WebAuthnStoreKey(namespace, relyingPartyId, Kind.ACCOUNT_CREDENTIAL_INDEX, userHandle);
 }

 /** Address for the active state and revocation fence of a 1–64-byte account handle.
  * @param namespace the credential namespace
  * @param relyingPartyId the canonical RP ID
  * @param userHandle the opaque account handle
  * @return the typed address
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey forAccountFence(@NonNull String namespace,
   @NonNull String relyingPartyId, byte @NonNull [] userHandle) {
  validateUserIdentifier(userHandle, 64);
  return new WebAuthnStoreKey(namespace, relyingPartyId, Kind.ACCOUNT_FENCE, userHandle);
 }

 /** Address for the authenticated immutable authority/minimum root of a namespace and RP.
  * @param namespace the credential namespace
  * @param relyingPartyId the canonical RP ID
  * @return the namespace clock address
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey forNamespaceClock(@NonNull String namespace,
   @NonNull String relyingPartyId) {
  return new WebAuthnStoreKey(namespace, relyingPartyId, Kind.NAMESPACE_CLOCK, new byte[0]);
 }

 /** Reconstructs an exact canonical persistence address, bounded to 583 ASCII characters.
  * This supports application-owned inventory and reseal of revoked credentials whose raw IDs
  * are no longer listed. It checks address syntax only: it does not authenticate a record,
  * approve a namespace, authorize maintenance, or construct a verification proof. The relying
  * party still checks scope and permanent-record eligibility before reseal; ceremony addresses
  * can round-trip but cannot be resealed. Treat the input and returned address as sensitive.
  * @param storageKey the exact address from a trusted persistence inventory
  * @return the reconstructed typed address without rehashing its identifier digest
  * @throws NullPointerException if storageKey is null
  * @throws IllegalArgumentException if the address is not canonical or exceeds its bounds
  * @since 1.0.0 */
 public static @NonNull WebAuthnStoreKey fromStoredForm(@NonNull String storageKey) {
  if (storageKey.length() > MAXIMUM_STORED_FORM_LENGTH)
   throw new IllegalArgumentException("Invalid WebAuthn storage address");
  String[] parts = storageKey.split(":", -1);
  if (parts.length != 5 || !parts[0].equals("wa1"))
   throw new IllegalArgumentException("Invalid WebAuthn storage address");
  byte[] namespace = null, rp = null, digest = null;
  try {
   namespace = decodeStoredPart(parts[1], 128);
   rp = decodeStoredPart(parts[2], 253);
   digest = decodeStoredPart(parts[4], 32);
   if (digest.length != 32) throw new IllegalArgumentException();
   for (byte value : namespace) if (value < 0x21 || value > 0x7e) throw new IllegalArgumentException();
   for (byte value : rp) if (value < 0x21 || value > 0x7e) throw new IllegalArgumentException();
   String ns = new String(namespace, StandardCharsets.US_ASCII);
   String relyingParty = new String(rp, StandardCharsets.US_ASCII);
   validateNamespace(ns);
   validateRelyingPartyId(relyingParty);
   Kind kind = Kind.valueOf(parts[3]);
   if (kind == Kind.NAMESPACE_CLOCK
     && !forNamespaceClock(ns, relyingParty).getStorageKey().equals(storageKey))
    throw new IllegalArgumentException();
   return new WebAuthnStoreKey(storageKey, kind);
  } catch (IllegalArgumentException | EncodingException invalid) {
   throw new IllegalArgumentException("Invalid WebAuthn storage address");
  } finally {
   if (namespace != null) Arrays.fill(namespace, (byte) 0);
   if (rp != null) Arrays.fill(rp, (byte) 0);
   if (digest != null) Arrays.fill(digest, (byte) 0);
  }
 }

 private static byte @NonNull [] decodeStoredPart(@NonNull String encoded, int maximum)
   throws EncodingException {
  if (encoded.isEmpty() || encoded.length() > (maximum * 4 + 2) / 3)
   throw new IllegalArgumentException();
  return Base64Url.decode(encoded);
 }

 /** Returns the exact persistence address; do not log it.
  * @return the storage address
  * @since 1.0.0 */
 public @NonNull String getStorageKey() { return this.storageKey; }

 /** Returns the key's record kind.
  * @return the record kind
  * @since 1.0.0 */
 public WebAuthnStoreKey.@NonNull Kind getKind() { return this.kind; }

 /** Compares complete addresses. @since 1.0.0 */
 @Override public boolean equals(@Nullable Object other) {
  return other instanceof WebAuthnStoreKey key && this.storageKey.equals(key.storageKey);
 }

 /** Returns the complete address hash. @since 1.0.0 */
 @Override public int hashCode() { return this.storageKey.hashCode(); }

 /** Redacts the address. @since 1.0.0 */
 @Override public @NonNull String toString() { return "WebAuthnStoreKey{address=<redacted>}"; }

 private static void validateUserIdentifier(byte @NonNull [] identifier, int maximum) {
  if (identifier.length == 0 || identifier.length > maximum)
   throw new IllegalArgumentException("Invalid identifier length");
 }

 private static void validateNamespace(@NonNull String namespace) {
  if (namespace.isEmpty() || namespace.length() > 128) throw new IllegalArgumentException("Invalid namespace");
  for (int i = 0; i < namespace.length(); i++) {
   char character = namespace.charAt(i);
   if (character < 0x21 || character > 0x7e) throw new IllegalArgumentException("Invalid namespace");
  }
 }

 private static void validateRelyingPartyId(@NonNull String relyingPartyId) {
  // The development RP ID. Its addresses never equal those of a real RP ID.
  if (WebAuthnOrigins.LOCALHOST.equals(relyingPartyId)) return;
  if (relyingPartyId.length() < 3 || relyingPartyId.length() > 253)
   throw new IllegalArgumentException("Invalid RP ID");
  String[] labels = relyingPartyId.split("\\.", -1);
  if (labels.length < 2) throw new IllegalArgumentException("Invalid RP ID");
  for (String label : labels) {
   if (label.isEmpty() || label.length() > 63 || label.charAt(0) == '-'
     || label.charAt(label.length() - 1) == '-') throw new IllegalArgumentException("Invalid RP ID");
   for (int i = 0; i < label.length(); i++) {
    char character = label.charAt(i);
    if (!((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9')
      || character == '-')) throw new IllegalArgumentException("Invalid RP ID");
   }
  }
  boolean allDigits = true;
  for (String label : labels) {
   for (int i = 0; i < label.length(); i++) if (label.charAt(i) < '0' || label.charAt(i) > '9') allDigits = false;
  }
  if (allDigits) throw new IllegalArgumentException("Invalid RP ID");
 }

 private static @NonNull String encode(byte @NonNull [] bytes) { return ENCODER.encodeToString(bytes); }

 private static byte @NonNull [] sha256(byte @NonNull [] bytes) {
  try { return MessageDigest.getInstance("SHA-256").digest(bytes); }
  catch (NoSuchAlgorithmException exception) { throw new IllegalStateException("SHA-256 unavailable", exception); }
 }

 /** The five authoritative record kinds.
  * @since 1.0.0 */
 @javax.annotation.concurrent.Immutable
 public enum Kind {
  /** Single-use ceremony or retained consumption proof. */
  CEREMONY,
  /** Credential state keyed by its unique ID. */
  CREDENTIAL,
  /** Per-account credential index. */
  ACCOUNT_CREDENTIAL_INDEX,
  /** Per-account active state and revocation fence. */
  ACCOUNT_FENCE,
  /** Per-namespace monotonic observed-time fence. */
  NAMESPACE_CLOCK
 }
}
