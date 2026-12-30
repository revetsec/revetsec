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

import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import java.util.List;
import java.util.stream.Stream;

/**
 * The one definition of "the same client", stored with every interaction, grant and client access token.
 * <p>
 * It covers who the client is: whether a registration or a metadata document describes it, its ID, its configuration
 * version, and how it proves itself. It leaves out what the client may do. Redirect URIs, scopes, grant permissions and
 * introspection resources are compared with the current registration at each use instead, so that an edit neither ends
 * grants nor lets an old grant keep a permission that was withdrawn.
 * <p>
 * A client may come back with a stronger method than before, so that an operator can give a public client a secret, or
 * replace a secret with a key, without ending its grants. It may never come back with a weaker one.
 * A bound public refresh family requires a new grant on upgrade. The prior client can still clean up by revocation.
 */
final class OAuthServerClientIdentity {
 /** From the weakest to the strongest proof; the order is what {@link #matches} compares. */
 enum Method {
  /** The client only names itself. */
  NONE("none"),
  /** A shared secret, whether it arrives in the Basic header or in the form body. */
  CLIENT_SECRET("client_secret"),
  /** An assertion signed with the client's private key. */
  PRIVATE_KEY_JWT("private_key_jwt");
  private final @NonNull String stored;
  Method(@NonNull String stored) { this.stored = stored; }
 }
 /** A metadata document has no version of its own. */
 static final @NonNull String DOCUMENT_VERSION = "document";
 private final @NonNull List<@NonNull String> hashes;
 /** The identity of a client described by a registration of the application. */
 static @NonNull OAuthServerClientIdentity registered(@NonNull OAuthServerClientRegistration client) {
  return new OAuthServerClientIdentity("REGISTRY", client.getClientId(), client.getConfigurationVersion(), client.getAuthentication().method());
 }
 /** Whether the stored value names a client that its metadata document describes and that proved itself with its key. */
 static boolean isDocumentWithKey(@NonNull String clientId, @NonNull String stored) {
  return OAuthAuthorizationRecord.equalDigest(stored, new OAuthServerClientIdentity("CIMD", clientId, DOCUMENT_VERSION, Method.PRIVATE_KEY_JWT).hash());
 }
 /** The identity of a client described by the document at its own ID. */
 static @NonNull OAuthServerClientIdentity metadataDocument(@NonNull OAuthServerClientRegistration client) {
  return new OAuthServerClientIdentity("CIMD", client.getClientId(), client.getConfigurationVersion(), client.getAuthentication().method());
 }
 OAuthServerClientIdentity(@NonNull String source, @NonNull String clientId, @NonNull String version, @NonNull Method method) {
  this.hashes = Stream.of(Method.values()).filter(weaker -> weaker.compareTo(method) <= 0)
   .map(accepted -> OAuthAuthorizationRecord.digest(JsonObject.builder().put("source", source).put("clientId", clientId)
    .put("version", version).put("auth", accepted.stored).build().toJson())).toList();
 }
 /** The value to store: this client as it proves itself now. */
 @NonNull String hash() { return this.hashes.get(this.hashes.size() - 1); }
 /** Whether the stored value names this client, proven then at most as strongly as now. */
 boolean matches(@NonNull String stored) {
  boolean matches = false;
  for (String accepted : this.hashes) matches |= OAuthAuthorizationRecord.equalDigest(stored, accepted);
  return matches;
 }
 @Override public @NonNull String toString() { return "OAuthServerClientIdentity{<redacted>}"; }
}
