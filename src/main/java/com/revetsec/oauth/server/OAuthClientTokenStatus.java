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
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthStoreFailure.Reason.UNAVAILABLE;

/**
 * Online status of the access tokens that clients got for themselves. A token counts only while its stored record, the
 * issuer's fence and the current registration of its client all allow it. The repository answers on every use, which is
 * how an application cuts a client off; nothing is cached here.
 */
final class OAuthClientTokenStatus {
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthStoreRecordCodec codec;
 private final @NonNull OAuthIssuerTokenStatus status;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull OAuthServerClientSelection clients;
 private final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources;
 private final int attempts;
 /** @param resources the issuer's resources for machine clients, never those for users */
 OAuthClientTokenStatus(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec, @NonNull OAuthIssuerTokenStatus status,
   @NonNull OAuthServerIngressLimits limits, @NonNull OAuthServerClientSelection clients,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, int attempts) {
  this.coordinator = requireNonNull(coordinator); this.codec = requireNonNull(codec); this.status = requireNonNull(status);
  this.limits = requireNonNull(limits); this.clients = requireNonNull(clients); this.resources = requireNonNull(resources);
  if (attempts < 1 || attempts > 8) throw OAuthStoreFormat.invalid();
  this.attempts = attempts;
 }
 /** Only after signature and exact profile recognition. Membership alone cannot classify a shared audience. */
 boolean selectsClient(@NonNull String resource, boolean servesUsers, @NonNull JsonObject claims) {
  return serves(resource) && (!servesUsers || claim(claims, "client_id").equals(claim(claims, "sub")));
 }
 /** Whether this is one of the issuer's resources for machine clients. */
 boolean serves(@NonNull String resource) { return this.resources.containsKey(resource); }
 /**
  * Returns the prepared result only after one barrier confirmed the issuer's fence and the record together. A definite no,
  * also confirmed, is INVALID_TOKEN. A fault of the store, the repository or the key provider is never reported as a no.
  * @param claims what the signature check of this token recognized for this resource
  */
 <T> @NonNull T validate(@NonNull String compact, @NonNull JsonObject claims, @NonNull String resource, @NonNull OAuthIssuerKeyLifecycle keys,
   @NonNull Deadline deadline, @NonNull Runnable beforeRetry, @NonNull Function<@NonNull JsonObject, @NonNull T> prepare) {
  return validate(compact, claims, resource, keys, deadline, beforeRetry, prepare, null);
 }
 <T> @NonNull T validate(@NonNull String compact, @NonNull JsonObject claims, @NonNull String resource, @NonNull OAuthIssuerKeyLifecycle keys,
   @NonNull Deadline deadline, @NonNull Runnable beforeRetry, @NonNull Function<@NonNull JsonObject, @NonNull T> prepare, @Nullable OAuthIssuerProof proof) {
  String jti = claim(claims, "jti"), clientId = claim(claims, "client_id");
  // A token with a user is never one of these. No store or repository call has happened yet.
  if (!clientId.equals(claim(claims, "sub"))) throw invalid();
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   if (attempt > 0) beforeRetry.run();
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline);
   session.expiresAs(OAuthServerException.Reason.TOKEN_REVOKED);
   this.status.requireCurrentKey(claims, compact, resource, keys, session, deadline);
   OAuthAuthorizationRecord token = this.status.read(session, this.codec.key(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN, jti));
   boolean issued = token != null && token.text("status").equals("ISSUED") && token.matchesIssuer(session.issuer())
     && this.status.admitsTime(session, token) && this.status.matches(claims, token, resource);
   // The registration is read after the session began. A change that came first is therefore always seen.
   T result = issued && permitted(requireNonNull(token), this.clients.registration(clientId, deadline)) ? requireNonNull(prepare.apply(claims)) : null;
   if (result != null) {
    session.requireBefore(this.status.lastAdmission(requireNonNull(token)));
    if (proof != null) proof.mark(session, deadline);
   }
   if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) { if (result == null) throw invalid(); return result; }
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 /** Whether the client could still get this token today: the same client and version, the permission, the resource and every scope. */
 private boolean permitted(@NonNull OAuthAuthorizationRecord token, @NonNull Optional<OAuthServerClientSelection.@NonNull Selected> found) {
  if (found.isEmpty()) return false;
  OAuthServerClientSelection.Selected selected = found.orElseThrow();
  Set<String> scopes = token.scopes(this.limits), offered = this.resources.get(token.text("resource"));
  return selected.client().isClientCredentialsPermitted() && selected.owns(token) && selected.permitsScopes(token.text("resource"), scopes)
   && offered != null && offered.containsAll(scopes);
 }
 private static @NonNull String claim(@NonNull JsonObject claims, @NonNull String name) {
  return OAuthStoreFormat.stringMember(claims, name).orElseThrow(OAuthClientTokenStatus::invalid);
 }
 private static @NonNull OAuthServerAdmissionFailure invalid() {
  return OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.INVALID_TOKEN);
 }
 @Override public @NonNull String toString() { return "OAuthClientTokenStatus{<redacted>}"; }
}
