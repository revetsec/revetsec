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
import org.jspecify.annotations.NonNull;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;
import static com.revetsec.oauth.server.OAuthStoreFailure.Reason.*;

/**
 * Access tokens that registered clients get for themselves, without a user (RFC 6749 section 4.4). The registration is the
 * whole permission: it names the one resource and the scopes. There is no policy callback, no grant and no refresh token.
 */
final class OAuthClientCredentialsIssuance {
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthStoreRecordCodec codec;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull OAuthGrantRetention retention;
 private final OAuthTokenResponse.@NonNull Encoder encoder;
 private final @NonNull Duration lifetime;
 private final int attempts, subjectLimit;
 OAuthClientCredentialsIssuance(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec,
   @NonNull OAuthServerIngressLimits limits, @NonNull OAuthGrantRetention retention, OAuthTokenResponse.@NonNull Encoder encoder,
   @NonNull Duration lifetime, int attempts, int subjectLimit) {
  this.coordinator = requireNonNull(coordinator); this.codec = requireNonNull(codec); this.limits = requireNonNull(limits);
  this.retention = requireNonNull(retention); this.encoder = requireNonNull(encoder);
  retention.requireAccessLifetime(lifetime); this.lifetime = lifetime;
  if (!codec.issuer().equals(encoder.issuer()) || attempts < 1 || attempts > 8 || subjectLimit < 16 || subjectLimit > 1024) throw OAuthStoreFormat.invalid();
  this.attempts = attempts; this.subjectLimit = subjectLimit;
 }
 /** @param resources the issuer's scope map for machines, including explicitly shared resources */
 @NonNull OAuthTokenResponse issue(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientSelection clients,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull Deadline deadline) {
  OAuthServerGrant.CLIENT_CREDENTIALS.requireFields(request);
  // Every conflict starts over at the repository, so a client that was disabled or changed meanwhile gets nothing.
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   // This reads the issuer's fence, so it comes before the client authenticates. If all tokens are revoked while the secret
   // is checked, the commit below conflicts and the secret is checked again.
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline);
   OAuthServerClientSelection.Authenticated authenticated = clients.authenticate(request, OAuthServerGrant.CLIENT_CREDENTIALS, resources, deadline, (clientId, assertion) -> false)
    .orElseThrow(() -> OAuthServerClientAdmission.failure(UNKNOWN_CLIENT));
   OAuthServerClientRegistration client = authenticated.selected().client();
   if (!client.isClientCredentialsPermitted()) throw OAuthServerClientAdmission.failure(UNAUTHORIZED_CLIENT);
   // build() of the registration guarantees exactly one entry.
   Map.Entry<String, Set<String>> permission = client.getAllowedScopesByResource().entrySet().iterator().next();
   String resource = permission.getKey(), named = request.value("resource");
   Set<String> offered = resources.get(resource);
   if (offered == null || (named != null && !named.isEmpty() && !OAuthServerConfiguration.configuredResource(named, Set.of(resource)).equals(resource)))
    throw OAuthServerClientAdmission.failure(INVALID_TARGET);
   Set<String> permitted = new LinkedHashSet<>(permission.getValue()); permitted.retainAll(offered);
   Set<String> scopes = OAuthServerAuthorizationAdmission.selectScopes(request.value("scope"), permitted, this.limits);
   // A client assertion that may be used only once becomes part of the commit below.
   request.checkProof(client, null, session);
   request.markProof(session, deadline);
   session.use(authenticated.assertion());
   String jti = prepared(this.codec::freshVersion); OAuthStoreKey key = this.codec.key(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN, jti);
   if (session.read(key).isPresent()) continue;
   Instant issued = session.effectiveNow(), expires = prepared(() -> OAuthGrantRetention.expiry(issued, this.lifetime));
   session.requireBefore(expires);
   OAuthAuthorizationRecord token = prepared(() -> OAuthAuthorizationRecord.clientAccess(jti, client.getClientId(), authenticated.selected().clientHash(),
    resource, scopes, session.issuer(), issued, expires, this.retention.accessRetention(expires), this.limits, this.subjectLimit)
    .boundTo(request.thumbprint(), this.limits, this.subjectLimit));
   // The client cannot help it if its registration is too long for a record. Nothing has been written yet.
   try { this.codec.requireClientTokenCapacity(token); }
   catch (IllegalArgumentException oversized) { throw OAuthServerClientAdmission.failure(CONFIGURATION); }
   OAuthStoreEntry entry = session.seal(key, token.retention(), token.toPayload());
   OAuthTokenResponse response = prepareResponse(request, token, jti, issued, expires, scopes, deadline, session);
   if (session.commit(List.of(OAuthStoreTransaction.Mutation.fromPut(entry))) == OAuthStoreCommitStatus.COMMITTED) return response;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 private @NonNull OAuthTokenResponse prepareResponse(@NonNull OAuthServerRequest request, @NonNull OAuthAuthorizationRecord token, @NonNull String jti, @NonNull Instant issued,
   @NonNull Instant expires, @NonNull Set<@NonNull String> scopes, @NonNull Deadline deadline, OAuthStoreCoordinator.@NonNull Session session) {
  try { return this.encoder.prepare(request, token, jti, issued, expires, scopes, null, deadline, session); }
  catch (VirtualMachineError fatal) { throw fatal; }
  catch (OAuthStoreFailure | OAuthServerException | OAuthServerAdmissionFailure failure) { throw failure; }
  catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure); throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); }
 }
 private static <T> @NonNull T prepared(@NonNull Supplier<@NonNull T> work) {
  try { return work.get(); } catch (VirtualMachineError fatal) { throw fatal; }
  catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure); throw new OAuthStoreFailure(CORRUPT_STATE); }
 }
 @Override public @NonNull String toString() { return "OAuthClientCredentialsIssuance{<redacted>}"; }
}
