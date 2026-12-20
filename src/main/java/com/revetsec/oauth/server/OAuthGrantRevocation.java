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
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthStoreFailure.Reason.*;

/**
 * Monotonic revocation: a user's token ends its whole grant, and a token that a client got for itself ends alone.
 * Unknown/wrong-owner credentials have one prepared ordinary response.
 */
final class OAuthGrantRevocation {
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthStoreRecordCodec codec;
 private final @NonNull OAuthIssuerTokenStatus status;
 private final @NonNull OAuthServerIngressLimits limits;
 private final int attempts, subjectLimit, bodyCap, headerCap;
 OAuthGrantRevocation(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec,
   @NonNull OAuthIssuerTokenStatus status, @NonNull OAuthServerIngressLimits limits, int attempts, int subjectLimit, int bodyCap, int headerCap) {
  this.coordinator = requireNonNull(coordinator); this.codec = requireNonNull(codec); this.status = requireNonNull(status); this.limits = requireNonNull(limits);
  if (attempts < 1 || attempts > 8 || subjectLimit < 16 || subjectLimit > 1024 || bodyCap < 4096 || bodyCap > 131072 || headerCap < 1024 || headerCap > 65536)
   throw OAuthStoreFormat.invalid();
  this.attempts = attempts; this.subjectLimit = subjectLimit; this.bodyCap = bodyCap; this.headerCap = headerCap;
 }
 @NonNull OAuthStatusResponse revoke(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientRepository clients,
   @NonNull StaticJwksSource keys, @NonNull Deadline deadline) {
  return revoke(request, new OAuthServerClientSelection(clients, this.limits, null), keys, null, deadline);
 }
 @NonNull OAuthStatusResponse revoke(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientSelection clients,
   @NonNull OAuthIssuerKeyLifecycle keys, @NonNull Deadline deadline) {
  return revoke(request, clients, keys.recognitionKeys(deadline), keys, deadline);
 }
 @NonNull OAuthStatusResponse revoke(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientSelection clients,
   @NonNull StaticJwksSource keys, @Nullable OAuthIssuerKeyLifecycle lifecycle, @NonNull Deadline deadline) {
  if (request.endpoint() != OAuthServerRequest.Endpoint.REVOCATION) throw OAuthServerRequest.invalid();
  requireNonNull(keys);
  String token = request.required("token");
  OAuthStatusResponse response = OAuthStatusResponse.revocation(this.bodyCap, this.headerCap);
  // Hints never choose authority. Only the typed refresh prefix selects the raw credential parser;
  // every other token follows the compact JWT parser, including malformed leading-dot values.
  boolean refresh = OAuthServerCredential.isRefresh(token);
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   Optional<OAuthServerClientSelection.Authenticated> authenticated = clients.authenticate(request, deadline,
     (clientId, assertion) -> revocable(request, token, refresh, keys, clientId, assertion, deadline));
   if (authenticated.isEmpty()) return response;
   OAuthServerClientSelection.Authenticated client = authenticated.orElseThrow();
   Recognized recognized = recognize(token, refresh, keys, deadline);
   if (recognized == null) return response;
   String id = recognized.id(); JsonObject claims = recognized.claims();
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline, client.assertion());session.allowExpiryNoop();
   if(lifecycle!=null){StaticJwksSource admittedKeys=lifecycle.verificationKeys(deadline,session::authorityNow);
    if(!refresh){
     JsonObject current;
     try{current=this.status.retainedClaims(token,admittedKeys,deadline);}
     catch(OAuthServerAdmissionFailure invalid){if(invalid.reason()!=OAuthServerAdmissionFailure.Reason.INVALID_TOKEN)throw invalid;return response;}
     if(claims==null || !current.toJson().equals(claims.toJson()))throw new OAuthStoreFailure(CORRUPT_STATE);
    }
   }
   OAuthAuthorizationRecord credential = this.status.read(session, this.codec.key(refresh ? OAuthStoreKey.Kind.REFRESH_TOKEN : OAuthStoreKey.Kind.ACCESS_TOKEN, id));
   if (credential == null) {
    if (claims != null ? endedClientToken(session, request, client, claims, id) : session.barrier() == OAuthStoreCommitStatus.COMMITTED) return response;
    continue;
   }
   OAuthStoreKey grantKey = this.codec.key(OAuthStoreKey.Kind.GRANT, credential.text("grantId"));
   OAuthAuthorizationRecord grant = this.status.read(session, grantKey);
   if (grant == null) { if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) return response; else continue; }
   if (refresh) {
    try { checkRefresh(credential, grant, id); }
    catch (OAuthStoreFailure failure) {
     // The refresh and grant rows are separate reads; a concurrent rotation is a retryable
     // conflict unless a barrier confirms the contradictory pair at one linearization point.
     if (session.barrier() != OAuthStoreCommitStatus.COMMITTED) continue;
     throw failure;
    }
   } else this.status.checkAccessGrant(credential, grant);
   // Revocation only takes access away. A client may therefore give up a grant that it could no longer use, also after
   // a change of its version, or between a registration and a metadata document.
   boolean owned = owned(session, request, client.clientId(), credential, grant, claims);
   // Naming a client is enough only for a public one. This grant was issued to a client that proved its key.
   if (owned && client.method() == OAuthServerClientIdentity.Method.NONE && OAuthServerClientIdentity.isDocumentWithKey(client.clientId(), grant.text("clientHash")))
    throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.INVALID_CLIENT);
   session.requireBefore(credential.retention()); session.requireBefore(grant.retention());
   OAuthStoreCommitStatus result = owned && grant.text("status").equals("ACTIVE") ? terminate(session, grantKey, grant) : session.barrier();
   if (result == OAuthStoreCommitStatus.COMMITTED || result == OAuthStoreCommitStatus.TIME_EXPIRED) return response;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 /** A token that this issuer wrote: its record ID, and the claims of an access token. */
 private record Recognized(@NonNull String id, @Nullable JsonObject claims) {}
 private @Nullable Recognized recognize(@NonNull String token, boolean refresh, @NonNull StaticJwksSource keys, @NonNull Deadline deadline) {
  try {
   if (refresh) return new Recognized(OAuthServerCredential.refreshDigest(token), null);
   JsonObject claims = this.status.retainedClaims(token, keys, deadline);
   return new Recognized(OAuthStoreFormat.stringMember(claims, "jti").orElseThrow(OAuthServerRequest::invalid), claims);
  } catch (IllegalArgumentException invalid) { return null; }
  catch (OAuthServerAdmissionFailure invalid) {
   if (invalid.reason() != OAuthServerAdmissionFailure.Reason.INVALID_TOKEN) throw invalid;
   OAuthServerClientAdmission.remaining(deadline); return null;
  }
 }
 /**
  * Whether this request could end a grant of the client that it names. Only then is the client's document worth a fetch. For any
  * other token the answer is the ordinary one, which tells a caller nothing. Every fact is checked again after authentication.
  */
 private boolean revocable(@NonNull OAuthServerRequest request, @NonNull String token, boolean refresh, @NonNull StaticJwksSource keys, @NonNull String clientId,
   @Nullable OAuthOneUseAssertion assertion, @NonNull Deadline deadline) {
  Recognized recognized = recognize(token, refresh, keys, deadline);
  if (recognized == null) return false;
  OAuthStoreKey key = this.codec.key(refresh ? OAuthStoreKey.Kind.REFRESH_TOKEN : OAuthStoreKey.Kind.ACCESS_TOKEN, recognized.id());
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline, assertion);
   OAuthAuthorizationRecord credential = this.status.read(session, key);
   if (credential != null) {
    OAuthAuthorizationRecord grant = this.status.read(session, this.codec.key(OAuthStoreKey.Kind.GRANT, credential.text("grantId")));
    if (grant != null && grant.text("status").equals("ACTIVE") && grant.text("clientId").equals(clientId)) {
     try {
      if (refresh) checkRefresh(credential, grant, recognized.id());
      else this.status.checkAccessGrant(credential, grant);
     } catch (OAuthStoreFailure contradictory) {
      // Rotation can change the pair between reads. Confirm a contradiction before reporting corruption.
      if (session.barrier() == OAuthStoreCommitStatus.CONFLICT) continue;
      throw contradictory;
     }
     if (owned(session, request, clientId, credential, grant, recognized.claims())
       && session.effectiveNow().isBefore(credential.retention()) && session.effectiveNow().isBefore(grant.retention())) return true;
    }
   }
   // No authentication or second store read follows a refusal to fetch.
   if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) return false;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 private boolean owned(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthServerRequest request, @NonNull String clientId,
   @NonNull OAuthAuthorizationRecord credential, @NonNull OAuthAuthorizationRecord grant, @Nullable JsonObject claims) {
  OAuthStoreFence subject = session.subject(grant.text("subject"));
  return grant.text("clientId").equals(clientId) && namesResource(request, grant)
   && credential.matchesIssuer(session.issuer()) && grant.matchesSubject(subject)
   && (claims == null || this.status.matches(claims, credential, grant.text("resource")));
 }
 /**
  * For a genuine token without a user's record: ends it if this client got it for itself. The record, not the configuration,
  * says which kind of token it is, so a client can also give one up whose resource is no longer configured.
  * @return false after a conflict, which needs another attempt
  */
 private boolean endedClientToken(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthServerRequest request,
   OAuthServerClientSelection.@NonNull Authenticated client, @NonNull JsonObject claims, @NonNull String jti) {
  OAuthStoreKey key = this.codec.key(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN, jti);
  OAuthAuthorizationRecord token = this.status.read(session, key);
  if (token == null) return session.barrier() == OAuthStoreCommitStatus.COMMITTED;
  boolean owned = token.text("clientId").equals(client.clientId()) && namesResource(request, token)
   && token.matchesIssuer(session.issuer()) && this.status.matches(claims, token, token.text("resource"));
  session.requireBefore(token.retention());
  OAuthStoreCommitStatus result = owned && token.text("status").equals("ISSUED") ? terminate(session, key, token) : session.barrier();
  return result == OAuthStoreCommitStatus.COMMITTED || result == OAuthStoreCommitStatus.TIME_EXPIRED;
 }
 /** The optional resource parameter may name the token's resource in either spelling that a token request may use. Empty means absent. */
 private static boolean namesResource(@NonNull OAuthServerRequest request, @NonNull OAuthAuthorizationRecord record) {
  String named = request.value("resource"), resource = record.text("resource");
  return named == null || named.isEmpty() || OAuthServerConfiguration.configuredResource(named, Set.of(resource)).equals(resource);
 }
 /** Trusted app grant reference; repeating a reconciled revocation never increments an epoch or resurrects a grant. */
 void revokeGrant(@NonNull String grantId, @NonNull Deadline deadline) {
  OAuthStoreFormat.nonce(grantId);
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline);session.allowExpiryNoop();
   OAuthStoreKey key = this.codec.key(OAuthStoreKey.Kind.GRANT, grantId);
   OAuthAuthorizationRecord grant = this.status.read(session, key);
   OAuthStoreCommitStatus result;
   if (grant == null) result = session.barrier();
   else {
    // Required permanent fences are not recreated, even for an already revoked grant.
    session.subject(grant.text("subject")); session.requireBefore(grant.retention());
    String state = grant.text("status");
    result = state.equals("REVOKED") || state.equals("DENIED") ? session.barrier() : terminate(session, key, grant);
   }
   if (result == OAuthStoreCommitStatus.COMMITTED || result == OAuthStoreCommitStatus.TIME_EXPIRED) return;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 private void checkRefresh(@NonNull OAuthAuthorizationRecord refresh, @NonNull OAuthAuthorizationRecord grant, @NonNull String id) {
  String state = grant.text("status");
  if (!refresh.sameLineage(grant) || !grant.refresh() || (!state.equals("ACTIVE") && !state.equals("REVOKED"))
    || !refresh.horizon().equals(grant.horizon()) || refresh.expires().isAfter(grant.expires())
    || refresh.text("status").equals("USED") == grant.text("refreshId").equals(id)) throw new OAuthStoreFailure(CORRUPT_STATE);
 }
 private @NonNull OAuthStoreCommitStatus terminate(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthStoreKey key,
   @NonNull OAuthAuthorizationRecord record) {
  OAuthAuthorizationRecord terminated;
  OAuthStoreEntry entry;
  try { terminated = record.terminated(this.limits, this.subjectLimit); entry = session.seal(key, terminated.retention(), terminated.toPayload()); }
  catch (VirtualMachineError fatal) { throw fatal; }
  catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure); throw new OAuthStoreFailure(CORRUPT_STATE); }
  return session.commit(List.of(OAuthStoreTransaction.Mutation.fromPut(entry)));
 }
 @Override public @NonNull String toString() { return "OAuthGrantRevocation{<redacted>}"; }
}
