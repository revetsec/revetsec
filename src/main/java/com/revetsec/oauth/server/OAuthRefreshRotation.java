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
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthStoreFailure.Reason.*;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;

/** Strict registered-client refresh rotation. Only a committed issuance releases prepared credentials. */
final class OAuthRefreshRotation {
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthStoreRecordCodec codec;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull OAuthGrantRetention retention;
 private final OAuthTokenResponse.@NonNull Encoder encoder;
 private final @NonNull Duration accessLifetime, refreshIdle, gracePeriod;
 private final boolean refreshEnabled;
 private final int attempts, subjectLimit;
 OAuthRefreshRotation(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec,
   @NonNull OAuthServerIngressLimits limits, @NonNull OAuthGrantRetention retention, OAuthTokenResponse.@NonNull Encoder encoder,
   @NonNull Duration accessLifetime, boolean refreshEnabled, @NonNull Duration refreshIdle, int attempts, int subjectLimit) {
  this(coordinator, codec, limits, retention, encoder, accessLifetime, refreshEnabled, refreshIdle, Duration.ZERO, attempts, subjectLimit);
 }
 private final @NonNull Set<@NonNull String> shared;
 OAuthRefreshRotation(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec,
   @NonNull OAuthServerIngressLimits limits, @NonNull OAuthGrantRetention retention, OAuthTokenResponse.@NonNull Encoder encoder,
   @NonNull Duration accessLifetime, boolean refreshEnabled, @NonNull Duration refreshIdle, @NonNull Duration gracePeriod,
   int attempts, int subjectLimit) {
  this(coordinator, codec, limits, retention, encoder, accessLifetime, refreshEnabled, refreshIdle, gracePeriod, attempts, subjectLimit, Set.of());
 }
 OAuthRefreshRotation(@NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec,
   @NonNull OAuthServerIngressLimits limits, @NonNull OAuthGrantRetention retention, OAuthTokenResponse.@NonNull Encoder encoder,
   @NonNull Duration accessLifetime, boolean refreshEnabled, @NonNull Duration refreshIdle, @NonNull Duration gracePeriod,
   int attempts, int subjectLimit,
   @NonNull Set<@NonNull String> shared) {
  this.shared = shared;
  this.coordinator = requireNonNull(coordinator); this.codec = requireNonNull(codec); this.limits = requireNonNull(limits);
  this.retention = requireNonNull(retention); this.encoder = requireNonNull(encoder);
  this.accessLifetime = OAuthGrantRetention.duration(accessLifetime, Duration.ofSeconds(30), Duration.ofMinutes(15));
  retention.requireAccessLifetime(accessLifetime); this.refreshEnabled = refreshEnabled;
  this.refreshIdle = OAuthGrantRetention.duration(refreshIdle, Duration.ofMinutes(5), Duration.ofDays(7));
  this.gracePeriod = Limits.AS_REFRESH_TOKEN_GRACE_PERIOD.require(gracePeriod);
  if (!codec.issuer().equals(encoder.issuer()) || attempts < 1 || attempts > 8 || subjectLimit < 16 || subjectLimit > 1024
    || accessLifetime.compareTo(refreshIdle) > 0) throw OAuthStoreFormat.invalid();
  this.attempts = attempts; this.subjectLimit = subjectLimit;
 }
 @NonNull OAuthTokenResponse rotate(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientRepository clients,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull OAuthGrantPolicy policy, @NonNull Deadline deadline) {
  return rotate(request, new OAuthServerClientSelection(clients, this.limits, null), resources, policy, deadline);
 }
 @NonNull OAuthTokenResponse rotate(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientSelection clients,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull OAuthGrantPolicy policy, @NonNull Deadline deadline) {
  OAuthServerGrant.REFRESH_TOKEN.requireFields(request); requireNonNull(policy);
  String refreshId;
  try { refreshId = OAuthServerCredential.refreshDigest(request.required("refresh_token")); }
  catch (IllegalArgumentException failure) { throw invalid(); }
  Map<String, Set<String>> server = OAuthServerConfiguration.resources(resources, this.limits.resources);
  String resource = OAuthServerConfiguration.configuredResource(request.required("resource"), server.keySet());
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   Optional<OAuthServerClientSelection.Authenticated> clientSelection = clients.authenticate(request, OAuthServerGrant.REFRESH_TOKEN, server, deadline,
     (clientId, assertion) -> admitMetadata(clientId, assertion, resource, refreshId, deadline));
   if (clientSelection.isEmpty()) continue;
   OAuthServerClientSelection.Authenticated authenticated = clientSelection.orElseThrow();
   OAuthServerClientSelection.Selected selectedClient = authenticated.selected();
   OAuthServerClientRegistration client = selectedClient.client();
   // Re-read after the external fetch so the commit uses a current atomic-store observation.
   CredentialRead credentialRead = readCredential(refreshId, null, authenticated.assertion(), deadline);
   OAuthStoreCoordinator.Session session = credentialRead.session();
   OAuthStoreKey refreshKey = this.codec.key(OAuthStoreKey.Kind.REFRESH_TOKEN, refreshId);
   OAuthAuthorizationRecord refresh = credentialRead.credential();
   OAuthStoreKey grantKey = this.codec.key(OAuthStoreKey.Kind.GRANT, refresh.text("grantId"));
   OAuthAuthorizationRecord grant = credentialRead.grant();
   if (!refresh.sameLineage(grant) || !grant.refresh()
     || (!grant.text("status").equals("ACTIVE") && !grant.text("status").equals("REVOKED"))
     || !refresh.horizon().equals(grant.horizon()) || refresh.expires().isAfter(grant.expires())) throw new OAuthStoreFailure(CORRUPT_STATE);
   // No destructive reuse action precedes fresh authentication and the owner and resource checks.
   if (!selectedClient.owns(grant) || !grant.text("resource").equals(resource)) throw invalid();
   if (!refresh.matchesIssuer(session.issuer()) || !grant.matchesSubject(session.subject(grant.text("subject")))) throw invalid();
   Set<String> approved = grant.scopes(this.limits);
   Set<String> selected = OAuthServerAuthorizationAdmission.selectScopes(request.value("scope"), approved, this.limits);
   boolean used = refresh.text("status").equals("USED");
   if (used == grant.text("refreshId").equals(refreshId)) {
    // A rotation can commit between the two row reads. Confirm the contradictory pair before
    // treating it as corruption; a conflict retries from a fresh coherent observation.
    if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) throw new OAuthStoreFailure(CORRUPT_STATE);
    continue;
   }
   session.requireBefore(refresh.retention()); session.requireBefore(grant.retention());
   request.checkProof(client, grant.binding(), session);
   if (grant.binding() != null && client.getAuthentication().isConfidential()) throw invalid();
   // The token that the current one replaced may be presented again within the grace period: its response may have been
   // lost, or the client refreshed twice at once. Any other used token is a replay.
   Instant retryEnd = used ? refresh.retryEnd(grant, this.gracePeriod) : null;
   if (retryEnd != null && !session.effectiveNow().isBefore(retryEnd)) retryEnd = null;
   if ((used && retryEnd == null) || grant.text("status").equals("REVOKED")) {
    request.markProof(session, deadline);
    if (grant.text("status").equals("REVOKED")) { if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) throw used ? reused() : invalid(); }
    else if (terminate(session, grantKey, grant)) throw reused();
    continue;
   }
   if (!session.effectiveNow().isBefore(refresh.expires()) || !session.effectiveNow().isBefore(grant.expires())) throw invalid();
   session.requireBefore(refresh.expires()); session.requireBefore(grant.expires());
   if (retryEnd != null) session.requireBefore(retryEnd);
   // A proof cannot enroll a live public family after its first issuance.
   if (grant.binding() == null && !client.getAuthentication().isConfidential() && request.thumbprint() != null) throw invalid();
   request.markProof(session, deadline);
   // A retry retires the token that replaced this one; a normal refresh retires this one.
   OAuthStoreKey retiredKey = retryEnd == null ? refreshKey : this.codec.key(OAuthStoreKey.Kind.REFRESH_TOKEN, grant.text("refreshId"));
   OAuthAuthorizationRecord retired = retryEnd == null ? refresh : read(session, retiredKey, true);
   if (!retired.text("status").equals("ACTIVE") || !retired.text("grantId").equals(grant.text("id")) || !retired.sameLineage(grant)
     || !retired.horizon().equals(grant.horizon()))
    throw new OAuthStoreFailure(CORRUPT_STATE);
   Set<String> current = server.get(grant.text("resource"));
   if (!this.refreshEnabled || current == null || !current.containsAll(approved)
     || (this.shared.contains(grant.text("resource")) && grant.text("subject").equals(grant.text("clientId")))) {
    if (terminate(session, grantKey, grant)) throw invalid(); else continue;
   }
   // The registration or document can change after consent. The token is refused while it no longer permits what the user
   // approved; the grant stays, so a corrected registration works again.
   if (!client.isRefreshTokenPermitted() || !selectedClient.permitsRedirect(grant.text("redirect"))
     || !selectedClient.permitsScopes(resource, approved)) throw invalid();
   OAuthAuthorizationDecision decision = authorize(policy, grant, deadline);
   if (decision.isDenied()) { if (terminate(session, grantKey, grant)) throw invalid(); else continue; }
   Map<String, Set<String>> choices = decision.getAuthorizedScopesByResource(); Set<String> continuing = choices.get(grant.text("resource"));
   if (!decision.getSubject().orElseThrow(() -> OAuthServerClientAdmission.failure(CONFIGURATION)).equals(grant.text("subject"))
     || choices.size() != 1 || continuing == null || !approved.containsAll(continuing)) throw OAuthServerClientAdmission.failure(CONFIGURATION);
   // A narrowed continuing decision ends this family; a narrowed request changes only this access token.
   if (!continuing.equals(approved) || !decision.isRefreshTokenPermitted()) {
    if (terminate(session, grantKey, grant)) throw invalid(); else continue;
   }
   Instant issued = session.effectiveNow();
   // Raised settings shorten this token. They never end the grant or move the limits it stored at first redemption.
   Instant expires = prepared(() -> this.retention.continuedAccessExpiry(issued, this.accessLifetime, grant.maximumAccessLifetime(),
    grant.horizon())).orElseThrow(OAuthRefreshRotation::invalid);
   Instant accessRetention = prepared(() -> this.retention.accessRetention(expires));
   if (accessRetention.isAfter(grant.horizon())) throw new OAuthStoreFailure(CORRUPT_STATE);
   session.requireBefore(expires);
   String credential = prepared(() -> OAuthServerCredential.refresh(this.codec.freshVersion())), nextId = OAuthServerCredential.refreshDigest(credential);
   OAuthStoreKey nextKey = this.codec.key(OAuthStoreKey.Kind.REFRESH_TOKEN, nextId);
   String jti = prepared(this.codec::freshVersion); OAuthStoreKey accessKey = this.codec.key(OAuthStoreKey.Kind.ACCESS_TOKEN, jti);
   if (session.read(nextKey).isPresent() || session.read(accessKey).isPresent()) continue;
   OAuthAuthorizationRecord nextGrant = prepared(() -> grant.rotated(nextId, this.limits, this.subjectLimit)
    .issuedTo(selectedClient.clientHash(), this.limits, this.subjectLimit));
   Instant idle = prepared(() -> OAuthGrantRetention.expiry(issued, this.refreshIdle));
   Instant refreshExpiry = idle.isAfter(grant.expires()) ? grant.expires() : idle;
   if (nextGrant.binding() != null) {
    try { this.codec.requireGrantCapacity(nextGrant); }
    catch (IllegalArgumentException oversized) { throw OAuthServerClientAdmission.failure(CONFIGURATION); }
   }
   List<OAuthStoreTransaction.Mutation> mutations = List.of(
    put(session, retiredKey, prepared(() -> retired.refreshUsed(nextId, issued, this.limits, this.subjectLimit))), put(session, grantKey, nextGrant),
    put(session, nextKey, prepared(() -> OAuthAuthorizationRecord.refresh(nextId, nextGrant, refreshExpiry, this.limits, this.subjectLimit))),
    put(session, accessKey, prepared(() -> OAuthAuthorizationRecord.access(jti, nextGrant, issued, expires, accessRetention, selected, this.limits, this.subjectLimit)
     .boundTo(request.thumbprint(), this.limits, this.subjectLimit))));
   OAuthTokenResponse response = prepareResponse(request, nextGrant, jti, issued, expires, selected, credential, deadline, session);
   if (session.commit(mutations) == OAuthStoreCommitStatus.COMMITTED) return response;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 /** A retained replay is eligible only while it can still revoke its current active family. */
 private boolean admitMetadata(@NonNull String clientId, @Nullable OAuthOneUseAssertion assertion, @NonNull String resource,
   @NonNull String refreshId, @NonNull Deadline deadline) {
  CredentialRead observed = readCredential(refreshId, clientId, assertion, deadline);
  OAuthStoreCoordinator.Session session = observed.session();
  OAuthAuthorizationRecord refresh = observed.credential(), grant = observed.grant();
  if (!refresh.sameLineage(grant) || !grant.refresh()
    || (!grant.text("status").equals("ACTIVE") && !grant.text("status").equals("REVOKED"))
    || !refresh.horizon().equals(grant.horizon()) || refresh.expires().isAfter(grant.expires())) throw new OAuthStoreFailure(CORRUPT_STATE);
  if (!grant.text("resource").equals(resource) || !refresh.matchesIssuer(session.issuer())
    || !grant.matchesSubject(session.subject(grant.text("subject")))) throw invalid();
  boolean used = refresh.text("status").equals("USED");
  if (used == grant.text("refreshId").equals(refreshId)) {
   // A rotation between these reads can change both the row status and the grant head.
   if (session.barrier() == OAuthStoreCommitStatus.COMMITTED) throw new OAuthStoreFailure(CORRUPT_STATE);
   return false;
  }
  if (!grant.text("status").equals("ACTIVE")) throw invalid();
  if (!used && (!session.effectiveNow().isBefore(refresh.expires()) || !session.effectiveNow().isBefore(grant.expires()))) throw invalid();
  return true;
 }
 private record CredentialRead(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthAuthorizationRecord credential,
   @NonNull OAuthAuthorizationRecord grant) {}
 private @NonNull CredentialRead readCredential(@NonNull String refreshId, @Nullable String claimedClient,
   @Nullable OAuthOneUseAssertion assertion, @NonNull Deadline deadline) {
  OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline, assertion);
  OAuthStoreKey refreshKey = this.codec.key(OAuthStoreKey.Kind.REFRESH_TOKEN, refreshId);
  OAuthAuthorizationRecord refresh = read(session, refreshKey, false);
  OAuthStoreKey grantKey = this.codec.key(OAuthStoreKey.Kind.GRANT, refresh.text("grantId"));
  OAuthAuthorizationRecord grant = read(session, grantKey, true);
  if (claimedClient != null && !grant.text("clientId").equals(claimedClient)) throw invalid();
  return new CredentialRead(session, refresh, grant);
 }
 private @NonNull OAuthAuthorizationDecision authorize(@NonNull OAuthGrantPolicy policy, @NonNull OAuthAuthorizationRecord grant, @NonNull Deadline deadline) {
  OAuthGrantContext context = prepared(() -> OAuthGrantContext.fromCheckedGrant(grant.text("subject"), grant.text("clientId"),
   "refresh_token", grant.text("id"), Map.of(grant.text("resource"), grant.scopes(this.limits)), true));
  OAuthAuthorizationDecision decision;
  try { decision = policy.authorizeGrant(context, OAuthServerClientAdmission.remaining(deadline)); }
  catch (VirtualMachineError fatal) { throw fatal; }
  catch (Throwable failure) { if (failure instanceof InterruptedException) Thread.currentThread().interrupt(); throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); }
  OAuthServerClientAdmission.remaining(deadline); if (decision == null) throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); return decision;
 }
 private @NonNull OAuthTokenResponse prepareResponse(@NonNull OAuthServerRequest request, @NonNull OAuthAuthorizationRecord grant, @NonNull String jti,
   @NonNull Instant issued, @NonNull Instant expires, @NonNull Set<@NonNull String> scopes, @Nullable String refresh, @NonNull Deadline deadline, OAuthStoreCoordinator.@NonNull Session session) {
  try { return this.encoder.prepare(request, grant, jti, issued, expires, scopes, refresh, deadline, session); }
  catch (VirtualMachineError fatal) { throw fatal; }
  catch (OAuthStoreFailure failure) {throw failure;}
  catch (OAuthServerException failure) {throw failure;}
  catch (Throwable failure) { if (failure instanceof InterruptedException) Thread.currentThread().interrupt(); throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); }
 }
 private boolean terminate(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthStoreKey key,
   @NonNull OAuthAuthorizationRecord grant) {
  return session.commitRejection(List.of(put(session, key, prepared(() -> grant.terminated(this.limits, this.subjectLimit))))) == OAuthStoreCommitStatus.COMMITTED;
 }
 private @NonNull OAuthAuthorizationRecord read(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthStoreKey key, boolean required) {
  OAuthStoreEntry entry = session.read(key).orElseThrow(() -> required ? new OAuthStoreFailure(CORRUPT_STATE) : invalid());
  if (!session.effectiveNow().isBefore(entry.getRetainUntil())) { if (required) throw new OAuthStoreFailure(CORRUPT_STATE); else throw invalid(); }
  String raw = key.getStorageKey(), id = raw.substring(raw.lastIndexOf(':') + 1);
  OAuthAuthorizationRecord record = prepared(() -> OAuthAuthorizationRecord.decode(key.getKind(), id,
   session.open(entry), this.limits, this.subjectLimit));
  if (!record.retention().equals(entry.getRetainUntil())) throw new OAuthStoreFailure(CORRUPT_STATE); return record;
 }
 private OAuthStoreTransaction.@NonNull Mutation put(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthStoreKey key, @NonNull OAuthAuthorizationRecord record) {
  return prepared(() -> OAuthStoreTransaction.Mutation.fromPut(session.seal(key, record.retention(), record.toPayload())));
 }
 private static <T> @NonNull T prepared(@NonNull Supplier<@NonNull T> work) {
  try { return work.get(); } catch (VirtualMachineError fatal) { throw fatal; } catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure);throw new OAuthStoreFailure(CORRUPT_STATE); }
 }
 private static @NonNull OAuthServerAdmissionFailure invalid() { return OAuthServerClientAdmission.failure(INVALID_GRANT); }
 private static @NonNull OAuthServerAdmissionFailure reused() { return OAuthServerClientAdmission.failure(REFRESH_REUSE); }
 @Override public @NonNull String toString() { return "OAuthRefreshRotation{<redacted>}"; }
}
