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
import org.jspecify.annotations.Nullable;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthStoreFailure.Reason.*;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;

/**
 * Exchanges an identity assertion for one access token. The grant, the token and the proof that the assertion is used are
 * written in one commit. A refused request uses nothing up. No callback, fetch or signing happens inside a store commit.
 */
final class OAuthIdentityAssertionRedemption {
 private final @NonNull OAuthIdentityAssertionVerifier verifier;
 private final @NonNull OAuthIdentityAssertionAuthorizer authorizer;
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthStoreRecordCodec codec;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull OAuthGrantRetention retention;
 private final OAuthTokenResponse.@NonNull Encoder encoder;
 private final @NonNull Duration accessLifetime;
 private final int attempts, subjectLimit;
 private final @NonNull Set<@NonNull String> shared;
 OAuthIdentityAssertionRedemption(@NonNull OAuthIdentityAssertionVerifier verifier, @NonNull OAuthIdentityAssertionAuthorizer authorizer,
   @NonNull OAuthStoreCoordinator coordinator, @NonNull OAuthStoreRecordCodec codec, @NonNull OAuthServerIngressLimits limits,
   @NonNull OAuthGrantRetention retention, OAuthTokenResponse.@NonNull Encoder encoder, @NonNull Duration accessLifetime, int attempts, int subjectLimit,
   @NonNull Set<@NonNull String> shared) {
  this.shared = shared;
  this.verifier = requireNonNull(verifier); this.authorizer = requireNonNull(authorizer); this.coordinator = requireNonNull(coordinator);
  this.codec = requireNonNull(codec); this.limits = requireNonNull(limits); this.retention = requireNonNull(retention); this.encoder = requireNonNull(encoder);
  retention.requireAccessLifetime(accessLifetime); this.accessLifetime = accessLifetime; this.attempts = attempts; this.subjectLimit = subjectLimit;
 }
 @NonNull OAuthTokenResponse redeem(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientSelection clients,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull Deadline deadline) {
  OAuthServerGrant.IDENTITY_ASSERTION.requireFields(request);
  String compact = request.required("assertion");
  AtomicReference<OAuthIdentityAssertionVerifier.@Nullable Verified> verified = new AtomicReference<>();
  OAuthServerClientSelection.Authenticated earlier = null;
  // One handle for the whole request, because the application may store it each time it is asked.
  String grantId = prepared(this.codec::freshVersion);
  for (int attempt = 0; attempt < this.attempts; attempt++) {
   // This reads the issuer's revocation state, so it comes before every step that can take long. If all access is revoked during
   // one of them, the commit below conflicts, and the next attempt asks again who the client is and whom the application trusts.
   OAuthStoreCoordinator.Session session = this.coordinator.begin(deadline);
   OAuthServerClientSelection.Authenticated authenticated = earlier != null ? clients.again(request, earlier, deadline)
    : clients.authenticate(request, OAuthServerGrant.IDENTITY_ASSERTION, resources, deadline, (clientId, clientAssertion) -> {
     // Only an unused assertion of a trusted identity provider makes this issuer ask an unregistered client's website.
     OAuthIdentityAssertionVerifier.Verified checked = this.verifier.verify(compact, clientId, deadline);
     this.coordinator.begin(deadline, clientAssertion, checked.oneUse()); verified.set(checked); return true;
    }).orElseThrow(() -> OAuthServerClientAdmission.failure(INVALID_GRANT));
   earlier = authenticated;
   OAuthServerClientSelection.Selected selected = authenticated.selected();
   requirePermission(selected);
   if (verified.get() == null) verified.set(this.verifier.verify(compact, authenticated.clientId(), deadline));
   OAuthIdentityAssertionVerifier.Verified assertion = requireNonNull(verified.get());
   String resource = resource(request.value("resource"), assertion.resources(), selected.client(), resources.keySet());
   Set<String> permitted = scopes(request.value("scope"), assertion.scope(),
    requireNonNull(selected.client().getAllowedScopesByResource().get(resource)), requireNonNull(resources.get(resource)));
   request.checkProof(selected.client(), null, session);
   request.markProof(session, deadline);
   session.use(authenticated.assertion()); session.use(assertion.oneUse());
   OAuthIdentityAssertionContext context = assertion.context(authenticated.clientId(), resource, permitted, grantId);
   // The first answer says who the user is. Both questions are then asked again after this user's revocation state was read, and
   // the commit depends on that state. So if the application first withdraws the connection or disables the account and then
   // revokes the access, no request slips through.
   String subject = decide(context, deadline).getSubject().orElseThrow();
   OAuthStoreFence subjectFence = session.subject(subject);
   this.verifier.requireStillTrusted(assertion, deadline);
   OAuthAuthorizationDecision decision = decide(context, deadline);
   if (!decision.getSubject().orElseThrow().equals(subject)) throw OAuthServerClientAdmission.failure(CONFIGURATION);
   Set<String> granted = requireNonNull(decision.getAuthorizedScopesByResource().get(resource));
   Instant issued = session.effectiveNow(), expires = prepared(() -> OAuthGrantRetention.expiry(issued, this.accessLifetime));
   session.requireBefore(expires);
   OAuthAuthorizationRecord grant = prepared(() -> OAuthAuthorizationRecord.grantFromAssertion(grantId, assertion.oneUse().id(), subject,
    authenticated.clientId(), selected.clientHash(), resource, granted, session.issuer(), subjectFence, expires, this.retention.horizon(expires),
    this.retention.maximumAccessLifetime(), this.limits, this.subjectLimit));
   // A grant that is too long could never be revoked. Nothing has been written yet.
   try { this.codec.requireGrantCapacity(grant); } catch (IllegalArgumentException oversized) { throw OAuthServerRequest.invalid(); }
   String jti = prepared(this.codec::freshVersion);
   OAuthStoreKey grantKey = this.codec.key(OAuthStoreKey.Kind.GRANT, grantId), accessKey = this.codec.key(OAuthStoreKey.Kind.ACCESS_TOKEN, jti);
   if (session.read(grantKey).isPresent() || session.read(accessKey).isPresent()) throw new OAuthStoreFailure(CORRUPT_STATE);
   OAuthAuthorizationRecord access = prepared(() -> OAuthAuthorizationRecord.access(jti, grant, issued, expires,
    this.retention.accessRetention(expires), this.limits, this.subjectLimit)
    .boundTo(request.thumbprint(), this.limits, this.subjectLimit));
   OAuthTokenResponse response = prepareResponse(request, grant, jti, issued, expires, granted, deadline, session);
   if (session.commit(List.of(put(session, grantKey, grant), put(session, accessKey, access))) == OAuthStoreCommitStatus.COMMITTED) return response;
  }
  throw new OAuthStoreFailure(UNAVAILABLE);
 }
 private static void requirePermission(OAuthServerClientSelection.@NonNull Selected selected) {
  // The draft requires a client that proves itself, because the assertion alone would work for anyone who saw it.
  if (!selected.client().getAuthentication().isConfidential()) throw OAuthServerClientAdmission.failure(INVALID_CLIENT);
  if (!selected.client().isIdentityAssertionPermitted()) throw OAuthServerClientAdmission.failure(UNAUTHORIZED_CLIENT);
 }
 /** The one resource of the token, as this issuer spells it. */
 private static @NonNull String resource(@Nullable String requested, @Nullable Set<@NonNull String> claimed,
   @NonNull OAuthServerClientRegistration client, @NonNull Set<@NonNull String> served) {
  Set<String> named = claimed == null ? null : new LinkedHashSet<>();
  if (named != null) for (String claim : requireNonNull(claimed)) {
   String known = OAuthServerConfiguration.equalResource(claim, served);
   if (known == null) throw OAuthServerAdmissionFailure.identityAssertion(OAuthServerObserver.AssertionRejectionReason.RESOURCE);
   named.add(known);
  }
  // The assertion is good, but this client may use nothing that it names. Asking again in another way does not help.
  if (named != null && named.stream().noneMatch(client.getAllowedScopesByResource()::containsKey)) throw OAuthServerClientAdmission.failure(ACCESS_DENIED);
  if (requested != null) {
   String known = OAuthServerConfiguration.equalResource(requested, served);
   if (known == null || (named != null && !named.contains(known)) || !client.getAllowedScopesByResource().containsKey(known))
    throw OAuthServerClientAdmission.failure(INVALID_TARGET);
   return known;
  }
  // Nobody chose one, so there must be only one that is possible.
  Set<String> possible = new LinkedHashSet<>(client.getAllowedScopesByResource().keySet()); possible.retainAll(named == null ? served : named);
  if ((named != null && named.size() != 1) || possible.size() != 1) throw OAuthServerClientAdmission.failure(INVALID_TARGET);
  return possible.iterator().next();
 }
 /** Scopes that the client asks for but may not have are left out, and the response says what was granted. */
 private static @NonNull Set<@NonNull String> scopes(@Nullable String requested, @Nullable String claimed,
   @NonNull Set<@NonNull String> client, @NonNull Set<@NonNull String> served) {
  Set<String> permitted = new HashSet<>(client); permitted.retainAll(served);
  if (requested != null && !requested.isEmpty()) permitted.retainAll(Arrays.asList(requested.split(" ")));
  // An empty claim permits nothing. Only an absent one leaves the choice to the client and the application.
  if (claimed != null) permitted.retainAll(Arrays.asList(claimed.split(" ")));
  if (permitted.isEmpty()) throw OAuthServerClientAdmission.failure(INVALID_SCOPE);
  return permitted;
 }
 /** The application's answer, if it permits something and nothing beyond the question. */
 private @NonNull OAuthAuthorizationDecision decide(@NonNull OAuthIdentityAssertionContext context, @NonNull Deadline deadline) {
  OAuthAuthorizationDecision decision = OAuthServerClientAdmission.callback(deadline, remaining -> this.authorizer.authorizeIdentityAssertion(context, remaining));
  if (decision.isDenied()) throw OAuthServerClientAdmission.failure(ACCESS_DENIED);
  Map<String, Set<String>> choices = decision.getAuthorizedScopesByResource(); Set<String> granted = choices.get(context.getResource());
  if (choices.size() != 1 || granted == null || !context.getScopes().containsAll(granted) || decision.isRefreshTokenPermitted())
   throw OAuthServerClientAdmission.failure(CONFIGURATION);
  if (granted.isEmpty()) throw OAuthServerClientAdmission.failure(ACCESS_DENIED);
  String subject = decision.getSubject().orElseThrow();
  if (this.shared.contains(context.getResource()) && subject.equals(context.getClientId())) throw OAuthServerClientAdmission.failure(CONFIGURATION);
  try { OAuthServerConfiguration.text(subject, this.subjectLimit); }
  catch (IllegalArgumentException unusable) { throw OAuthServerClientAdmission.failure(CONFIGURATION); }
  return decision;
 }
 private @NonNull OAuthTokenResponse prepareResponse(@NonNull OAuthServerRequest request, @NonNull OAuthAuthorizationRecord grant, @NonNull String jti, @NonNull Instant issued,
   @NonNull Instant expires, @NonNull Set<@NonNull String> scopes, @NonNull Deadline deadline, OAuthStoreCoordinator.@NonNull Session session) {
  try { return this.encoder.prepare(request, grant, jti, issued, expires, scopes, null, deadline, session); }
  catch (VirtualMachineError fatal) { throw fatal; }
  catch (OAuthStoreFailure | OAuthServerException | OAuthServerAdmissionFailure failure) { throw failure; }
  catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure); throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); }
 }
 private static OAuthStoreTransaction.@NonNull Mutation put(OAuthStoreCoordinator.@NonNull Session session, @NonNull OAuthStoreKey key, @NonNull OAuthAuthorizationRecord record) {
  return prepared(() -> OAuthStoreTransaction.Mutation.fromPut(session.seal(key, record.retention(), record.toPayload())));
 }
 private static <T> @NonNull T prepared(@NonNull Supplier<@NonNull T> work) {
  try { return work.get(); } catch (VirtualMachineError fatal) { throw fatal; }
  catch (Throwable failure) { OAuthStoreCoordinator.preserveInterrupt(failure); throw new OAuthStoreFailure(CORRUPT_STATE); }
 }
 @Override public @NonNull String toString() { return "OAuthIdentityAssertionRedemption{<redacted>}"; }
}
