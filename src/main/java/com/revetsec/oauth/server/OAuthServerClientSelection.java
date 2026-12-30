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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.UNKNOWN_CLIENT;

/** Engine-owned registry precedence and operation-local metadata retrieval. No caller supplies a fresh-fetch proof. */
final class OAuthServerClientSelection {
 private final @NonNull OAuthServerClientRepository repository;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @Nullable OAuthClientMetadataFetcher metadata;
 private final @Nullable OAuthClientAssertionVerifier assertions;
 private final boolean publicBoundary;
 OAuthServerClientSelection(@NonNull OAuthServerClientRepository repository, @NonNull OAuthServerIngressLimits limits,
   @Nullable OAuthClientMetadataFetcher metadata) {
  this(repository,limits,metadata,null,false);
 }
 /** @param assertions null if this issuer accepts no client assertion */
 OAuthServerClientSelection(@NonNull OAuthServerClientRepository repository,@NonNull OAuthServerIngressLimits limits,
   @Nullable OAuthClientMetadataFetcher metadata,@Nullable OAuthClientAssertionVerifier assertions,boolean publicBoundary) {
  this.publicBoundary=publicBoundary; this.assertions=assertions;
  this.repository = requireNonNull(repository); this.limits = requireNonNull(limits); this.metadata = metadata;
 }
 boolean metadataEnabled() { return this.metadata != null; }
 @NonNull Selected authorization(@NonNull String id,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull Deadline deadline) {
  Map<String, Set<String>> ceiling = OAuthServerAuthorizationAdmission.checkedServerResources(resources, this.limits);
  var registered = OAuthServerClientAdmission.findRegistered(id, this.repository, deadline, this.limits);
  return registered.isPresent() ? registered(registered.orElseThrow())
   : described(id, document(deadline, fetcher -> Optional.of(fetcher.reusable(id, deadline))).orElseThrow(), ceiling, false);
 }
 /**
  * Decides from local facts alone whether a request may make this issuer fetch a client's document, and then its keys. Nothing
  * has proved the client yet. A code or token that this issuer gave to the client can vouch for the request.
  */
 @FunctionalInterface interface Admission {
  /**
  * @param assertion the unverified assertion, if the request has one. Pass it to {@link OAuthStoreCoordinator#begin}, so that a
  * replayed request ends there, before any fetch
  * @return false to give up without a fetch, as an absent result
  */
  boolean permits(@NonNull String clientId, @Nullable OAuthOneUseAssertion assertion);
 }
 /**
  * The client of a token request. Only for a grant that permits it, and only when no registration has the ID, may the client be
  * described by the document at its ID.
  */
 @NonNull Optional<@NonNull Authenticated> authenticate(@NonNull OAuthServerRequest request, @NonNull OAuthServerGrant grant,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull Deadline deadline,
   @NonNull Admission admission) {
  if (request.endpoint() != OAuthServerRequest.Endpoint.TOKEN) throw OAuthServerRequest.invalid();
  Map<String, Set<String>> ceiling = OAuthServerAuthorizationAdmission.checkedServerResources(resources, this.limits);
  return authenticate(request, deadline, grant.metadataDocumentPermitted(), (id, assertion) -> {
   BooleanSupplier permitted = () -> admission.permits(id, assertion == null ? null : assertion.oneUse());
   // An identity provider names the client anew in each assertion, so a document is current enough while it is fresh. A code or
   // refresh token comes from an earlier decision, so the client's website must confirm the document.
   return document(deadline, fetcher -> grant == OAuthServerGrant.IDENTITY_ASSERTION ? fetcher.reusableIfEligible(id, deadline, permitted)
    : fetcher.freshIfEligible(id, deadline, permitted)).map(document -> {
     Selected selected = described(id, document, ceiling, true);
     return proven(id, selected.client().getAuthentication(), selected, assertion, deadline);
    });
  });
 }
 /**
  * The client of a request that has to start again because the store changed. A registered client proves itself again, because
  * its registration, its secret or its key can have been withdrawn in the meantime. The document of a client without a
  * registration was read moments ago and is not fetched again.
  */
 @NonNull Authenticated again(@NonNull OAuthServerRequest request, @NonNull Authenticated earlier, @NonNull Deadline deadline) {
  Selected before = earlier.selected();
  Authenticated now = authenticate(request, deadline, !before.registered(), (id, assertion) -> Optional.of(earlier)).orElseThrow();
  if (!now.selected().clientHash().equals(before.clientHash())) throw OAuthServerClientAdmission.failure(INVALID_CLIENT);
  return now;
 }
 /**
  * The client of a revocation request. Without an assertion, a metadata URL that has no registration only names a client. Its
  * document is not fetched then, because it proves nothing about the caller. The stored grant decides what the client may revoke.
  */
 @NonNull Optional<@NonNull Authenticated> authenticate(@NonNull OAuthServerRequest request, @NonNull Deadline deadline, @NonNull Admission admission) {
  if (request.endpoint() != OAuthServerRequest.Endpoint.REVOCATION) throw OAuthServerRequest.invalid();
  return authenticate(request, deadline, true, (id, assertion) -> {
   try { OAuthClientMetadataUri.wellFormed(id, this.limits.clientIdLength); }
   catch (IllegalArgumentException malformed) { throw OAuthServerClientAdmission.failure(UNKNOWN_CLIENT); }
   if (assertion == null) return Optional.of(new Authenticated(id, OAuthServerClientIdentity.Method.NONE, null, null));
   return document(deadline, fetcher -> fetcher.freshIfEligible(id, deadline, () -> admission.permits(id, assertion.oneUse())))
    .map(document -> proven(id, requireNonNull(this.metadata).authentication(document, true), null, assertion, deadline));
  });
 }
 /** A client ID without a registration, and the unverified assertion if the request has one. */
 @FunctionalInterface interface Unregistered {
  @NonNull Optional<@NonNull Authenticated> authenticate(@NonNull String clientId, OAuthClientAssertionVerifier.@Nullable Unverified assertion);
 }
 /**
  * The one client-authentication step of both endpoints. A registration always decides first. A client ID without one is passed
  * on only if this operation permits it and the request carries no secret, because a secret can only be checked against a
  * registration. Otherwise the client stays unknown, also when its ID is a URL.
  */
 @NonNull Optional<@NonNull Authenticated> authenticate(@NonNull OAuthServerRequest request, @NonNull Deadline deadline,
   boolean unregisteredPermitted, @NonNull Unregistered unregistered) {
  boolean documents = this.metadata != null && unregisteredPermitted;
  OAuthServerRequest.ClientAssertion presented = request.clientAssertion();
  if (presented != null) {
   OAuthClientAssertionVerifier verifier = this.assertions;
   if (verifier == null) throw OAuthServerAdmissionFailure.clientAssertion(OAuthServerObserver.AssertionRejectionReason.KEY_OR_SIGNATURE);
   OAuthClientAssertionVerifier.Unverified assertion = verifier.read(presented, request);
   Optional<OAuthServerClientRegistration> found = OAuthServerClientAdmission.findRegistered(assertion.clientId(), this.repository, deadline, this.limits);
   if (found.isPresent()) {
    Selected selected = registered(found.orElseThrow());
    return Optional.of(proven(assertion.clientId(), selected.client().getAuthentication(), selected, assertion, deadline));
   }
   if (!documents) throw OAuthServerClientAdmission.failure(UNKNOWN_CLIENT);
   return unregistered.authenticate(assertion.clientId(), assertion);
  }
  OAuthServerClientRegistration client;
  try { client = OAuthServerClientAdmission.authenticate(request, this.repository, deadline, this.limits); }
  catch (OAuthServerAdmissionFailure failure) {
   if (failure.reason() != UNKNOWN_CLIENT || request.clientMethod() != OAuthServerClientIdentity.Method.NONE || !documents) throw failure;
   return unregistered.authenticate(request.required("client_id"), null);
  }
  return Optional.of(new Authenticated(client.getClientId(), request.clientMethod(), registered(client), null));
 }
 /** Accepts the client only if the request proved it in the way that its registration or document requires. */
 private @NonNull Authenticated proven(@NonNull String id, @NonNull OAuthServerClientAuthentication required, @Nullable Selected selected,
   OAuthClientAssertionVerifier.@Nullable Unverified assertion, @NonNull Deadline deadline) {
  if (assertion == null) {
   if (required.isConfidential()) throw OAuthServerClientAdmission.failure(INVALID_CLIENT);
   return new Authenticated(id, OAuthServerClientIdentity.Method.NONE, selected, null);
  }
  try { requireNonNull(this.assertions).verify(assertion, required, deadline); }
  catch (OAuthServerAdmissionFailure failure) { throw selected != null && selected.registered() ? failure : unavailable(failure); }
  return new Authenticated(id, OAuthServerClientIdentity.Method.PRIVATE_KEY_JWT, selected, assertion.oneUse());
 }
 private @NonNull Optional<@NonNull OAuthClientMetadataDocument> document(@NonNull Deadline deadline,
   @NonNull Function<@NonNull OAuthClientMetadataFetcher, @NonNull Optional<@NonNull OAuthClientMetadataDocument>> retrieval) {
  OAuthClientMetadataFetcher fetcher = this.metadata;
  if (fetcher == null) throw OAuthServerClientAdmission.failure(UNKNOWN_CLIENT);
  Optional<OAuthClientMetadataDocument> found;
  try { found = retrieval.apply(fetcher); }
  catch(OAuthServerAdmissionFailure failure) { throw unavailable(failure); }
  if (found.isPresent()) OAuthServerClientAdmission.remaining(deadline);
  return found;
 }
 /** The client's own website did not answer, with its document or with its keys. That is no fault of this issuer's store or keys. */
 private @NonNull RuntimeException unavailable(@NonNull OAuthServerAdmissionFailure failure) {
  return this.publicBoundary && failure.reason()==OAuthServerAdmissionFailure.Reason.INFRASTRUCTURE
   ? OAuthServerTransportException.fromReason(OAuthServerException.Reason.CLIENT_METADATA_UNAVAILABLE,false) : failure;
 }
 private @NonNull Selected described(@NonNull String id, @NonNull OAuthClientMetadataDocument document,
   @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> ceiling, boolean known) {
  // Remote scope/software declarations grant no permission. This is only a configured request ceiling.
  OAuthServerClientRegistration client = OAuthServerClientRegistration.withClientId(id)
   .configurationVersion(OAuthServerClientIdentity.DOCUMENT_VERSION).clientName(document.clientName()).redirectUris(document.redirectUris())
   .authentication(requireNonNull(this.metadata).authentication(document, known))
   .allowedScopesByResource(ceiling).refreshTokenPermitted(document.refreshTokenPermitted())
   .identityAssertionPermitted(document.identityAssertionPermitted()).requireDpop(document.dpopRequired()).build();
  return new Selected(client, OAuthServerClientIdentity.metadataDocument(client), false);
 }
 /** The current registration behind a token that this client got for itself. Its ID is never looked up on the web. */
 @NonNull Optional<@NonNull Selected> registration(@NonNull String id, @NonNull Deadline deadline) {
  return OAuthServerClientAdmission.findRegistered(id, this.repository, deadline, this.limits).map(OAuthServerClientSelection::registered);
 }
 static @NonNull Selected registered(@NonNull OAuthServerClientRegistration client) {
  return new Selected(requireNonNull(client), OAuthServerClientIdentity.registered(client), true);
 }
 /** The client behind one token or revocation request and how the request proved it. */
 static final class Authenticated {
  private final @NonNull String clientId;
  private final OAuthServerClientIdentity.@NonNull Method method;
  private final @Nullable Selected selected;
  private final @Nullable OAuthOneUseAssertion assertion;
  Authenticated(@NonNull String clientId, OAuthServerClientIdentity.@NonNull Method method, @Nullable Selected selected, @Nullable OAuthOneUseAssertion assertion) {
   this.clientId = requireNonNull(clientId); this.method = requireNonNull(method); this.selected = selected; this.assertion = assertion;
  }
  @NonNull String clientId() { return this.clientId; }
  OAuthServerClientIdentity.@NonNull Method method() { return this.method; }
  /** The registration or document. Absent only for a revocation request that names a metadata URL. */
  @NonNull Selected selected() { return requireNonNull(this.selected); }
  /**
   * Pass this to {@link OAuthStoreCoordinator#begin} or {@link OAuthStoreCoordinator.Session#use} for every attempt after
   * authentication, or a replay stays possible.
   */
  @Nullable OAuthOneUseAssertion assertion() { return this.assertion; }
  @Override public @NonNull String toString() { return "Authenticated{<redacted>}"; }
 }
 /** Internal bounded snapshot; it carries no reusable fetch permission and cannot bypass authenticate(). */
 static final class Selected {
  private final @NonNull OAuthServerClientRegistration client;
  private final @NonNull OAuthServerClientIdentity identity;
  private final boolean registered;
  private Selected(@NonNull OAuthServerClientRegistration client, @NonNull OAuthServerClientIdentity identity, boolean registered) {
   this.client = client; this.identity = identity; this.registered = registered;
  }
  @NonNull OAuthServerClientRegistration client() { return this.client; }
  /** False for a client that its metadata document describes. */
  boolean registered() { return this.registered; }
  /** Stored with an interaction and with every grant issued to this client. */
  @NonNull String clientHash() { return this.identity.hash(); }
  /** The same client, authenticated at least as strongly as when the interaction or grant was stored. */
  boolean owns(@NonNull OAuthAuthorizationRecord stored) {
   return stored.text("clientId").equals(this.client.getClientId()) && this.identity.matches(stored.text("clientHash"));
  }
  /** The server's loopback settings decide which sign-ins may start; here only the client's own list counts. */
  boolean permitsRedirect(@NonNull String redirect) {
   return OAuthServerAuthorizationAdmission.matchesRedirect(this.client, redirect, true, true, true);
  }
  boolean permitsScopes(@NonNull String resource, @NonNull Set<@NonNull String> scopes) {
   Set<String> allowed = this.client.getAllowedScopesByResource().get(resource);
   return allowed != null && allowed.containsAll(scopes);
  }
  @Override public @NonNull String toString() { return "Selected{<redacted>}"; }
 }
 @Override public @NonNull String toString() { return "OAuthServerClientSelection{<redacted>}"; }
}
