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

import com.revetsec.internal.ObserverDispatch;
import java.util.concurrent.atomic.AtomicBoolean;
import com.revetsec.BrowserBinding;
import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.StateSealer;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.RuntimeFloor;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.VerifiedAccessToken;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.OAuthTransportException;
import com.google.errorprone.annotations.CheckReturnValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.ThreadSafe;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.HashSet;
import java.util.function.Function;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static com.revetsec.oauth.server.OAuthServerObserver.Endpoint.*;

/**
 * Caller-thread OAuth issuer with authoritative online token status. It serves applications in which users sign in, machine
 * clients that get tokens for themselves, or both; see {@link Builder} for what each needs. Applications supply users, consent,
 * atomic durable storage, admitted store time, healthy worker clocks, keys and authorization policy. Register the exact configured
 * routes; request headers never select issuer authority. Protect completion with the app's session and CSRF
 * controls. Infrastructure faults remain exceptions; expected remote rejection is a restricted result.
 * Construction performs no application data callbacks, network I/O, signing or thread startup; the builder documents
 * its explicit observer notification. No positive grant-status cache.
 * Revetsec has not been independently audited.
 * @since 1.0.0
 */
@ThreadSafe
public final class OAuthAuthorizationServer {
 private final @NonNull String issuer;
 private final @NonNull URI tokenEndpoint, jwksEndpoint;
 private final @Nullable URI authorizationEndpoint, revocationEndpoint, introspectionEndpoint;
 private final @NonNull OAuthServerSettings settings;
 private final @NonNull OAuthServerIngressLimits limits;
 private final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, clientCredentialsResources;
 private final @NonNull OAuthServerClientRepository repository;
 private final @Nullable OAuthGrantPolicy policy;
 private final @NonNull OAuthIssuerCapabilities capabilities;
 private final @Nullable OAuthIssuerDpopPolicy dpopPolicy;
 private final boolean loopback;
 private final @NonNull OAuthServerObserver observer;
 private final @NonNull Clock clock;
 private final boolean nativeLoopback, localhost, localhostAnyPort;
 private final @NonNull OAuthServerClientSelection clients;
 private final @NonNull OAuthStoreCoordinator coordinator;
 private final @NonNull OAuthAuthorizationLedger ledger;
 private final @NonNull OAuthAuthorizationResponseEncoder authorizationEncoder;
 private final @NonNull OAuthCodeRedemption codes;
 private final @NonNull OAuthRefreshRotation rotations;
 private final @NonNull OAuthClientCredentialsIssuance machineTokens;
 private final @Nullable OAuthIdentityAssertionRedemption identityAssertions;
 private final @NonNull OAuthIssuerKeyLifecycle keys;
 private final @NonNull OAuthIssuerTokenStatus status;
 private final @NonNull OAuthClientTokenStatus machineStatus;
 private final @NonNull OAuthGrantRevocation revocation;
 private final @NonNull OAuthResourceIntrospection introspection;
 private final @NonNull OAuthIssuerMetadata metadata;
 private OAuthAuthorizationServer(@NonNull Builder b) { this(b, Runtime.version()); }
 private OAuthAuthorizationServer(@NonNull Builder b, Runtime.@NonNull Version runtimeVersion) {
  // Inspection is the single construction-time configuration decision. Keep the historical
  // exception categories while the fixed diagnostic codes remain local to the configuring caller.
  List<ConfigurationDiagnostic> issues=b.configurationDiagnostics(runtimeVersion);
  if(!issues.isEmpty()){
   ConfigurationDiagnostic first=issues.get(0);
   if(first.getReasonCode().equals("REQUIRED")) throw new IllegalStateException("Required authorization-server configuration is absent.");
   if(first==ConfigurationDiagnostic.OAUTH_REFRESH_REQUIRES_REVOCATION_ENDPOINT)
    throw new IllegalStateException("Refresh requires a revocation endpoint.");
   if(first==ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INCOMPATIBLE)
    throw new IllegalArgumentException("Declare every resource serving both users and machine clients in sharedResources.");
   if(first==ConfigurationDiagnostic.OAUTH_CLIENT_METADATA_RUNTIME_INCOMPATIBLE || first==ConfigurationDiagnostic.OAUTH_IDENTITY_ASSERTION_RUNTIME_INCOMPATIBLE)
    RuntimeFloor.require(runtimeVersion,b.acknowledgeUnpatchedRuntime);
   throw OAuthStoreFormat.invalid();
  }
  this.issuer=b.issuer; this.authorizationEndpoint=b.authorizationEndpoint; this.tokenEndpoint=required(b.tokenEndpoint);
  this.jwksEndpoint=required(b.jwksEndpoint); this.revocationEndpoint=b.revocationEndpoint; this.introspectionEndpoint=b.introspectionEndpoint;
  this.repository=required(b.clientRepository); this.policy=b.grantPolicy; OAuthAuthorizationServerStore store=required(b.store);
  OAuthIssuerKeyProvider provider=required(b.signingKeys); StateSealer sealer=required(b.stateSealer);
  this.dpopPolicy=b.dpopPolicy; this.loopback=b.allowInsecureLoopback;
  this.capabilities=new OAuthIssuerCapabilities(this.authorizationEndpoint!=null,b.refreshTokensEnabled,b.clientMetadataPolicy.getEnabled(),!b.clientCredentialsResources.isEmpty(),
   b.identityAssertionPolicy.getEnabled(),b.clientAssertionAlgorithms,this.dpopPolicy!=null);
  boolean refresh=b.refreshTokensEnabled;
  if (refresh && this.revocationEndpoint==null) throw new IllegalStateException("Refresh requires a revocation endpoint.");
  this.settings=b.settings.build(refresh,SealedStateAccess.get().getMaximumSealedLength(sealer)); this.limits=this.settings.ingress();
  this.resources=b.resources==null ? Map.of() : OAuthServerAuthorizationAdmission.checkedServerResources(b.resources,this.limits);
  this.clientCredentialsResources=b.clientCredentialsResources.isEmpty() ? Map.of() : OAuthServerAuthorizationAdmission.checkedServerResources(b.clientCredentialsResources,this.limits);
  this.clock=b.clock; this.observer=b.observer; this.nativeLoopback=b.allowNativeLoopbackRedirects; this.localhost=b.allowLocalhostRedirects; this.localhostAnyPort=b.allowLocalhostAnyPortRedirects;
  URI issuerUri=endpoint(URI.create(this.issuer),b.allowInsecureLoopback);
  Set<String> routes=new HashSet<>();
  if(this.authorizationEndpoint!=null) checkRoute(issuerUri,this.authorizationEndpoint,b.allowInsecureLoopback,routes);
  for (URI route:List.of(this.tokenEndpoint,this.jwksEndpoint)) checkRoute(issuerUri,route,b.allowInsecureLoopback,routes);
  if(this.revocationEndpoint!=null) checkRoute(issuerUri,this.revocationEndpoint,b.allowInsecureLoopback,routes);
  if(this.introspectionEndpoint!=null) checkRoute(issuerUri,this.introspectionEndpoint,b.allowInsecureLoopback,routes);
  OAuthClientMetadataPolicy metadataPolicy=b.clientMetadataPolicy;
  if(metadataPolicy.getEnabled() || b.identityAssertionPolicy.getAddressResolver().isPresent()) RuntimeFloor.require(runtimeVersion,b.acknowledgeUnpatchedRuntime);
  OAuthClientMetadataFetcher fetcher=metadataPolicy.getEnabled() ? new OAuthClientMetadataFetcher(this.issuer,sealer,metadataPolicy,this.limits,
   this.nativeLoopback,this.localhost,this.localhostAnyPort,b.outboundUriPolicy,this.clock,this.settings.requestTimeout,b.clientMetadataTransport,b.clientAssertionAlgorithms) : null;
  this.clients=new OAuthServerClientSelection(this.repository,this.limits,fetcher,b.clientAssertionAlgorithms.isEmpty() ? null
   : new OAuthClientAssertionVerifier(this.issuer,b.clientAssertionAlgorithms,this.settings.clockSkew,this.clock),true);
  OAuthStoreRecordCodec codec=new OAuthStoreRecordCodec(this.issuer,sealer,this.settings.maximumStoreRecordBytes);
  this.coordinator=new OAuthStoreCoordinator(store,codec,this.clock,this.settings.clockSkew,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength);
  this.ledger=new OAuthAuthorizationLedger(this.coordinator,codec,this.limits,this.settings.authorizationInteractionLifetime,
   this.settings.authorizationCodeLifetime,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,refresh,b.sharedResources,this.dpopPolicy!=null);
  OAuthGrantRetention retention=new OAuthGrantRetention(this.settings.accessTokenLifetime,this.settings.clockSkew,this.settings.totalDeadline,this.settings.publicMetadataHttpCacheMaxAge);
  OAuthGrantRetention machineRetention=OAuthGrantRetention.forClientTokens(this.settings.clientAccessTokenLifetime,this.settings.clockSkew,this.settings.totalDeadline,this.settings.publicMetadataHttpCacheMaxAge);
  // Both retentions have the same margin after a token's expiry, which is all that the key lifecycle takes from this one.
  this.keys=new OAuthIssuerKeyLifecycle(provider,this.clock,this.settings.publicMetadataHttpCacheMaxAge,retention,true);
  OAuthTokenResponse.Encoder encoder=new OAuthTokenResponse.Encoder(this.issuer,this.keys,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes,
   new OAuthTokenResponse.RequestLimits(this.settings.maximumRequestBodyBytes,this.revocationEndpoint!=null,this.introspectionEndpoint!=null));
  this.codes=new OAuthCodeRedemption(this.coordinator,codec,this.limits,retention,encoder,this.settings.accessTokenLifetime,refresh,
   this.settings.refreshTokenIdleLifetime,this.settings.refreshTokenAbsoluteLifetime,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,b.sharedResources);
  this.rotations=new OAuthRefreshRotation(this.coordinator,codec,this.limits,retention,encoder,this.settings.accessTokenLifetime,refresh,
   this.settings.refreshTokenIdleLifetime,this.settings.refreshTokenGracePeriod,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,b.sharedResources);
  this.machineTokens=new OAuthClientCredentialsIssuance(this.coordinator,codec,this.limits,machineRetention,encoder,this.settings.clientAccessTokenLifetime,
   this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength);
  OAuthIdentityAssertionPolicy identityPolicy=b.identityAssertionPolicy;
  this.identityAssertions=identityPolicy.getAuthorizer().map(authorizer->new OAuthIdentityAssertionRedemption(
   new OAuthIdentityAssertionVerifier(this.issuer,identityPolicy,this.settings.clockSkew,this.clock,
    new OAuthIdentityIssuerKeys(identityPolicy,b.outboundUriPolicy,this.clock,this.settings.requestTimeout,this.settings.totalDeadline,b.identityIssuerTransport)),
   authorizer,this.coordinator,codec,this.limits,retention,encoder,this.settings.accessTokenLifetime,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,b.sharedResources)).orElse(null);
  this.authorizationEncoder=new OAuthAuthorizationResponseEncoder(issuerUri,b.allowInsecureLoopback,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes,this.settings.maximumStateLength);
  this.status=new OAuthIssuerTokenStatus(this.coordinator,codec,this.limits,this.clock,this.settings.clockSkew,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,this.settings.maximumRequestBodyBytes);
  this.machineStatus=new OAuthClientTokenStatus(this.coordinator,codec,this.status,this.limits,this.clients,this.clientCredentialsResources,this.settings.maximumStoreCommitAttempts);
  this.revocation=new OAuthGrantRevocation(this.coordinator,codec,this.status,this.limits,this.settings.maximumStoreCommitAttempts,this.settings.maximumSubjectLength,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes);
  this.introspection=new OAuthResourceIntrospection(this.status,this.limits,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes);
  // Scopes of machine clients stay out of the metadata, so that applications for users do not ask for them (RFC 8414 section 2).
  Set<String> scopes=new HashSet<>(); for(Set<String> values:this.resources.values()) scopes.addAll(values);
  this.metadata=new OAuthIssuerMetadata(issuerUri,this.authorizationEndpoint,this.tokenEndpoint,this.jwksEndpoint,this.revocationEndpoint,this.introspectionEndpoint,
   this.capabilities,b.allowInsecureLoopback,scopes,this.settings.publicMetadataHttpCacheMaxAge,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes);
  if(this.localhostAnyPort) ObserverDispatch.dispatch(this.observer,OAuthServerObserver::didEnableLocalhostAnyPortRedirects);
 }
 /**
  * Starts configuration with an exact issuer identity, retained for the lifetime of the builder/server.
  * The primary argument is required and cannot be cleared. This factory checks its URI shape; numeric
  * HTTP loopback is admitted provisionally but still requires {@link Builder#allowInsecureLoopback(Boolean)}
  * at build. Localhost HTTP issuers are not supported. No endpoint routes are inferred or network calls made.
  * @param issuer absolute HTTPS issuer, or a numeric HTTP loopback issuer for explicit local opt-in
  * @return an otherwise unconfigured builder
  * @throws NullPointerException if issuer is null
  * @throws IllegalArgumentException if issuer is not a permitted absolute issuer URI
  * @since 1.0.0
  */
 @CheckReturnValue public static @NonNull Builder withIssuer(@NonNull String issuer) { return new Builder(issuer); }
 /** Admits a GET authorization request and creates a browser-bound interaction.
  * @param httpMethod materialized method
  * @param rawQuery original query or absence
  * @param rawBody materialized body
  * @param rawHeaderValues original header names and all occurrences
  * @param browserBinding independent app-owned canonical random binding
  * @return interaction or fixed local rejection
  * @throws IllegalStateException if users do not sign in through this issuer
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthAuthorizationResult beginAuthorizationResult(@NonNull String httpMethod,@Nullable String rawQuery,
   byte @NonNull [] rawBody,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> rawHeaderValues,@NonNull BrowserBinding browserBinding) {
  return beginAuthorizationResult(httpMethod,rawQuery,rawBody,rawHeaderValues,requireNonNull(browserBinding).toSecretString());
 }
 @CheckReturnValue @NonNull OAuthAuthorizationResult beginAuthorizationResult(@NonNull String httpMethod,@Nullable String rawQuery,
   byte @NonNull [] rawBody,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> rawHeaderValues,@NonNull String browserBinding) {
  inputs(httpMethod,rawBody,rawHeaderValues); requireNonNull(browserBinding);browserPolicy();
  return execute(AUTHORIZATION,d->{
   OAuthServerRequest request=parse(OAuthServerRequest.Endpoint.AUTHORIZATION,httpMethod,rawQuery,rawBody,rawHeaderValues);
   binding(browserBinding);
   AtomicBoolean reported=new AtomicBoolean();
   return this.ledger.beginResult(()->OAuthServerAuthorizationAdmission.admit(request,this.clients,d,this.resources,this.limits,this.nativeLoopback,this.localhost,this.localhostAnyPort,
    ()->{if(reported.compareAndSet(false,true)) ObserverDispatch.dispatch(this.observer,OAuthServerObserver::didUseLocalhostAnyPortRedirects);}),browserBinding,d);
  },r->OAuthAuthorizationResult.fromRejection(r,rejection(OAuthServerRequest.Endpoint.AUTHORIZATION,r,false)));
 }
 /** Rechecks a continuation before rendering consent; this does not authenticate a user.
  * @param interactionValue secret continuation
  * @param browserBinding independent app-owned binding
  * @return checked restricted interaction or rejection
  * @throws IllegalStateException if users do not sign in through this issuer
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthAuthorizationResult resumeAuthorizationResult(@NonNull String interactionValue,@NonNull BrowserBinding browserBinding) {
  return resumeAuthorizationResult(interactionValue,requireNonNull(browserBinding).toSecretString());
 }
 @CheckReturnValue @NonNull OAuthAuthorizationResult resumeAuthorizationResult(@NonNull String interactionValue,@NonNull String browserBinding) {
  requireNonNull(interactionValue); requireNonNull(browserBinding);browserPolicy();
  return execute(AUTHORIZATION,d->{binding(interactionValue);binding(browserBinding);
   return interaction(interactionValue,browserBinding,selected(interactionValue,browserBinding,d),d);
  },r->OAuthAuthorizationResult.fromRejection(r,rejection(OAuthServerRequest.Endpoint.AUTHORIZATION,r,false)));
 }
 /** Completes app-protected consent once, with a fresh narrowing policy check before commit.
  * If the user ID, the approved scopes and the redirect URI are together too long for
  * {@link Builder#maximumStoreRecordBytes(Integer)}, the result is a {@link OAuthServerException.Reason#MALFORMED_REQUEST}
  * rejection. The interaction stays pending, so the user can still approve fewer scopes.
  * @param interactionValue secret continuation
  * @param browserBinding independent app-owned binding
  * @param decision trusted server-side app decision
  * @return retained committed redirect or rejection
  * @throws IllegalStateException if users do not sign in through this issuer
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthAuthorizationResult completeAuthorizationResult(@NonNull String interactionValue,@NonNull BrowserBinding browserBinding,@NonNull OAuthAuthorizationDecision decision) {
  return completeAuthorizationResult(interactionValue,requireNonNull(browserBinding).toSecretString(),decision);
 }
 @CheckReturnValue @NonNull OAuthAuthorizationResult completeAuthorizationResult(@NonNull String interactionValue,@NonNull String browserBinding,@NonNull OAuthAuthorizationDecision decision) {
  requireNonNull(interactionValue);requireNonNull(browserBinding);requireNonNull(decision);OAuthGrantPolicy continuing=browserPolicy();
  return execute(AUTHORIZATION,d->{binding(interactionValue);binding(browserBinding);
   return this.ledger.completeResult(interactionValue,browserBinding,()->selected(interactionValue,browserBinding,d),this.resources,decision,continuing,this.authorizationEncoder,d);
  },r->OAuthAuthorizationResult.fromRejection(r,rejection(OAuthServerRequest.Endpoint.AUTHORIZATION,r,false)));
 }
 /** Handles one bounded token form request on its configured route.
  * The request is refused before any lookup if the issuer does not offer its grant type, if a field that the grant requires is
  * missing, if it carries the credential of another grant, or if it authenticates its client in more than one way.
  * A client authenticates as its registration or its metadata document requires: with its ID alone, with its secret, or with a
  * signed assertion if {@link Builder#clientAssertionAlgorithms(Set)} permits it.
  * A refused identity assertion gets one of a few fixed explanations in {@code error_description}, which never repeats
  * anything from the request. Other refusals carry only the error code.
  * {@code rawBody} can hold the client's secret. This method overwrites its own copies; do not log yours.
  * A machine client uses the grant type {@code client_credentials}, if {@link Builder#clientCredentialsResources(Map)} is set.
  * It can leave out {@code scope}, which then means every scope of its registration, and {@code resource}.
  * @param httpMethod materialized method
  * @param rawQuery original query or absence
  * @param rawBody materialized body
  * @param rawHeaderValues original names and every occurrence
  * @return committed response or fixed local rejection
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthTokenResult tokenResult(@NonNull String httpMethod,@Nullable String rawQuery,
   byte @NonNull [] rawBody,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> rawHeaderValues) {
  inputs(httpMethod,rawBody,rawHeaderValues);
  boolean[] basic={false};@Nullable String[] description={null};
  return execute(TOKEN,d->{
   try(OAuthServerRequest request=parse(OAuthServerRequest.Endpoint.TOKEN,httpMethod,rawQuery,rawBody,rawHeaderValues)){
    basic[0]=request.authorization()!=null;
    OAuthTokenResponse response=switch(OAuthServerGrant.requested(request,this.capabilities.grants())){
     case AUTHORIZATION_CODE -> this.codes.redeem(request,this.clients,this.resources,browserPolicy(),d);
     case REFRESH_TOKEN -> this.rotations.rotate(request,this.clients,this.resources,browserPolicy(),d);
     case CLIENT_CREDENTIALS -> this.machineTokens.issue(request,this.clients,this.clientCredentialsResources,d);
     case IDENTITY_ASSERTION -> {
      try{yield required(this.identityAssertions).redeem(request,this.clients,this.resources,d);}
      catch(OAuthServerAdmissionFailure refused){description[0]=OAuthServerFailureBoundary.identityAssertionDescription(refused);throw refused;}
     }
    };
    return OAuthTokenResult.fromSucceeded(response.response());
   }
  },r->OAuthTokenResult.fromRejection(r,OAuthServerFailureBoundary.rejection(OAuthServerRequest.Endpoint.TOKEN,r,basic[0],description[0],
   this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes)));
 }
 /** Handles one bounded revocation form request on its configured route. A user's refresh token, or an access token of
  * the user that the issuer still recognizes, ends its whole grant. A token that a client got for itself ends alone;
  * the client's other tokens and its secret or key keep working. The issuer no longer recognizes an access token after its
  * stored record expires or its signing key leaves the published key set.
  * A registered client authenticates as its current registration requires, in the same ways as for
  * {@link #tokenResult(String, String, byte[], Map)}. Any other client ID must be a well-formed client metadata URL, and
  * metadata documents must be enabled. Without an assertion it counts as a public client, whose document is never fetched, and
  * which cannot end a grant last used with the key of that document. With an assertion, the document and the keys are
  * fetched only if the token belongs to an active grant of that client.
  * The token must belong to the same client ID and to the optional {@code resource}. Permissions, redirect URIs and
  * the configuration version do not matter. An unknown, foreign or already revoked token gets the same empty 200 response.
  * @param httpMethod materialized method
  * @param rawQuery original query or absence
  * @param rawBody materialized body
  * @param rawHeaderValues original names and every occurrence
  * @return committed response or fixed local rejection
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthRevocationResult revokeResult(@NonNull String httpMethod,@Nullable String rawQuery,
   byte @NonNull [] rawBody,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> rawHeaderValues) {
  inputs(httpMethod,rawBody,rawHeaderValues);
  if(this.revocationEndpoint==null) throw new IllegalStateException("The endpoint is disabled.");
  boolean[] basic={false};
  return execute(REVOCATION,d->{
   try(OAuthServerRequest request=parse(OAuthServerRequest.Endpoint.REVOCATION,httpMethod,rawQuery,rawBody,rawHeaderValues)){
    basic[0]=request.authorization()!=null;
    return OAuthRevocationResult.fromSucceeded(this.revocation.revoke(request,this.clients,this.keys,d).response());
   }
  },r->OAuthRevocationResult.fromRejection(r,rejection(OAuthServerRequest.Endpoint.REVOCATION,r,basic[0])));
 }
 /** Handles one bounded introspection form request on its configured route. The {@code resource} parameter says for which
  * resource the caller asks. The caller can leave it out if its registration names exactly one of this issuer's resources in
  * {@link OAuthServerClientRegistration.Builder#introspectionResources(Set)}. On shared resources the issuer checks the recognized caller
  * against the same authority as {@link #validateCallerResult(BearerToken, String)}.
  * @param httpMethod materialized method
  * @param rawQuery original query or absence
  * @param rawBody materialized body
  * @param rawHeaderValues original names and every occurrence
  * @return committed response or fixed local rejection
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthIntrospectionResult introspectionResult(@NonNull String httpMethod,@Nullable String rawQuery,
   byte @NonNull [] rawBody,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> rawHeaderValues) {
  inputs(httpMethod,rawBody,rawHeaderValues);
  if(this.introspectionEndpoint==null) throw new IllegalStateException("The endpoint is disabled.");
  boolean[] basic={false};
  return execute(INTROSPECTION,d->{
   OAuthServerRequest request=parse(OAuthServerRequest.Endpoint.INTROSPECTION,httpMethod,rawQuery,rawBody,rawHeaderValues);basic[0]=request.authorization()!=null;
   String named=request.value("resource");if(named!=null && named.isEmpty()) named=null;
   if(named!=null && !this.resources.containsKey(named) && !this.machineStatus.serves(named)) throw OAuthServerValidationException.fromReason(INVALID_RESOURCE);
   return OAuthIntrospectionResult.fromSucceeded(this.introspection.introspect(request,this.repository,named,this.resources.keySet(),this.machineStatus,this.keys,d).response());
  },r->OAuthIntrospectionResult.fromRejection(r,rejection(OAuthServerRequest.Endpoint.INTROSPECTION,r,basic[0])));
 }
 /**
  * Validates local M5 signature/profile facts and uncached authoritative issuer status before releasing the
  * checked token and its sensitive issuer-local grant management handle. The handle is constructed from the
  * same access/grant snapshot only after the atomic status barrier commits; it is not a generic JWT claim.
  * This accepts only tokens of users. Use {@link #validateClientAccessTokenResult(BearerToken, String)} where machine
  * clients call.
  * @param token unverified bearer credential
  * @param resource exact configured application resource
  * @return restricted checked proof plus grant handle, or fixed rejection
  * @throws IllegalArgumentException if {@code resource} is not one of {@link Builder#resources(Map)}
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthIssuerAccessTokenResult validateAccessTokenResult(@NonNull BearerToken token,@NonNull String resource) {
  requireNonNull(token);OAuthServerConfiguration.resource(resource);
  if(!this.resources.containsKey(resource)) throw OAuthServerConfiguration.invalid();
  return execute(ACCESS_TOKEN_VALIDATION,d->{
   if(OidcTransactionAccess.get().bearerValue(token).length()>this.settings.maximumRequestBodyBytes) return OAuthIssuerAccessTokenResult.fromRejection(MALFORMED_REQUEST,null,null);
   StaticJwksSource snapshot=this.keys.recognitionKeys(d);
   com.revetsec.json.JsonObject claims;
   try{claims=this.status.recognizeForProof(OidcTransactionAccess.get().bearerValue(token),resource,snapshot,d);}
   catch(OAuthIssuerTokenStatus.RecognitionFailure rejected){return rejected.result();}
   if(this.machineStatus.selectsClient(resource,true,claims)) return OAuthIssuerAccessTokenResult.fromRejection(TOKEN_REVOKED,null,null);
   return validateUser(token,resource,claims,d);
  },r->OAuthIssuerAccessTokenResult.fromRejection(r,null,null));
 }
 /**
  * Validates an access token that a client got for itself, without a user, for example for SCIM provisioning. It checks the
  * signature and the claims, then the stored token, and then asks the client repository for the current registration. The
  * token is refused as soon as the repository no longer returns the client, its
  * {@linkplain OAuthServerClientRegistration.Builder#configurationVersion(String) configuration version} changes, or the
  * registration or this issuer no longer permits the resource or a scope of the token. Nothing is cached, so this takes
  * effect with the next call. A token of a user is refused.
  * <p>
  * Identify the caller, and its tenant, only by {@link OAuthIssuerClientAccessTokenResult.Succeeded#getClientId()}, and
  * check {@link OAuthIssuerClientAccessTokenResult.Succeeded#getScopes()} before you act.
  * @param token unverified bearer credential
  * @param resource exact resource from {@link Builder#clientCredentialsResources(Map)} that was called
  * @return the checked client, resource and scopes, or fixed rejection
  * @throws IllegalArgumentException if {@code resource} is not one of {@link Builder#clientCredentialsResources(Map)}
  * @throws OAuthServerException if the store, the client repository or the signing keys are unavailable; answer with HTTP 503
  * @since 1.2.0
  */
 @CheckReturnValue public @NonNull OAuthIssuerClientAccessTokenResult validateClientAccessTokenResult(@NonNull BearerToken token,@NonNull String resource) {
  requireNonNull(token);OAuthServerConfiguration.resource(resource);
  if(!this.clientCredentialsResources.containsKey(resource)) throw OAuthServerConfiguration.invalid();
  return execute(CLIENT_ACCESS_TOKEN_VALIDATION,d->{
   String compact=OidcTransactionAccess.get().bearerValue(token);
   if(compact.length()>this.settings.maximumRequestBodyBytes) return OAuthIssuerClientAccessTokenResult.fromRejection(MALFORMED_REQUEST,null);
   com.revetsec.json.JsonObject claims;
   try{claims=this.status.recognizeForProof(compact,resource,this.keys.recognitionKeys(d),d);}
   catch(OAuthIssuerTokenStatus.RecognitionFailure rejected){return OAuthIssuerClientAccessTokenResult.fromRejection(TOKEN_REVOKED,rejected.joseReason());}
   return this.machineStatus.validate(compact,claims,resource,this.keys,d,()->{},OAuthIssuerClientAccessTokenResult::fromSucceeded);
  },r->OAuthIssuerClientAccessTokenResult.fromRejection(r,null));
 }
 /**
  * Checks a bearer credential for a user or a client acting for itself. A shared audience routes equal subject
  * and client ID to the machine check. Each credential must pass the status check for its own kind. Require
  * the appropriate caller, tenant and scopes before acting. Reject any unexpected result.
  * @param token unverified bearer token
  * @param resource exact configured resource
  * @return checked user or client, or a fixed bearer rejection
  * @throws IllegalArgumentException if neither configured map names the resource
  * @throws OAuthServerException if a required authority is unavailable
  * @since 1.3.0
  */
 @CheckReturnValue public @NonNull OAuthIssuerCallerResult validateCallerResult(@NonNull BearerToken token,@NonNull String resource) {
  requireNonNull(token);
  OAuthServerConfiguration.resource(resource);
  boolean users=this.resources.containsKey(resource);
  if(!users&&!this.machineStatus.serves(resource)) throw OAuthServerConfiguration.invalid();
  return execute(CALLER_VALIDATION,d->{
   String compact=OidcTransactionAccess.get().bearerValue(token);
   if(compact.length()>this.settings.maximumRequestBodyBytes) return OAuthIssuerCallerResult.fromRejection(MALFORMED_REQUEST);
   com.revetsec.json.JsonObject claims;
   try{claims=this.status.recognizeForProof(compact,resource,this.keys.recognitionKeys(d),d);}
   catch(OAuthIssuerTokenStatus.RecognitionFailure rejected){return OAuthIssuerCallerResult.fromUserResult(rejected.result());}
   if(this.machineStatus.selectsClient(resource,users,claims)){
    return OAuthIssuerCallerResult.fromClientResult(this.machineStatus.validate(compact,claims,resource,this.keys,d,()->{},
      OAuthIssuerClientAccessTokenResult::fromSucceeded));
   }
   return OAuthIssuerCallerResult.fromUserResult(validateUser(token,resource,claims,d));
  },OAuthIssuerCallerResult::fromRejection);
 }

 /**
  * Verifies one DPoP presentation against current issuer state. Pass the exact method and trusted raw public
  * path including any gateway prefix, without query or fragment. Forward all field occurrences uncombined.
  * Do not retry a refusal as bearer. Enforce caller kind and scopes before acting.
  * @param resource exact configured resource with a public origin
  * @param method HTTP method
  * @param rawPath full public path beginning with a slash
  * @param authorizationFields all Authorization field values
  * @param dpopFields all DPoP field values
  * @return absence, a checked caller or a fixed DPoP rejection
  * @throws IllegalArgumentException if no proof route is configured for this resource
  * @throws OAuthServerException if verification is unavailable
  * @since 1.3.0
  */
 @CheckReturnValue public @NonNull OAuthIssuerCallerResult validateDpopCallerResult(@NonNull String resource,
   @NonNull String method,@NonNull String rawPath,@NonNull List<@NonNull String> authorizationFields,
   @NonNull List<@NonNull String> dpopFields) {
  requireNonNull(resource); requireNonNull(method); requireNonNull(rawPath); requireNonNull(authorizationFields); requireNonNull(dpopFields);
  OAuthIssuerDpopPolicy policy=this.dpopPolicy;
  if(policy==null)throw OAuthServerConfiguration.invalid();
  URI origin=policy.origins.get(resource);
  if(origin==null)throw OAuthServerConfiguration.invalid();
  return execute(CALLER_VALIDATION,d->{
   if(authorizationFields.isEmpty()&&dpopFields.isEmpty())return OAuthIssuerCallerResult.absent();
   if(authorizationFields.size()!=1||dpopFields.size()>1
     || !(OidcTransactionAccess.get().proofCredential(authorizationFields,this.settings.maximumRequestBodyBytes) instanceof BearerTokenResult.Present present))
    return OAuthIssuerCallerResult.proofRejection(MALFORMED_REQUEST);
   if(dpopFields.isEmpty())return OAuthIssuerCallerResult.proofRejection(INVALID_DPOP_PROOF);
   BearerToken token=present.getToken();
   String compact=OidcTransactionAccess.get().bearerValue(token);
   OAuthIssuerProof proof=new OAuthIssuerProof(policy,requireNonNull(dpopFields.get(0)),origin,rawPath,method,this.loopback,token);
   String key;
   try {key=proof.thumbprint();}
   catch(AccessTokenValidationException invalid){return OAuthIssuerCallerResult.proofRejection(INVALID_DPOP_PROOF);}
   var claims=this.status.recognize(compact,resource,this.keys.recognitionKeys(d),d);
   String expected=OAuthIssuerTokenStatus.binding(claims);
   if(expected==null||!OAuthAuthorizationRecord.equalDigest(expected,key))return OAuthIssuerCallerResult.proofRejection(TOKEN_REVOKED);
   if(this.machineStatus.selectsClient(resource,this.resources.containsKey(resource),claims)){
    return OAuthIssuerCallerResult.fromClientResult(this.machineStatus.validate(compact,claims,resource,this.keys,d,()->{},
     OAuthIssuerClientAccessTokenResult::fromSucceeded,proof));
   }
   return OAuthIssuerCallerResult.proofResult(OAuthIssuerCallerResult.fromUserResult(validateUser(token,resource,claims,d,proof)));
  },OAuthIssuerCallerResult::proofRejection);
 }

 private @NonNull OAuthIssuerAccessTokenResult validateUser(@NonNull BearerToken token,@NonNull String resource,
   com.revetsec.json.@NonNull JsonObject claims,@NonNull Deadline d){
  return validateUser(token,resource,claims,d,null);
 }
 private @NonNull OAuthIssuerAccessTokenResult validateUser(@NonNull BearerToken token,@NonNull String resource,
   com.revetsec.json.@NonNull JsonObject claims,@NonNull Deadline d,@Nullable OAuthIssuerProof presentation){
   return this.status.validateProof(claims,resource,d,session->{
    StaticJwksSource admittedKeys=this.keys.verificationKeys(d,session::authorityNow);
    Clock authorityClock=Clock.fixed(session.effectiveNow(),java.time.ZoneOffset.UTC);
    try {
     OAuthServerClientAdmission.remaining(d);
     JwtAccessTokenValidator validator=JwtAccessTokenValidator.withIssuer(this.issuer).jwksSource(admittedKeys).expectedAudiences(Set.of(resource))
      .allowedAlgorithms(Set.of(JwsAlgorithm.RS256)).clock(authorityClock).clockSkew(this.settings.clockSkew)
      .maximumTokenLength(Math.max(8192,this.settings.maximumRequestBodyBytes)).requestTimeout(Duration.ofSeconds(1)).totalDeadline(this.settings.totalDeadline).build();
     VerifiedAccessToken proof=presentation==null?OidcTransactionAccess.get().validateAccessToken(validator,token,d)
      :OidcTransactionAccess.get().validateIssuerProof(validator,token,presentation.thumbprint(),d);
     return OAuthIssuerTokenStatus.PreparedProof.fromSucceeded(proof);
    }catch(AccessTokenValidationException rejected){
     OAuthServerClientAdmission.remaining(d);
     return OAuthIssuerTokenStatus.PreparedProof.fromRejection(
      OAuthIssuerAccessTokenResult.fromRejection(TOKEN_REVOKED,rejected.getReason(),rejected.getJoseReason().orElse(null)));
    }
   },presentation);
 }
 /** Revokes a trusted grant reference monotonically.
  * @param grantValue trusted management identity
  * @since 1.0.0
  */
 public void revokeGrant(@NonNull String grantValue) { OAuthStoreFormat.nonce(grantValue);
  execute(GRANT_REVOCATION,d->{this.revocation.revokeGrant(grantValue,d);return Boolean.TRUE;},r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Advances an established subject fence; UNKNOWN requires reconciliation. This never ends a token that a client got for
  * itself, even if its client ID equals the subject.
  * @param subject trusted management identity
  * @since 1.0.0
  */
 public void revokeSubject(@NonNull String subject) { OAuthServerConfiguration.text(subject,this.settings.maximumSubjectLength);
  execute(SUBJECT_REVOCATION,d->{this.coordinator.revokeSubject(subject,d);return Boolean.TRUE;},r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Advances the established issuer fence; UNKNOWN requires reconciliation. This ends every grant and also every access token
  * that a client got for itself.
  * @since 1.0.0
  */
 public void revokeAllGrants() { 
  execute(ISSUER_REVOCATION,d->{this.coordinator.revokeAll(d);return Boolean.TRUE;},r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Explicitly registers a never-used subject; never use this to repair lost permanent fences.
  * @param subject trusted management identity
  * @since 1.0.0
  */
 public void establishNewSubject(@NonNull String subject) { OAuthServerConfiguration.text(subject,this.settings.maximumSubjectLength);
  execute(SUBJECT_REGISTRATION,d->{this.coordinator.establishNewSubject(subject,d);return Boolean.TRUE;},r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Explicitly initializes a namespace the operator knows has never been used or restored.
  * Existing state yields CONFLICT. UNKNOWN never means ready; reconcile before traffic or retry.
  * @return one authoritative initialization outcome
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthStoreCommitReceipt initializeFreshIssuer() {
  return execute(ISSUER_INITIALIZATION,this.coordinator::initializeFreshIssuerResult,r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Attempts one authenticated reseal CAS without changing grant authority or retention.
  * @param key privileged namespace-bound maintenance key
  * @return the factual store outcome: COMMITTED, CONFLICT for absence/race/expired row, UNKNOWN
  * requiring reconciliation, or another explicit refusal reported by the configured store
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthStoreCommitReceipt resealStoreEntry(@NonNull OAuthStoreKey key) {
  requireNonNull(key);
  return execute(STORE_RESEAL,d->this.coordinator.reseal(key,d),r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Prepares bounded public metadata for GET or HEAD.
  * @param httpMethod exact method
  * @return safe public response, including method rejection
  * @throws OAuthServerConfigurationException if the configured representation exceeds publication capacity
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthServerResponse metadataResponse(@NonNull String httpMethod) {
  requireNonNull(httpMethod);
  return execute(METADATA,d->this.metadata.metadata(httpMethod,d).response(),r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Prepares bounded public json web key set for GET or HEAD.
  * @param httpMethod exact method
  * @return safe public response, including method rejection
  * @throws OAuthServerConfigurationException if the configured representation exceeds publication capacity
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthServerResponse jwksResponse(@NonNull String httpMethod) {
  requireNonNull(httpMethod);
  return execute(JWKS,d->this.metadata.jwks(httpMethod,this.keys,d).response(),r->{throw OAuthServerValidationException.fromReason(r);});
 }
 /** Translates a caught infrastructure exception to a fixed, bounded local503 response.
  * @param failure restricted issuer failure
  * @return safe response with no redirect or reflected descriptions
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull OAuthServerResponse responseForFailure(@NonNull OAuthServerException failure) {
  return OAuthServerFailureBoundary.failure(failure,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes);
 }
 /** Checks configured signing keys and the established issuer fence on one shrinking caller budget.
  * Never initializes missing state or fetches arbitrary client metadata.
  * @since 1.0.0
  */
 public void warmUp() {
  try { Deadline d=Deadline.fromNow(this.settings.totalDeadline);
   for(int n=0;n<this.settings.maximumStoreCommitAttempts;n++){
    OAuthStoreCoordinator.Session session=this.coordinator.begin(d);this.keys.warmUp(d,session::authorityNow);
    if(session.barrier()==OAuthStoreCommitStatus.COMMITTED)return;
   }
   throw OAuthServerStoreException.fromReason(STORE_UNAVAILABLE,false);
  } catch(OAuthStoreFailure f) {throw OAuthServerFailureBoundary.store(f);}
  catch(OAuthServerAdmissionFailure f) {throw OAuthServerFailureBoundary.admission(f);}
 }
 /** Returns configured Issuer.
  * @return exact setting or optional absence
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull String getIssuer() {return this.issuer;}
 /** Returns configured AuthorizationEndpoint.
  * @return exact setting, or absence if users do not sign in through this issuer
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull Optional<@NonNull URI> getAuthorizationEndpoint() {return Optional.ofNullable(this.authorizationEndpoint);}
 /** Returns configured TokenEndpoint.
  * @return exact setting or optional absence
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull URI getTokenEndpoint() {return this.tokenEndpoint;}
 /** Returns configured JwksEndpoint.
  * @return exact setting or optional absence
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull URI getJwksEndpoint() {return this.jwksEndpoint;}
 /** Returns configured RevocationEndpoint.
  * @return exact setting or optional absence
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull Optional<@NonNull URI> getRevocationEndpoint() {return Optional.ofNullable(this.revocationEndpoint);}
 /** Returns configured IntrospectionEndpoint.
  * @return exact setting or optional absence
  * @since 1.0.0
  */
 @CheckReturnValue public @NonNull Optional<@NonNull URI> getIntrospectionEndpoint() {return Optional.ofNullable(this.introspectionEndpoint);}
 /** Returns a fixed description without configuration or credentials.
  * @return redacted description
  * @since 1.0.0
  */
 @Override public @NonNull String toString() {return "OAuthAuthorizationServer{<redacted>}";}
 /** The policy for every operation that acts for a signed-in user. */
 private @NonNull OAuthGrantPolicy browserPolicy() {
  OAuthGrantPolicy configured=this.policy;
  if(configured==null) throw new IllegalStateException("The endpoint is disabled.");
  return configured;
 }
 private OAuthServerClientSelection.@NonNull Selected selected(@NonNull String interaction,@NonNull String browser,@NonNull Deadline d) {
  return this.clients.authorization(this.ledger.clientId(interaction,browser,d),this.resources,d);
 }
 private @NonNull OAuthAuthorizationResult interaction(@NonNull String handle,@NonNull String browser,OAuthServerClientSelection.@NonNull Selected selected,@NonNull Deadline d) {
  OAuthAuthorizationRecord record=this.ledger.resume(handle,browser,selected,d);
  return OAuthAuthorizationResult.fromInteractionRequired(OAuthServerInteraction.fromRecord(handle,record,selected.client().getClientName().orElse(null),this.limits));
 }
 private static void binding(@NonNull String value) {
  try {OAuthAuthorizationRecord.credentialDigest(value);} catch(IllegalArgumentException f) {throw OAuthServerValidationException.fromReason(MALFORMED_REQUEST);}
 }
 private static void inputs(@NonNull String method,byte @NonNull [] body,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers) {
  requireNonNull(method);requireNonNull(body);requireNonNull(headers);
 }
 private @NonNull OAuthServerRequest parse(OAuthServerRequest.@NonNull Endpoint endpoint,@NonNull String method,@Nullable String query,
   byte @NonNull [] body,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers) {
  OAuthServerRequest request=OAuthServerRequest.parseForServer(endpoint,method,query,body,headers,this.limits);
  try {
   request.configureProof(this.dpopPolicy,this.tokenEndpoint,this.loopback);
   return request;
  } catch(RuntimeException | Error failure){request.close();throw failure;}
 }
 private @NonNull OAuthServerResponse rejection(OAuthServerRequest.@NonNull Endpoint endpoint,OAuthServerException.@NonNull Reason reason,boolean basic) {
  return OAuthServerFailureBoundary.rejection(endpoint,reason,basic,this.settings.maximumResponseBodyBytes,this.settings.maximumHeaderBytes);
 }
 private <T> @NonNull T execute(OAuthServerObserver.@NonNull Endpoint endpoint,@NonNull Function<@NonNull Deadline,@NonNull T> work,
   @NonNull Function<OAuthServerException.@NonNull Reason,@NonNull T> reject) {
  Deadline d=Deadline.fromNow(this.settings.totalDeadline);OAuthServerObservation observation=new OAuthServerObservation(this.observer,endpoint);
  T result;
  try (OAuthStoreCoordinator.Operation scope=this.coordinator.operation(d)) {
  try {result=work.apply(d);}
  catch(OAuthTransportException f) {rethrowEffect(scope,observation,false);OAuthServerException translated=OAuthServerStoreException.fromReason(STORE_UNAVAILABLE,true);observation.failed(translated);throw translated;}
  catch(OAuthStoreFailure f) {rethrowEffect(scope,observation,false);OAuthServerException translated=OAuthServerFailureBoundary.store(f);observation.failed(translated);throw translated;}
  catch(OAuthServerAdmissionFailure f) {
   OAuthServerException translated=OAuthServerFailureBoundary.admission(f);
   rethrowEffect(scope,observation,translated instanceof OAuthServerValidationException);
   if(translated instanceof OAuthServerValidationException) {
    OAuthServerAdmissionFailure.AssertionRejection assertion=f.assertion();
    if(assertion!=null) observation.assertionRejected(assertion);
    result=rejectionResult(reject,translated.getReason(),observation);
   }
   else {observation.failed(translated);throw translated;}
  }
  catch(OAuthServerValidationException rejected) {rethrowEffect(scope,observation,true);result=rejectionResult(reject,rejected.getReason(),observation);}
  catch(OAuthServerException f) {rethrowEffect(scope,observation,false);observation.failed(f);throw f;}
  catch(IllegalArgumentException f) {rethrowEffect(scope,observation,true);result=rejectionResult(reject,MALFORMED_REQUEST,observation);}
  try{scope.release();}catch(OAuthStoreFailure failure){OAuthServerException translated=OAuthServerFailureBoundary.store(failure);observation.failed(translated);throw translated;}
  OAuthServerException.Reason rejected=reason(result);Integer statusCode=statusCode(result);
  if(rejected==null) observation.succeeded(statusCode);else observation.rejected(rejected,statusCode);
  try{scope.release();}catch(OAuthStoreFailure failure){throw OAuthServerFailureBoundary.store(failure);}
  return result;
  }
 }
 /** Throwing rejection adapters are non-HTTP management paths; finish before their fixed exception escapes. */
 private static <T> @NonNull T rejectionResult(@NonNull Function<OAuthServerException.@NonNull Reason,@NonNull T> reject,
   OAuthServerException.@NonNull Reason reason,@NonNull OAuthServerObservation observation){
  try{return reject.apply(reason);}
  catch(OAuthServerValidationException rejected){observation.rejected(rejected.getReason(),null);throw rejected;}
 }
 private static void rethrowEffect(OAuthStoreCoordinator.@NonNull Operation scope,@NonNull OAuthServerObservation observation,boolean rejection){
  try{if(rejection)scope.rethrowRejectionEffect();else scope.rethrowEffect();}
  catch(OAuthStoreFailure failure){OAuthServerException translated=OAuthServerFailureBoundary.store(failure);observation.failed(translated);throw translated;}
 }
 private static OAuthServerException.@Nullable Reason reason(@NonNull Object result) {
  if(result instanceof OAuthAuthorizationResult.Rejected r) return r.getReason();
  if(result instanceof OAuthAuthorizationResult.Denied) return ACCESS_DENIED;
  if(result instanceof OAuthTokenResult.Rejected r) return r.getReason();
  if(result instanceof OAuthRevocationResult.Rejected r) return r.getReason();
  if(result instanceof OAuthIntrospectionResult.Rejected r) return r.getReason();
  if(result instanceof OAuthIssuerCallerResult.Rejected r) return r.getReason();
  if(result instanceof OAuthIssuerAccessTokenResult.Rejected r) return r.getReason();
  if(result instanceof OAuthIssuerClientAccessTokenResult.Rejected r) return r.getReason();
  if(result instanceof OAuthServerResponse r && r.getStatusCode()==405) return METHOD_NOT_ALLOWED;
  return null;
 }
 private static @Nullable Integer statusCode(@NonNull Object result) {
  if(result instanceof OAuthAuthorizationResult.InteractionRequired) return 200;
  if(result instanceof OAuthAuthorizationResult.Completed r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthAuthorizationResult.Denied r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthAuthorizationResult.Rejected r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthTokenResult.Succeeded r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthTokenResult.Rejected r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthRevocationResult.Succeeded r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthRevocationResult.Rejected r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthIntrospectionResult.Succeeded r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthIntrospectionResult.Rejected r) return r.getResponse().getStatusCode();
  if(result instanceof OAuthServerResponse r) return r.getStatusCode();
  return null;
 }
 private static <T> @NonNull T required(@Nullable T value) {
  if(value==null) throw new IllegalStateException("Required authorization-server configuration is absent.");return value;
 }
 private static @NonNull URI endpoint(@NonNull URI uri,boolean insecure) {
  OAuthServerConfiguration.text(uri.toString(),2048);
  boolean loopback="http".equalsIgnoreCase(uri.getScheme()) && ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()));
  if(uri.isOpaque() || uri.getHost()==null || uri.getRawUserInfo()!=null || uri.getRawQuery()!=null || uri.getRawFragment()!=null
    || uri.getPort()==0 || uri.getPort()>65535 || !("https".equalsIgnoreCase(uri.getScheme()) || (insecure && loopback))) throw OAuthServerConfiguration.invalid();
  return uri;
 }
 private static void checkRoute(@NonNull URI issuer,@NonNull URI route,boolean insecure,@NonNull Set<@NonNull String> routes) {
  endpoint(route,insecure);
  if(!issuer.getScheme().equalsIgnoreCase(route.getScheme()) || !issuer.getRawAuthority().equals(route.getRawAuthority())
    || !routes.add(route.toString())) throw OAuthServerConfiguration.invalid();
 }
 /**
  * Mutable, non-thread-safe issuer configuration. Keep the builder on one configuring thread; each
  * {@link #build()} snapshots its values so later setters do not change an already-built server.
  * Application collaborators remain retained references and must satisfy their thread-safety, budget
  * and lifetime contracts; the server does not copy or close them.
  * <p>
  * Required configuration has no inferred defaults: token and JWKS routes, client repository,
  * authoritative store, signing-key provider and state sealer. An issuer also needs at least one kind of client:
  * <ul>
  * <li>Applications in which users sign in need three settings, which belong together: the authorization route, the
  * grant policy and {@link #resources(Map)}.</li>
  * <li>Machine clients that get tokens for themselves need only {@link #clientCredentialsResources(Map)}.</li>
  * </ul>
  * An issuer for machine clients alone leaves the three settings out, and refresh tokens, client metadata documents, identity
  * assertions and the loopback redirect options off. If any one of these is set, users are meant to sign in, so build requires all three.
  * Null clears those required values. Revocation and introspection routes default absent; refresh
  * defaults off and requires a revocation route when enabled. Collection setters replace complete
  * values; {@link #resources(Map)} and {@link #clientCredentialsResources(Map)} snapshot the map and its scope sets
  * rather than merging them.
  * <p>
  * Numeric setters accept a nullable value and defer bounds to build. In addition to each documented
  * inclusive interval, code lifetime must not exceed interaction lifetime; with refresh enabled,
  * access lifetime must not exceed idle lifetime, which must not exceed absolute lifetime. Skew must
  * not exceed half the access lifetime, request timeout must not exceed total deadline, and the sealed
  * record cap must fit the sealer. Resource counts and scope limits are checked against the copied map.
  * <p>
  * Configuration and construction do not call the repository, store, signing-key provider, grant policy
  * or address resolver, sample the worker clock, perform network I/O/signing, or start owned threads.
  * The explicit construction-time observer exception is
  * {@link OAuthServerObserver#didEnableLocalhostAnyPortRedirects()} when that option is enabled.
  * Build neither initializes persistence nor opens serving/recovery admission. The application owns
  * trusted startup time, durable store qualification, keys, user authentication, consent, sessions/CSRF
  * and HTTP routing. Construction success does not qualify that deployment.
  * @since 1.0.0
  */
 @NotThreadSafe @CheckReturnValue
 public static final class Builder {
  private final @NonNull String issuer;
  private @Nullable URI authorizationEndpoint,tokenEndpoint,jwksEndpoint,revocationEndpoint,introspectionEndpoint;
  private @Nullable OAuthServerClientRepository clientRepository;
  private @Nullable OAuthAuthorizationServerStore store;
  private @Nullable OAuthIssuerKeyProvider signingKeys;
  private @Nullable StateSealer stateSealer;
  private @Nullable OAuthGrantPolicy grantPolicy;
  private @Nullable Map<@NonNull String,@NonNull Set<@NonNull String>> resources;
  private @NonNull Map<@NonNull String,@NonNull Set<@NonNull String>> clientCredentialsResources=Map.of();
  private @NonNull Set<@NonNull String> sharedResources=Set.of();
  private @Nullable OAuthIssuerDpopPolicy dpopPolicy;
  /** Enables ES256 proof admission. Serve the token operation only at the configured public token endpoint.
   * All nodes must share the replay domain. Keep proof validation available while bound credentials are live.
   * @param value policy or null to disable issuance and online proof admission
   * @return this builder
   * @since 1.3.0
   */
  @CheckReturnValue public @NonNull Builder dpopPolicy(@Nullable OAuthIssuerDpopPolicy value) {
   this.dpopPolicy=value;
   return this;
  }
  private @NonNull OAuthClientMetadataPolicy clientMetadataPolicy=OAuthClientMetadataPolicy.disabledInstance();
  private @NonNull Set<@NonNull JwsAlgorithm> clientAssertionAlgorithms=Set.of();
  private OAuthClientMetadataFetcher.@Nullable Transport clientMetadataTransport;
  private @NonNull OAuthIdentityAssertionPolicy identityAssertionPolicy=OAuthIdentityAssertionPolicy.disabledInstance();
  private OAuthIdentityIssuerKeys.@Nullable Transport identityIssuerTransport;
  private @NonNull Clock clock=Clock.systemUTC();
  private @NonNull OutboundUriPolicy outboundUriPolicy=OutboundUriPolicy.publicAddressesOnlyInstance();
  private @NonNull OAuthServerObserver observer=OAuthServerObserver.disabledInstance();
  private boolean refreshTokensEnabled,allowInsecureLoopback,allowNativeLoopbackRedirects,allowLocalhostRedirects,allowLocalhostAnyPortRedirects,acknowledgeUnpatchedRuntime;
  private final OAuthServerSettings.@NonNull Builder settings=OAuthServerSettings.builder();
  private Builder(@NonNull String issuer) {this.issuer=endpoint(URI.create(requireNonNull(issuer)),true).toString();}
  @CheckReturnValue @NonNull Builder clientMetadataTransport(OAuthClientMetadataFetcher.@NonNull Transport value) {
   this.clientMetadataTransport=requireNonNull(value);return this;
  }
  @CheckReturnValue @NonNull Builder identityIssuerTransport(OAuthIdentityIssuerKeys.@NonNull Transport value) {
   this.identityIssuerTransport=requireNonNull(value);return this;
  }
  /**
   * Sets the browser authorization route, which is required if users sign in; there is no default.
   * Null clears the route. An issuer for machine clients alone has none; see {@link Builder}.
   * The route must use the issuer's scheme and exact raw authority, be distinct from every other configured
   * route, and contain no user info, query or fragment. It is not inferred from the issuer or request headers.
   * These checks run at {@link #build()}; the application owns HTTP routing and TLS termination.
   * @param value the exact absolute endpoint URI, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder authorizationEndpoint(@Nullable URI value) {this.authorizationEndpoint=value;return this;}
  /**
   * Sets the required token route for every grant type; there is no default.
   * Null clears the required route, so the next build fails until it is supplied again.
   * The route must use the issuer's scheme and exact raw authority, be distinct from every other configured
   * route, and contain no user info, query or fragment. It is not inferred from the issuer or request headers.
   * These checks run at {@link #build()}; the application owns HTTP routing and TLS termination.
   * @param value the exact absolute endpoint URI, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder tokenEndpoint(@Nullable URI value) {this.tokenEndpoint=value;return this;}
  /**
   * Sets the required public verification-key publication route; there is no default.
   * Null clears the required route, so the next build fails until it is supplied again.
   * The route must use the issuer's scheme and exact raw authority, be distinct from every other configured
   * route, and contain no user info, query or fragment. It is not inferred from the issuer or request headers.
   * These checks run at {@link #build()}; the application owns HTTP routing and TLS termination.
   * @param value the exact absolute endpoint URI, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder jwksEndpoint(@Nullable URI value) {this.jwksEndpoint=value;return this;}
  /**
   * Sets the optional token-revocation route; the default and null mean absent.
   * A route is required when {@link #refreshTokensEnabled(Boolean)} is true. Without it, revocation is
   * not advertised and the public revocation operation is unavailable; null does not select another route.
   * The route must use the issuer's scheme and exact raw authority, be distinct from every other configured
   * route, and contain no user info, query or fragment. It is not inferred from the issuer or request headers.
   * These checks run at {@link #build()}; the application owns HTTP routing and TLS termination.
   * @param value the exact absolute revocation URI, or null for no route
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder revocationEndpoint(@Nullable URI value) {this.revocationEndpoint=value;return this;}
  /**
   * Sets the optional resource-only introspection route; the default and null mean absent.
   * Without it, introspection is not advertised and the public introspection operation is unavailable.
   * The route must use the issuer's scheme and exact raw authority, be distinct from every other configured
   * route, and contain no user info, query or fragment. It is not inferred from the issuer or request headers.
   * These checks run at {@link #build()}; the application owns HTTP routing and TLS termination.
   * @param value the exact absolute introspection URI, or null for no route
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder introspectionEndpoint(@Nullable URI value) {this.introspectionEndpoint=value;return this;}
  /**
   * Sets the required application-owned registered-client lookup; there is no default.
   * Null clears it and makes the next build fail. The reference is retained, not copied or called during
   * construction. It must be thread-safe and honor each operation's remaining cooperative budget.
   * Exact registrations are consulted before opt-in client-ID metadata; a backend failure must not be
   * reported as an unknown client. See {@link OAuthServerClientRepository}.
   * @param value the registered-client repository, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder clientRepository(@Nullable OAuthServerClientRepository value) {this.clientRepository=value;return this;}
  /**
   * Sets the required application-owned authoritative store; there is no default.
   * Null clears it and makes the next build fail. The reference is retained without reading, writing or
   * initializing a namespace during construction. The implementation must supply the coherent admitted
   * time, atomic exact predicates, durability, recovery admission and permanent/replay retention required
   * by {@link OAuthAuthorizationServerStore}; this setter supplies none of those deployment guarantees.
   * @param value the authoritative issuer store, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder store(@Nullable OAuthAuthorizationServerStore value) {this.store=value;return this;}
  /**
   * Sets the required application-owned signing-key snapshot provider; there is no default.
   * Null clears it and makes the next build fail. Construction retains the provider without invoking it,
   * looking up keys or signing. Operations require coherent lifecycle snapshots and the issuer's RS256
   * profile. The application owns private-key protection, publication, rollover and retirement; changing
   * the provider reference is not a key-migration or retention procedure. See {@link OAuthIssuerKeyProvider}.
   * @param value the signing-key provider, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder signingKeys(@Nullable OAuthIssuerKeyProvider value) {this.signingKeys=value;return this;}
  /**
   * Sets the required application-owned state sealer; there is no default.
   * Null clears it and makes the next build fail. The immutable sealer reference is retained. At build,
   * {@link #maximumStoreRecordBytes(Integer)} must not exceed its configured maximum sealed length.
   * Sealing keys, old-key retention and coordinated rotation across writers remain application-owned;
   * replacing the sealer does not migrate stored records or repair missing fences.
   * @param value the configured state sealer, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder stateSealer(@Nullable StateSealer value) {this.stateSealer=value;return this;}
  /**
   * Sets the application-owned continuing authorization policy, which is required if users sign in; there is no default.
   * Null clears it. An issuer for machine clients alone has none, and their requests never reach a policy; see
   * {@link Builder}. Construction retains the thread-safe callback without
   * invoking it. Approval, code exchange and refresh recheck current permissions under the remaining
   * cooperative budget. A decision can deny or narrow authority; it cannot replace application login,
   * session/CSRF protection or consent. See {@link OAuthGrantPolicy}.
   * @param value the continuing grant policy, or null to clear it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder grantPolicy(@Nullable OAuthGrantPolicy value) {this.grantPolicy=value;return this;}
  /**
   * Replaces the complete map of exact resource identifiers to allowed scope sets for tokens of users, which is required if
   * users sign in. For machine clients use {@link #clientCredentialsResources(Map)}; declare any overlap in {@link #sharedResources(Set)}.
   * There is no default; null clears the map. Non-null maps and their scope sets are validated
   * and defensively copied when set, rather than merged or retained. Resource identifiers are absolute,
   * fragment-free URI spellings compared exactly and never fetched, with one exception for clients: for an
   * http(s) resource whose path is empty or "/", such as {@code https://mcp.example.com}, a client may name either
   * spelling. Grants, access tokens and introspection always use the spelling configured here, and so must your
   * resource servers and client registrations. The map must not contain both. The map must be nonempty; an empty
   * scope set grants no authority. Carrier/aggregate ceilings are checked here; the selected
   * {@link #maximumResources(Integer)}, {@link #maximumScopesPerResource(Integer)} and
   * {@link #maximumScopeLength(Integer)} are checked at build. Per-client and grant policy can only narrow
   * this configuration.
   * @param value the complete resource/scope map, or null to clear it
   * @return this builder
   * @throws IllegalArgumentException if the non-null replacement violates resource/scope carrier limits or
   * contains an http(s) resource without a path both with and without the slash
   * @throws NullPointerException if a non-null map contains a null key, scope set or scope
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder resources(@Nullable Map<@NonNull String,@NonNull Set<@NonNull String>> value) {this.resources=value==null ? null : OAuthServerConfiguration.resources(value,1024);return this;}
  /**
   * Replaces the set of resources that accept both user and machine tokens. Each identifier must appear
   * with exactly this spelling in both scope maps. A shared resource counts once toward the resource limit.
   * On it a user's subject must differ from the client ID used to sign in. Before enabling sharing, stop
   * issuing ambiguous tokens and wait for old ones and cached decisions to expire, including clock skew.
   * Scope authorization and session keys to the checked kind of caller.
   * @param value complete set to snapshot, or null or empty to prohibit sharing
   * @return this builder
   * @since 1.3.0
   */
  @CheckReturnValue public @NonNull Builder sharedResources(@Nullable Set<@NonNull String> value) {
   this.sharedResources=value==null ? Set.of() : Set.copyOf(value);
   return this;
  }
  /**
   * Replaces the complete map of exact resource identifiers to allowed scope sets for machine clients. It turns on the grant
   * type {@code client_credentials}, with which a registered client gets an access token for itself, without a user. SCIM
   * provisioning services work this way. The default, null and an empty map turn the grant off.
   * <p>
   * A resource also in {@link #resources(Map)} requires an exact declaration in {@link #sharedResources(Set)}.
   * Keep user and machine permissions separate. Each resource needs at least one scope. Identifiers, limits and the
   * one tolerated difference in spelling are as for {@link #resources(Map)}, and {@link #maximumResources(Integer)} counts
   * the union of both maps. These scopes are not in the issuer metadata.
   * <p>
   * Do not move a resource identifier from one map to the other before every token for it has expired, clock skew included.
   * This issuer refuses the old tokens, but a service that verifies the JWT itself would take them for the other kind.
   * <p>
   * A client also needs {@link OAuthServerClientRegistration.Builder#clientCredentialsPermitted(Boolean)}. Protect the
   * resource with {@link OAuthAuthorizationServer#validateClientAccessTokenResult(BearerToken, String)}.
   * @param value the complete resource/scope map, or null to turn the grant off
   * @return this builder
   * @throws IllegalArgumentException if the replacement violates resource/scope carrier limits, names a resource without a
   * scope, or contains an http(s) resource without a path both with and without the slash
   * @throws NullPointerException if a non-null map contains a null key, scope set or scope
   * @since 1.2.0
   */
  @CheckReturnValue public @NonNull Builder clientCredentialsResources(@Nullable Map<@NonNull String,@NonNull Set<@NonNull String>> value) {
   Map<String,Set<String>> checked=value==null || value.isEmpty() ? Map.of() : OAuthServerConfiguration.resources(value,1024);
   if(checked.containsValue(Set.of())) throw OAuthServerConfiguration.invalid();
   this.clientCredentialsResources=checked;return this;
  }
  /**
   * Selects opt-in client-ID metadata document (CIMD) policy.
   * The default and null are {@link OAuthClientMetadataPolicy#disabledInstance()}; null disables CIMD,
   * not registered clients. An enabled immutable policy retains its application resolver and explicit
   * cache selection. Construction performs no resolution, cache access or HTTP fetch. Enabled CIMD
   * requires the runtime floor described by {@link #acknowledgeUnpatchedRuntime(Boolean)} and uses
   * {@link #outboundUriPolicy(OutboundUriPolicy)}. Cache reuse is not authoritative credential storage
   * or shared-deployment qualification. Exact registered clients still take precedence.
   * @param value the complete metadata policy, or null to disable CIMD
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder clientMetadataPolicy(@Nullable OAuthClientMetadataPolicy value) {this.clientMetadataPolicy=value==null ? OAuthClientMetadataPolicy.disabledInstance() : value;return this;}
  /**
   * Lets clients authenticate with their own key at the token and revocation endpoints (private_key_jwt), and selects the
   * signing algorithms that the issuer accepts and advertises for it. Default: empty, which accepts no client assertion. Null
   * restores the default.
   * <p>
   * The setting applies to registered clients with {@link OAuthServerClientAuthentication#fromJwksSource(com.revetsec.jose.JwksSource)}, and to
   * clients that a metadata document describes when {@link #clientMetadataPolicy(OAuthClientMetadataPolicy)} permits them. Such a
   * document must name private_key_jwt as its method or as one of its supported methods. If it also names a signing algorithm,
   * that must be one of these. The key is then required: the same client can no longer act as a public client here. Its
   * document must contain the keys, or name a key set with the same origin as the client ID. The server fetches the key set
   * only for a request that presents a live code or token of that client, or an unused identity assertion of a trusted identity
   * provider that names that client.
   * <p>
   * Turning this on can change which client ID a product sends, because the issuer metadata then offers a method that it did not
   * offer before. Check the documentation of the clients you support first. Turning it off again ends the sign-ins that a
   * metadata-document client started with its key.
   * <p>
   * An assertion must name the client as issuer and subject, name exactly this issuer as its only audience, expire at most one
   * hour from now, and be signed by one of the client's current keys. It works once: the proof of use is stored together with
   * the result. A client must therefore sign a new assertion for every request.
   * {@link OAuthServerObserver#didRejectAssertion(OAuthServerObserver.AssertionKind, OAuthServerObserver.AssertionRejectionReason)} reports why one
   * was refused. After you restore the store from a backup, keep both endpoints closed for one hour plus twice the clock
   * skew, because the restored store can have lost the newest proofs.
   * @param value the accepted algorithms, or null to accept no client assertion; HMAC and ML-DSA algorithms are not supported here
   * @return this builder
   * @throws NullPointerException if an element is null
   * @throws IllegalArgumentException if an algorithm is not supported for client assertions
   * @since 1.2.0
   */
  @CheckReturnValue public @NonNull Builder clientAssertionAlgorithms(@Nullable Set<@NonNull JwsAlgorithm> value) {
   this.clientAssertionAlgorithms=value==null ? Set.of() : OAuthClientAssertionVerifier.checkedAlgorithms(value);return this;
  }
  /**
   * Lets confidential clients exchange a customer's identity assertion for an access token, without a browser
   * (Identity Assertion JWT Authorization Grant, ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06). The default and
   * null are {@link OAuthIdentityAssertionPolicy#disabledInstance()}; the grant type is then refused as unsupported.
   * <p>
   * The grant issues tokens for the {@link #resources(Map) resources} that users reach through the browser, so that
   * configuration is required too. {@link #grantPolicy(OAuthGrantPolicy)} is not called for it: the policy's own
   * {@link OAuthIdentityAssertionAuthorizer} decides. If {@link #clientMetadataPolicy(OAuthClientMetadataPolicy)} is on as well,
   * {@link #clientAssertionAlgorithms(Set)} must not be empty, because a client with a metadata document can only prove itself
   * with its key. An address resolver in the policy makes this issuer fetch over the network, which requires the runtime
   * described by {@link #acknowledgeUnpatchedRuntime(Boolean)} and uses {@link #outboundUriPolicy(OutboundUriPolicy)}.
   * @param value the complete policy, or null to turn the grant off
   * @return this builder
   * @since 1.2.0
   */
  @CheckReturnValue public @NonNull Builder identityAssertionPolicy(@Nullable OAuthIdentityAssertionPolicy value) {this.identityAssertionPolicy=value==null ? OAuthIdentityAssertionPolicy.disabledInstance() : value;return this;}
  /**
   * Sets the worker wall clock; the default and null select {@link Clock#systemUTC()}.
   * The reference is retained without sampling it during construction. Operations use it for worker
   * health checks, provisional key-lifecycle preparation and optional metadata-cache freshness. Timed
   * authoritative state transitions use admitted store time and authenticated floors, not this clock as
   * a fallback. Changing this clock neither establishes trusted startup time nor resets durable floors.
   * @param value the application worker clock, or null to restore the system UTC clock
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder clock(@Nullable Clock value) {this.clock=value==null ? Clock.systemUTC() : value;return this;}
  /**
   * Selects the immutable outbound URI policy for opt-in CIMD address admission, and for the discovery documents and keys of the
   * identity providers that {@link #identityAssertionPolicy(OAuthIdentityAssertionPolicy)} trusts.
   * The default and null select {@link OutboundUriPolicy#publicAddressesOnlyInstance()}. This is a
   * restriction on approved metadata requests, not permission to fetch arbitrary client URLs. The pinned
   * transport still enforces its address, redirect and TLS/hostname rules. This setting does not change
   * issuer endpoint authority or any of the separate redirect/loopback options.
   * @param value the outbound metadata URI policy, or null to restore the public-address policy
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder outboundUriPolicy(@Nullable OutboundUriPolicy value) {this.outboundUriPolicy=value==null ? OutboundUriPolicy.publicAddressesOnlyInstance() : value;return this;}
  /**
   * Sets the application-owned synchronous issuer observer.
   * The default and null select {@link OAuthServerObserver#disabledInstance()}. The reference is retained;
   * hooks must be fast and thread-safe and follow the interface's failure-containment contract. Successful
   * construction with {@link #allowLocalhostAnyPortRedirects(Boolean)} enabled calls
   * {@link OAuthServerObserver#didEnableLocalhostAnyPortRedirects()}; construction otherwise performs no
   * issuer observer notification. This interface has no runtime-acknowledgment hook, and operation success
   * events are checkpoints rather than credential-delivery receipts.
   * @param value the issuer observer, or null to restore the disabled observer
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder observer(@Nullable OAuthServerObserver value) {this.observer=value==null ? OAuthServerObserver.disabledInstance() : value;return this;}
  /**
   * Enables server-side refresh-token issuance and rotation; the default is false.
   * False or null disables refresh. Enabling it requires a configured {@link #revocationEndpoint(URI)}
   * at build and per-client and current grant-policy refresh permission at operation time. It does not
   * override either permission or extend an existing family's pinned lifetime. With refresh enabled,
   * access lifetime must not exceed refresh idle lifetime, which must not exceed refresh absolute lifetime.
   * @param value true to enable refresh; false or null to disable it
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder refreshTokensEnabled(@Nullable Boolean value) {this.refreshTokensEnabled=Boolean.TRUE.equals(value);return this;}
  /**
   * Permits a numeric HTTP loopback issuer and its same-authority server routes for local development.
   * The default is false; false or null restores HTTPS-only issuer routes. The HTTP host must be exactly
   * {@code 127.0.0.1} or {@code [::1]}, not {@code localhost}. This option neither admits client redirects
   * nor enables the other loopback options, and it does not weaken CIMD transport or token validation.
   * @param value true to allow numeric HTTP loopback issuer routes; false or null to disable
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder allowInsecureLoopback(@Nullable Boolean value) {this.allowInsecureLoopback=Boolean.TRUE.equals(value);return this;}
  /**
   * Enables HTTP IP-loopback client redirects with the native port exception; the default is false.
   * False or null disables the exception. Literal {@code 127.0.0.1} or {@code [::1]} redirects may vary
   * the port while retaining the other checked components; code redemption must use the actual admitted
   * redirect. CIMD uses this explicit policy regardless of its {@code application_type} declaration.
   * It does not enable HTTP issuer routes or localhost redirects; see
   * {@link #allowInsecureLoopback(Boolean)}, {@link #allowLocalhostRedirects(Boolean)} and
   * {@link #allowLocalhostAnyPortRedirects(Boolean)}.
   * @param value true to enable the IP-loopback redirect port exception; false or null to disable
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder allowNativeLoopbackRedirects(@Nullable Boolean value) {this.allowNativeLoopbackRedirects=Boolean.TRUE.equals(value);return this;}
  /**
   * Enables exact HTTP localhost client redirects; the default is false.
   * False or null disables this profile. Every component, including the configured port spelling, stays
   * exact. This does not enable numeric-loopback redirects, an HTTP issuer, or port-less any-port matching;
   * the latter requires {@link #allowLocalhostAnyPortRedirects(Boolean)} separately.
   * @param value true to enable exact HTTP localhost redirects; false or null to disable
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder allowLocalhostRedirects(@Nullable Boolean value) {this.allowLocalhostRedirects=Boolean.TRUE.equals(value);return this;}
  /**
   * Enables any-port matching for port-less HTTP localhost client registrations; the default is false.
   * False or null disables it. The registered authority must be exactly {@code localhost}; scheme, host,
   * raw path and query stay exact. Fixed-port registrations still require
   * {@link #allowLocalhostRedirects(Boolean)} and remain exact. No other loopback option is implied.
   * Code redemption requires the actual admitted redirect. A successful build emits
   * {@link OAuthServerObserver#didEnableLocalhostAnyPortRedirects()}, and an authorization operation that
   * relies on this exception emits {@link OAuthServerObserver#didUseLocalhostAnyPortRedirects()} even if
   * a later check rejects it. Exact matches under the separate exact-localhost profile do not use it.
   * @param value true to enable port-less localhost any-port matching; false or null to disable
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder allowLocalhostAnyPortRedirects(@Nullable Boolean value) {this.allowLocalhostAnyPortRedirects=Boolean.TRUE.equals(value);return this;}
  /**
   * Acknowledges the runtime TLS risk when opt-in CIMD, or an identity assertion policy with an address resolver, requires network access; the default is false.
   * False or null restores refusal on runtimes below 17.0.3 on Java 17 or 18.0.1 on Java 18. The guard is
   * checked at build only when {@link #clientMetadataPolicy(OAuthClientMetadataPolicy)} enables CIMD or
   * {@link #identityAssertionPolicy(OAuthIdentityAssertionPolicy)} has an address resolver;
   * Java 19 and later pass this guard. The flag does not patch TLS or alter signature, claim, address or
   * peer-verification policy. The issuer observer has no acknowledgment event. Without either of them it has
   * no runtime-floor effect on issuer construction.
   * @param value true to accept the runtime risk; false or null to restore refusal
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder acknowledgeUnpatchedRuntime(@Nullable Boolean value) {this.acknowledgeUnpatchedRuntime=Boolean.TRUE.equals(value);return this;}
  /**
   * Sets the maximum lifetime of a browser-bound authorization interaction.
   * Default: 15 minutes; inclusive range: 1 minute through 1 hour. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Authorization-code lifetime must not exceed this lifetime.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder authorizationInteractionLifetime(@Nullable Duration value) {this.settings.authorizationInteractionLifetime(value);return this;}
  /**
   * Sets the lifetime of a one-use authorization code.
   * Default: 2 minutes; inclusive range: 30 seconds through 10 minutes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Must not exceed {@link #authorizationInteractionLifetime(Duration)}; a longer code policy does not revive an expired or consumed code.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder authorizationCodeLifetime(@Nullable Duration value) {this.settings.authorizationCodeLifetime(value);return this;}
  /**
   * Sets the maximum issued access-token lifetime.
   * Default: 5 minutes; inclusive range: 30 seconds through 15 minutes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * With refresh enabled, must not exceed refresh idle lifetime; clock skew must not exceed half this value. Each grant stores its maximum access lifetime at first redemption. Raising this value gives later access tokens of an existing grant that stored maximum; lowering it applies at the next refresh.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder accessTokenLifetime(@Nullable Duration value) {this.settings.accessTokenLifetime(value);return this;}
  /**
   * Sets the lifetime of an access token that a client gets for itself; see {@link #clientCredentialsResources(Map)}.
   * Default: 90 minutes; inclusive range: 5 minutes through 6 hours. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * It can be longer than {@link #accessTokenLifetime(Duration)}, because provisioning services expect tokens that last at
   * least an hour and because every use is checked online. A client that you cut off loses its tokens at once only where
   * they are checked with {@link OAuthAuthorizationServer#validateClientAccessTokenResult(BearerToken, String)} or
   * introspection.
   * Expiry is a whole second, so {@code expires_in} is usually one second less than this value. If a service requires a
   * minimum, for example one hour, set more than that.
   * A signing key must stay published until the last token it signed has expired, so a key needs a later retirement time when
   * you raise this value.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.2.0
   */
  @CheckReturnValue public @NonNull Builder clientAccessTokenLifetime(@Nullable Duration value) {this.settings.clientAccessTokenLifetime(value);return this;}
  /**
   * Sets the refresh-family idle lifetime used for initial issuance and rotation.
   * Default: 24 hours; inclusive range: 5 minutes through 7 days. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * When refresh is enabled, access lifetime must not exceed this value, which must not exceed refresh absolute lifetime. A change applies to existing grants at their next refresh: the replacement refresh token gets the current idle lifetime, but never outlives the grant's original absolute expiry. A refresh token that was already issued keeps its expiry.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder refreshTokenIdleLifetime(@Nullable Duration value) {this.settings.refreshTokenIdleLifetime(value);return this;}
  /**
   * Sets the refresh-family absolute lifetime at initial issuance.
   * Default: 7 days; inclusive range: 1 hour through 30 days. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * With refresh enabled, must be at least refresh idle lifetime. Rotation does not reset the original family absolute expiry, and later configuration does not extend it.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder refreshTokenAbsoluteLifetime(@Nullable Duration value) {this.settings.refreshTokenAbsoluteLifetime(value);return this;}
  /**
   * Sets how long a refresh token that was just replaced still works, so that a client whose response was lost, or which
   * refreshed twice at once, is not signed out.
   * Default: 30 seconds; inclusive range: zero, which turns the grace period off, through 60 seconds. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * <p>
   * Only the token that the family's current refresh token replaced qualifies, and only within this period after that
   * replacement, measured in whole seconds of store time. Presenting it issues a new access token and a new refresh token
   * and retires the current one, exactly as a normal refresh would, with the same client authentication, resource,
   * scope, expiry and grant-policy checks. Any other used token, or this one after the period, is a replay: the whole family
   * ends and the request gets {@code invalid_grant}, as with a period of zero.
   * <p>
   * A longer period gives a thief who copied the replaced token more time to use it without ending the family. A change
   * applies to the next refresh of every grant.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.2.0
   */
  @CheckReturnValue public @NonNull Builder refreshTokenGracePeriod(@Nullable Duration value) {this.settings.refreshTokenGracePeriod(value);return this;}
  /**
   * Sets issuer JWT-validation skew and its contribution to physical retention.
   * Default: 30 seconds; inclusive range: zero through 60 seconds. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Must not exceed half the access-token lifetime. This does not reserve durable clock time or advance entity floors; authoritative temporal predicates use admitted store time. Together with total deadline and public metadata cache age it is the retention margin, and each grant stores its horizon from that margin at first redemption. Raising any of the three keeps existing grants and their horizons. Shortly before the absolute expiry of such a grant, a refresh issues a shorter access token that still fits the stored horizon, and is refused with {@code invalid_grant} when fewer than 30 seconds would be left. An access token issued before this value was raised is never accepted beyond its own stored retention.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder clockSkew(@Nullable Duration value) {this.settings.clockSkew(value);return this;}
  /**
   * Sets the original monotonic budget for a public issuer operation.
   * Default: 10 seconds; inclusive range: 1 second through 60 seconds. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Preparation, callbacks, contention retries, store work and final admission share this budget; retries do not restart it. Request timeout must not exceed it. Synchronous application callbacks must cooperate because the library cannot forcibly preempt them. It also contributes to the retention margin; {@link #clockSkew(Duration)} describes what a change means for existing grants.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder totalDeadline(@Nullable Duration value) {this.settings.totalDeadline(value);return this;}
  /**
   * Sets the timeout of each outbound request: for client metadata documents and the keys of their clients, and for the discovery
   * documents and keys of identity providers. A key source that your application supplies has its own timeout.
   * Default: 5 seconds; inclusive range: 1 second through 30 seconds. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Must not exceed {@link #totalDeadline(Duration)}; the original remaining operation budget can shorten a request further. This does not set the host application HTTP-server timeout or preempt arbitrary application callbacks.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder requestTimeout(@Nullable Duration value) {this.settings.requestTimeout(value);return this;}
  /**
   * Sets the HTTP Cache-Control max-age for public issuer metadata and JWKS responses.
   * Default: 60 seconds; inclusive range: zero through 5 minutes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * The header uses whole seconds from {@link Duration#toSeconds()}, while the full configured duration governs new-key publication wait and contributes to grant/verification-key retention. {@link #clockSkew(Duration)} describes what a change of that margin means for existing grants.
   * @param value the setting in duration units, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder publicMetadataHttpCacheMaxAge(@Nullable Duration value) {this.settings.publicMetadataHttpCacheMaxAge(value);return this;}
  /**
   * Sets the maximum admitted materialized endpoint request-body size in bytes. The issuer also checks the signed token
   * against this limit before issuing it. Leave room for the client credentials on revocation and the resource on
   * introspection. An access token that cannot fit causes {@link OAuthServerException.Reason#CONFIGURATION_INVALID}
   * before the grant or token is committed.
   * Default: 16384 bytes; inclusive range: 1024 bytes through 65536 bytes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * This is a library admission bound, not permission for a transport adapter or host server to allocate an unbounded body before calling the issuer. Query, header, token and result bounds still apply separately.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumRequestBodyBytes(@Nullable Integer value) {this.settings.maximumRequestBodyBytes(value);return this;}
  /**
   * Sets the maximum raw query length in UTF-16 code units before form decoding.
   * Default: 16384 code units; inclusive range: 1024 code units through 65536 code units. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Encoded spelling consumes this budget separately from the decoded state/client/scope limits. The host must also bound acquisition of the original query.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumRawQueryLength(@Nullable Integer value) {this.settings.maximumRawQueryLength(value);return this;}
  /**
   * Sets the aggregate request-header and prepared response-header budget in bytes.
   * Default: 16384 bytes; inclusive range: 1024 bytes through 65536 bytes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Admitted request names, values and framing are charged together; separate header-name/occurrence caps and duplicate-security-header rules remain. This does not change the container or adapter read limits.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumHeaderBytes(@Nullable Integer value) {this.settings.maximumHeaderBytes(value);return this;}
  /**
   * Sets the maximum prepared issuer response-body size in bytes.
   * Default: 32768 bytes; inclusive range: 4096 bytes through 131072 bytes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Responses are bounded before credential-bearing output or the relevant transition is committed. Request/header/store budgets remain separate; a valid grant need not fit every smaller response policy.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumResponseBodyBytes(@Nullable Integer value) {this.settings.maximumResponseBodyBytes(value);return this;}
  /**
   * Sets the maximum ASCII sealed store-record size in bytes, not plaintext payload size.
   * Default: 3800 bytes; inclusive range: 1024 bytes through 16384 bytes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Must not exceed the configured {@link #stateSealer(StateSealer)} maximum sealed length. Envelope, authentication and encoding overhead reduce usable payload capacity. Raising another admission limit does not prove a resulting record fits; this setter neither enlarges the sealer nor migrates existing records.
   * The longest record is usually the grant, which holds the user ID, client ID, redirect URI, resource and approved scopes. A sign-in that would exceed the limit is refused.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumStoreRecordBytes(@Nullable Integer value) {this.settings.maximumStoreRecordBytes(value);return this;}
  /**
   * Sets the maximum attempts for bounded store-conflict retry loops.
   * Default: 3 attempts; inclusive range: 1 attempt through 8 attempts. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Attempts share the original total deadline; this is not a global cap on every store callback in a composite operation. Only a definite zero-effect conflict permits retry. Unknown mutation outcomes and confirmed commitments requiring reconciliation stop automatic retry.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumStoreCommitAttempts(@Nullable Integer value) {this.settings.maximumStoreCommitAttempts(value);return this;}
  /**
   * Sets the maximum resource entries accepted by configured issuer resource maps and client admission.
   * Default: 64 resources; inclusive range: 1 resource through 1024 resources. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * The two configured server maps are checked together at build; client maps are checked when selected. It is a count bound, not a collection of wildcard audiences or permission to fetch resource identifiers.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumResources(@Nullable Integer value) {this.settings.maximumResources(value);return this;}
  /**
   * Sets the maximum redirect registrations accepted from a selected client.
   * Default: 32 redirects; inclusive range: 1 redirect through 64 redirects. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Selection applies this bound without changing exact redirect validation or the separately opted-in loopback profiles. Build does not fetch clients to pre-validate their registrations.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumRedirectUris(@Nullable Integer value) {this.settings.maximumRedirectUris(value);return this;}
  /**
   * Sets the maximum scope count per resource in issuer configuration and client admission.
   * Default: 32 scopes; inclusive range: 1 scope through 128 scopes. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * The server resource map is checked at build and selected clients at admission. This does not grant a scope absent from the client/server intersection or current grant policy.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumScopesPerResource(@Nullable Integer value) {this.settings.maximumScopesPerResource(value);return this;}
  /**
   * Sets the maximum length of each ASCII scope token.
   * Default: 128 characters; inclusive range: 1 character through 128 characters. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * The scope grammar remains strict; changing a length bound does not admit whitespace, quotes or backslashes or widen granted scopes.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumScopeLength(@Nullable Integer value) {this.settings.maximumScopeLength(value);return this;}
  /**
   * Sets the maximum decoded authorization state length in UTF-16 code units.
   * Default: 1024 code units; inclusive range: 128 code units through 4096 code units. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Raw query/body and encoded redirect/response budgets still apply separately. State is reflected only after the request and registered redirect are admitted; it is not application session or CSRF authentication.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumStateLength(@Nullable Integer value) {this.settings.maximumStateLength(value);return this;}
  /**
   * Sets the maximum client-identifier length in UTF-16 code units at issuer ingress.
   * Default: 2048 code units; inclusive range: 256 code units through 4096 code units. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * Exact registered and CIMD identifiers remain subject to their profile and aggregate request limits. This bound does not normalize client identifiers or authorize metadata fetching.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumClientIdLength(@Nullable Integer value) {this.settings.maximumClientIdLength(value);return this;}
  /**
   * Sets the maximum application subject length in UTF-16 code units.
   * Default: 255 code units; inclusive range: 16 code units through 1024 code units. Null restores the default.
   * Bounds and combined constraints are checked by {@link #build()}, not by this setter.
   * The interval bounds this maximum setting, not a minimum accepted subject length. Subjects remain exact application identifiers, separately scoped by issuer; this does not create accounts or authorize a user.
   * @param value the setting in the units described above, or null to restore the default
   * @return this builder
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull Builder maximumSubjectLength(@Nullable Integer value) {this.settings.maximumSubjectLength(value);return this;}
  /** Inspects the current configuration shape without invoking application collaborators.
   * The immutable result contains only fixed codes and no configured values or exception text.
   * An empty result establishes construction validity, not deployment or key-provider readiness.
   * @return every detectable missing or incompatible setting in deterministic order
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull List<@NonNull ConfigurationDiagnostic> configurationDiagnostics() {
   return configurationDiagnostics(Runtime.version());
  }
  private @NonNull List<@NonNull ConfigurationDiagnostic> configurationDiagnostics(Runtime.@NonNull Version runtimeVersion) {
   List<ConfigurationDiagnostic> issues=new ArrayList<>();
   // Machine clients alone need no browser setting. Any one of these means that users sign in, which needs all three.
   boolean users=this.clientCredentialsResources.isEmpty()||this.authorizationEndpoint!=null||this.grantPolicy!=null||this.resources!=null
    ||this.refreshTokensEnabled||this.clientMetadataPolicy.getEnabled()||this.identityAssertionPolicy.getEnabled()||this.allowNativeLoopbackRedirects||this.allowLocalhostRedirects||this.allowLocalhostAnyPortRedirects;
   if(users&&this.authorizationEndpoint==null)issues.add(ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED);
   if(this.tokenEndpoint==null)issues.add(ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_REQUIRED);
   if(this.jwksEndpoint==null)issues.add(ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_REQUIRED);
   if(this.clientRepository==null)issues.add(ConfigurationDiagnostic.OAUTH_CLIENT_REPOSITORY_REQUIRED);
   if(this.store==null)issues.add(ConfigurationDiagnostic.OAUTH_STORE_REQUIRED);
   if(this.signingKeys==null)issues.add(ConfigurationDiagnostic.OAUTH_SIGNING_KEYS_REQUIRED);
   if(this.stateSealer==null)issues.add(ConfigurationDiagnostic.OAUTH_STATE_SEALER_REQUIRED);
   if(users&&this.grantPolicy==null)issues.add(ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED);
   if(users&&this.resources==null)issues.add(ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED);
   if(this.refreshTokensEnabled&&this.revocationEndpoint==null)
    issues.add(ConfigurationDiagnostic.OAUTH_REFRESH_REQUIRES_REVOCATION_ENDPOINT);

   Integer sealerMaximum=this.stateSealer==null?null:SealedStateAccess.get().getMaximumSealedLength(this.stateSealer);
   List<ConfigurationDiagnostic> settingsIssues=this.settings.configurationDiagnostics(this.refreshTokensEnabled,sealerMaximum);
   issues.addAll(settingsIssues);
   OAuthServerIngressLimits ingress=this.settings.resourceLimitsForDiagnostics();
   if(ingress!=null&&this.resources!=null){
    try{OAuthServerAuthorizationAdmission.checkedServerResources(this.resources,ingress);}
    catch(IllegalArgumentException invalid){issues.add(ConfigurationDiagnostic.OAUTH_RESOURCES_INVALID);}
   }
   Set<String> userResources=this.resources==null?Set.of():this.resources.keySet();
   Set<String> machines=this.clientCredentialsResources.keySet();
   if(this.dpopPolicy!=null&&this.tokenEndpoint!=null){
    try{this.dpopPolicy.check(this.tokenEndpoint,this.allowInsecureLoopback,userResources,machines);}
    catch(IllegalArgumentException invalid){issues.add(ConfigurationDiagnostic.OAUTH_DPOP_POLICY_INVALID);}
   }
   if(!userResources.containsAll(this.sharedResources)||!machines.containsAll(this.sharedResources))
    issues.add(ConfigurationDiagnostic.OAUTH_SHARED_RESOURCES_INVALID);
   if(!machines.isEmpty()){
    if(ingress!=null)try{
     OAuthServerAuthorizationAdmission.checkedServerResources(this.clientCredentialsResources,ingress);
     Set<String> all=new HashSet<>(userResources);
     all.addAll(machines);
     if(all.size()>ingress.resources)throw OAuthServerConfiguration.invalid();
    }catch(IllegalArgumentException invalid){issues.add(ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INVALID);}
    for(String machine:machines){
     String match=OAuthServerConfiguration.equalResource(machine,userResources);
     if(match!=null && !(machine.equals(match)&&this.sharedResources.contains(machine))){
      if(!this.sharedResources.contains(machine)&&!this.sharedResources.contains(match)){
       issues.add(ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INCOMPATIBLE);
       break;
      }
     }
    }
   }

   URI issuerUri=endpoint(URI.create(this.issuer),true);
   try{endpoint(issuerUri,this.allowInsecureLoopback);}
   catch(IllegalArgumentException invalid){issues.add(ConfigurationDiagnostic.OAUTH_ISSUER_SCHEME_INCOMPATIBLE);}
   Set<String> routes=new HashSet<>();
   routeDiagnostic(issuerUri,this.authorizationEndpoint,routes,ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_INVALID,issues);
   routeDiagnostic(issuerUri,this.tokenEndpoint,routes,ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID,issues);
   routeDiagnostic(issuerUri,this.jwksEndpoint,routes,ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_INVALID,issues);
   routeDiagnostic(issuerUri,this.revocationEndpoint,routes,ConfigurationDiagnostic.OAUTH_REVOCATION_ENDPOINT_INVALID,issues);
   routeDiagnostic(issuerUri,this.introspectionEndpoint,routes,ConfigurationDiagnostic.OAUTH_INTROSPECTION_ENDPOINT_INVALID,issues);
   if(this.clientMetadataPolicy.getEnabled())try{RuntimeFloor.require(runtimeVersion,this.acknowledgeUnpatchedRuntime);}
    catch(IllegalStateException invalid){issues.add(ConfigurationDiagnostic.OAUTH_CLIENT_METADATA_RUNTIME_INCOMPATIBLE);}
   if(this.identityAssertionPolicy.getAddressResolver().isPresent())try{RuntimeFloor.require(runtimeVersion,this.acknowledgeUnpatchedRuntime);}
    catch(IllegalStateException invalid){issues.add(ConfigurationDiagnostic.OAUTH_IDENTITY_ASSERTION_RUNTIME_INCOMPATIBLE);}
   // Otherwise every client with a metadata document would be refused for this grant, and nothing would say why.
   if(this.identityAssertionPolicy.getEnabled()&&this.clientMetadataPolicy.getEnabled()&&this.clientAssertionAlgorithms.isEmpty())
    issues.add(ConfigurationDiagnostic.OAUTH_IDENTITY_ASSERTION_REQUIRES_CLIENT_ASSERTIONS);
   return List.copyOf(issues);
  }
  private static void routeDiagnostic(@NonNull URI issuer,@Nullable URI route,@NonNull Set<@NonNull String> routes,
    @NonNull ConfigurationDiagnostic code,@NonNull List<@NonNull ConfigurationDiagnostic> issues){
   if(route==null)return;
   try{checkRoute(issuer,route,true,routes);}
   catch(IllegalArgumentException invalid){issues.add(code);}
  }
  /**
   * Validates the complete configuration and returns an issuer retaining the selected application collaborators.
   * Missing required values, refresh without revocation, unsafe/duplicate/cross-authority routes and invalid
   * numeric/combined limits fail construction. So does a runtime below the {@linkplain #acknowledgeUnpatchedRuntime(Boolean)
   * unacknowledged floor} if this issuer may fetch something, because client metadata documents are enabled or the identity
   * assertion policy has an address resolver. Identity assertions together with client metadata documents also
   * need {@link #clientAssertionAlgorithms(Set)}.
   * No client/store/key/policy/resolver callback, clock sampling, network I/O, signing or owned thread is
   * started. Enabling localhost any-port redirects does synchronously notify the configured observer as
   * described by {@link #observer(OAuthServerObserver)}; its documented failure rules apply.
   * This does not initialize an issuer namespace, verify deployment recovery/witness readiness or authorize
   * credential release. Later builder changes do not alter this server; retained application collaborators
   * continue to follow their own lifecycle contracts.
   * @return the configured server, without persistence initialization or serving admission
   * @throws IllegalStateException if required configuration is missing, refresh lacks revocation, or client metadata documents or the
   * address resolver of the identity assertion policy require a newer runtime that was not acknowledged
   * @throws IllegalArgumentException if endpoint, resource, numeric or combined configuration is invalid, or if identity assertions and
   * client metadata documents are enabled without client assertion algorithms
   * @since 1.0.0
   */
  @CheckReturnValue public @NonNull OAuthAuthorizationServer build() {return new OAuthAuthorizationServer(this);}
  /** Returns a fixed redacted description.
   * @return description
   * @since 1.0.0
   */
  @Override public @NonNull String toString() {return "OAuthAuthorizationServer.Builder{<redacted>}";}
 }
}
