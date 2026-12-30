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

import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * What this issuer offers. The metadata is written from this object and the token endpoint checks against it, so the
 * issuer never advertises a grant that it refuses, or the other way round.
 */
final class OAuthIssuerCapabilities {
 private final @NonNull Set<@NonNull OAuthServerGrant> grants;
 private final boolean browserSignIn, clientMetadataDocuments;
 private static final @NonNull String IDENTITY_ASSERTION_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag";
 private final @NonNull Set<@NonNull JwsAlgorithm> clientAssertionAlgorithms;
 OAuthIssuerCapabilities(boolean browserSignIn, boolean refreshTokens, boolean clientMetadataDocuments, boolean clientCredentials) {
  this(browserSignIn, refreshTokens, clientMetadataDocuments, clientCredentials, false, Set.of());
 }
 OAuthIssuerCapabilities(boolean browserSignIn, boolean refreshTokens, boolean clientMetadataDocuments, boolean clientCredentials,
   boolean identityAssertions, @NonNull Set<@NonNull JwsAlgorithm> clientAssertionAlgorithms) {
  this(browserSignIn, refreshTokens, clientMetadataDocuments, clientCredentials, identityAssertions, clientAssertionAlgorithms, false);
 }
 private final boolean dpop;
 boolean dpop() { return this.dpop; }
 OAuthIssuerCapabilities(boolean browserSignIn, boolean refreshTokens, boolean clientMetadataDocuments, boolean clientCredentials,
   boolean identityAssertions, @NonNull Set<@NonNull JwsAlgorithm> clientAssertionAlgorithms, boolean dpop) {
  this.dpop = dpop;
  // A refresh token continues a sign-in, and only a client that signs users in can be described by a document. An identity
  // assertion is another way to act for the same users on the same resources.
  if (!browserSignIn && (refreshTokens || clientMetadataDocuments || identityAssertions)) throw OAuthServerConfiguration.invalid();
  EnumSet<OAuthServerGrant> offered = EnumSet.noneOf(OAuthServerGrant.class);
  if (browserSignIn) offered.add(OAuthServerGrant.AUTHORIZATION_CODE);
  if (refreshTokens) offered.add(OAuthServerGrant.REFRESH_TOKEN);
  if (clientCredentials) offered.add(OAuthServerGrant.CLIENT_CREDENTIALS);
  if (identityAssertions) offered.add(OAuthServerGrant.IDENTITY_ASSERTION);
  this.grants = Collections.unmodifiableSet(offered); this.browserSignIn = browserSignIn; this.clientMetadataDocuments = clientMetadataDocuments;
  this.clientAssertionAlgorithms = Set.copyOf(clientAssertionAlgorithms);
 }
 /** Whether users sign in through the authorization endpoint. */
 boolean browserSignIn() { return this.browserSignIn; }
 boolean clientMetadataDocuments() { return this.clientMetadataDocuments; }
 @NonNull Set<@NonNull OAuthServerGrant> grants() { return this.grants; }
 @NonNull List<@NonNull String> grantTypes() { return this.grants.stream().map(OAuthServerGrant::wireName).toList(); }
 /** The JWT bearer grant type alone does not say which assertions this issuer takes. Empty without that grant. */
 @NonNull List<@NonNull String> grantProfiles() { return this.grants.contains(OAuthServerGrant.IDENTITY_ASSERTION) ? List.of(IDENTITY_ASSERTION_PROFILE) : List.of(); }
 /** For the token and revocation endpoints, which share one authentication step. Only a client that signs users in can be public. */
 @NonNull List<@NonNull String> clientAuthenticationMethods() {
  List<String> methods = new ArrayList<>(List.of("client_secret_basic", "client_secret_post"));
  if (this.browserSignIn) methods.add(0, "none");
  if (!this.clientAssertionAlgorithms.isEmpty()) methods.add("private_key_jwt");
  return List.copyOf(methods);
 }
 /** For the same two endpoints. Empty unless clients may authenticate with a key. */
 @NonNull List<@NonNull String> clientAssertionAlgorithms() { return this.clientAssertionAlgorithms.stream().map(JwsAlgorithm::getWireValue).sorted().toList(); }
 /** Resource servers choose how they call, so they need no second way to send a secret. */
 @NonNull List<@NonNull String> introspectionAuthenticationMethods() { return List.of("client_secret_basic"); }
 @Override public @NonNull String toString() { return "OAuthIssuerCapabilities{<redacted>}"; }
}
