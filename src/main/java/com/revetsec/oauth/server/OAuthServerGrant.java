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

import org.jspecify.annotations.NonNull;
import java.util.List;
import java.util.Set;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.PKCE_REQUIRED;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.UNSUPPORTED_GRANT_TYPE;

/**
 * The one table of what the token endpoint accepts. A request is checked in this order: whether the issuer offers the
 * grant, then the fields of that grant, then who the client is. A grant ignores the fields that it neither requires nor
 * forbids, as RFC 6749 section 3.2 says; {@code redirect_uri} and {@code scope} narrow a request where they mean something.
 */
enum OAuthServerGrant {
 /** Optional: {@code redirect_uri}, which must then name the one that the user approved. */
 AUTHORIZATION_CODE("authorization_code", List.of("code", "code_verifier", "resource"), Set.of("refresh_token", "assertion"), true),
 /** Optional: {@code scope}, which may narrow the new access token. */
 REFRESH_TOKEN("refresh_token", List.of("refresh_token", "resource"), Set.of("code", "assertion"), true),
 /**
  * A client asks for itself, without a user. Optional: {@code resource}, which can only repeat the one resource of the
  * registration, and {@code scope}. Provisioning services send neither or only a scope.
  */
 CLIENT_CREDENTIALS("client_credentials", List.of(), Set.of("code", "redirect_uri", "code_verifier", "refresh_token", "assertion"), false),
 /**
  * An identity provider's statement about a user, an ID-JAG, in {@code assertion} (RFC 7523 section 2.1). Optional:
  * {@code resource} and {@code scope}, because the statement can name both. No sign-in began here, so a redirect URI or a PKCE
  * verifier shows a mixed-up request.
  */
 IDENTITY_ASSERTION("urn:ietf:params:oauth:grant-type:jwt-bearer", List.of("assertion"), Set.of("code", "refresh_token", "redirect_uri", "code_verifier"), true);
 private final @NonNull String wireName;
 /** Both are unmodifiable: {@code List.of} and {@code Set.of}. */
 @SuppressWarnings("ImmutableEnumChecker") private final @NonNull List<@NonNull String> required;
 @SuppressWarnings("ImmutableEnumChecker") private final @NonNull Set<@NonNull String> forbidden;
 private final boolean metadataDocumentPermitted;
 OAuthServerGrant(@NonNull String wireName, @NonNull List<@NonNull String> required, @NonNull Set<@NonNull String> forbidden,
   boolean metadataDocumentPermitted) {
  this.wireName = wireName; this.required = required; this.forbidden = forbidden; this.metadataDocumentPermitted = metadataDocumentPermitted;
 }
 /** The value of {@code grant_type}, also used in the issuer metadata. */
 @NonNull String wireName() { return this.wireName; }
 /** Whether a client without a registration may use this grant, described by the document at its client ID. */
 boolean metadataDocumentPermitted() { return this.metadataDocumentPermitted; }
 /** The grant that this token request asks for, if the issuer offers it and the request has the right fields for it. */
 static @NonNull OAuthServerGrant requested(@NonNull OAuthServerRequest request, @NonNull Set<@NonNull OAuthServerGrant> offered) {
  String type = request.required("grant_type");
  for (OAuthServerGrant grant : values()) if (grant.wireName.equals(type) && offered.contains(grant)) {
   grant.requireFields(request); return grant;
  }
  throw OAuthServerClientAdmission.failure(UNSUPPORTED_GRANT_TYPE);
 }
 /** Checks the fields before any lookup. A credential of another grant makes the request ambiguous, so it is refused. */
 void requireFields(@NonNull OAuthServerRequest request) {
  if (request.endpoint() != OAuthServerRequest.Endpoint.TOKEN || !request.required("grant_type").equals(this.wireName)) throw OAuthServerRequest.invalid();
  for (String name : this.forbidden) { String value = request.value(name); if (value != null && !value.isEmpty()) throw OAuthServerRequest.invalid(); }
  for (String name : this.required) {
   String value = request.value(name);
   if (value == null || value.isEmpty()) throw name.equals("code_verifier") ? OAuthServerClientAdmission.failure(PKCE_REQUIRED) : OAuthServerRequest.invalid();
   if (name.equals("code_verifier")) requireVerifier(value);
  }
 }
 /** RFC 7636 section 4.1. */
 private static void requireVerifier(@NonNull String verifier) {
  if (verifier.length() < 43 || verifier.length() > 128) throw OAuthServerRequest.invalid();
  for (int i = 0; i < verifier.length(); i++) {
   char c = verifier.charAt(i);
   if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || "-._~".indexOf(c) >= 0)) throw OAuthServerRequest.invalid();
  }
 }
}
