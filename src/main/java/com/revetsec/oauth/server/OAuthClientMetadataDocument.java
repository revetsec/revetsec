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

import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_CLIENT;

/** Bounded pure untrusted document admission, not a fetched-current or authorized-client proof. */
final class OAuthClientMetadataDocument {
 private static final @NonNull Set<@NonNull String> SECRET_MEMBERS = Set.of(
  "client_secret", "client_secret_expires_at", "d", "p", "q", "dp", "dq", "qi", "oth", "k");
 private static final @NonNull Set<@NonNull String> SECRET_METHODS = Set.of(
  "client_secret_basic", "client_secret_post", "client_secret_jwt");
 private static final @NonNull String KEY_METHOD = "private_key_jwt";
 /** The client's public keys: in the document itself, or at an address. The algorithm is the one that the document names, if any. */
 record Keys(@Nullable StaticJwksSource inline, @Nullable URI uri, @Nullable JwsAlgorithm algorithm, @NonNull String published) {}
 private final @NonNull String clientId, clientName, fingerprint;
 private final @NonNull List<@NonNull URI> redirectUris;
 private final boolean dpopRequired;
 boolean dpopRequired() { return this.dpopRequired; }
 private final boolean nativeApplication, refreshTokenPermitted, identityAssertionPermitted;
 private final @Nullable Keys keys;
 private OAuthClientMetadataDocument(@NonNull String clientId, @NonNull String name,
   @NonNull List<@NonNull URI> redirects, boolean nativeApplication, boolean refresh, boolean identityAssertion, boolean dpopRequired, @Nullable Keys keys) {
  this.dpopRequired = dpopRequired;
  this.clientId = clientId; this.clientName = name; this.redirectUris = List.copyOf(redirects);
  this.nativeApplication = nativeApplication; this.refreshTokenPermitted = refresh; this.identityAssertionPermitted = identityAssertion; this.keys = keys;
  // Canonical structured facts, never delimiter concatenation or display text.
  List<JsonValue> values = redirects.stream().map(URI::toString).sorted().map(JsonString::fromValue)
   .map(value -> (JsonValue) value).toList();
  JsonObject.Builder facts = JsonObject.builder().put("client_id", clientId)
   .put("auth", keys == null ? "none" : KEY_METHOD).put("native", nativeApplication).put("refresh", refresh)
   .put("redirects", JsonArray.fromElements(values));
  if (identityAssertion) facts.put("identityAssertion", true);
  if (keys != null) {
   JwsAlgorithm algorithm = keys.algorithm();
   facts.put("keys", keys.published()).put("alg", algorithm == null ? "" : algorithm.getWireValue());
  }
  if (dpopRequired) facts.put("dpop_bound_access_tokens", true);
  this.fingerprint = OAuthAuthorizationRecord.digest(facts.build().toJson());
 }
 static @NonNull OAuthClientMetadataDocument parse(@NonNull String clientId, byte @NonNull [] body,
   @NonNull OAuthClientMetadataPolicy policy, @NonNull OAuthServerIngressLimits limits,
   boolean allowNativeLoopback, boolean allowLocalhost) {
  return parse(clientId, body, policy, limits, allowNativeLoopback, allowLocalhost, false);
 }
 static @NonNull OAuthClientMetadataDocument parse(@NonNull String clientId, byte @NonNull [] body,
   @NonNull OAuthClientMetadataPolicy policy, @NonNull OAuthServerIngressLimits limits,
   boolean allowNativeLoopback, boolean allowLocalhost, boolean allowLocalhostAnyPort) {
  return parse(clientId, body, policy, limits, allowNativeLoopback, allowLocalhost, allowLocalhostAnyPort, Set.of());
 }
 /** @param algorithms the algorithms this issuer accepts for client assertions; empty if it accepts none */
 static @NonNull OAuthClientMetadataDocument parse(@NonNull String clientId, byte @NonNull [] body,
   @NonNull OAuthClientMetadataPolicy policy, @NonNull OAuthServerIngressLimits limits,
   boolean allowNativeLoopback, boolean allowLocalhost, boolean allowLocalhostAnyPort, @NonNull Set<@NonNull JwsAlgorithm> algorithms) {
  requireNonNull(body); requireNonNull(policy); requireNonNull(limits); requireNonNull(algorithms);
  try {
   OAuthClientMetadataUri.clientId(clientId, policy, limits.clientIdLength);
   JsonValue value = JsonCodec.parse(body, JsonLimits.protocolDocument(policy.getMaximumDocumentBytes()));
   if (!(value instanceof JsonObject json)) throw invalid();
   secrets(value);
   if (!clientId.equals(string(json, "client_id", null))) throw invalid();
   JwsAlgorithm algorithm = algorithm(json, algorithms);
   boolean declared = json.getMembers().containsKey("token_endpoint_auth_signing_alg");
   boolean authenticates = authentication(json, declared ? algorithm != null : !algorithms.isEmpty());
   String name = OAuthServerConfiguration.text(string(json, "client_name", null), OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
   String application = string(json, "application_type", "web");
   if (!application.equals("web") && !application.equals("native")) throw invalid();
   boolean nativeApplication = application.equals("native");
   List<String> grants = strings(json, "grant_types", List.of("authorization_code"));
   // Grants that this issuer does not know add no capability and do not enter the effective security fingerprint.
   if (!grants.contains("authorization_code")) throw invalid();
   if (!strings(json, "response_types", List.of("code")).equals(List.of("code"))) throw invalid();
   List<String> spellings = strings(json, "redirect_uris", null);
   if (spellings.isEmpty() || spellings.size() > limits.redirects) throw invalid();
   List<URI> redirects = new ArrayList<>();
   for (String spelling : spellings) {
    URI redirect = URI.create(spelling); String host = redirect.getHost();
    if ("http".equalsIgnoreCase(redirect.getScheme())) {
     boolean ip = "127.0.0.1".equals(host) || "[::1]".equals(host);
     // Loopback permission comes from the explicit server policy, independently of the declared application type.
     if (ip ? !allowNativeLoopback : !"localhost".equals(host)
       || !(allowLocalhost || (allowLocalhostAnyPort && "localhost".equals(redirect.getRawAuthority())))) throw invalid();
    }
    redirects.add(redirect);
   }
   redirects = OAuthServerConfiguration.redirects(redirects);
   // Known optional fields have exact types, but confer no scopes or software identity authority, and keys only below.
   if (json.getMembers().containsKey("jwks") && json.getMembers().containsKey("jwks_uri")) throw invalid();
   for (String field : List.of("client_uri", "logo_uri", "policy_uri", "tos_uri", "jwks_uri")) {
    if (json.getMembers().containsKey(field)) OAuthServerConfiguration.resource(string(json, field, null));
   }
   if (json.getMembers().containsKey("contacts")) for (String contact : strings(json, "contacts", null)) OAuthServerConfiguration.text(contact, 4096);
   if (json.getMembers().containsKey("scope")) {
    String scope = string(json, "scope", null);
    if (!scope.isEmpty()) for (String token : scope.split(" ", -1)) OAuthServerConfiguration.scope(token);
   }
   if (json.getMembers().containsKey("software_id")) OAuthServerConfiguration.text(string(json, "software_id", null), 4096);
   if (json.getMembers().containsKey("software_version")) OAuthServerConfiguration.text(string(json, "software_version", null), 4096);
   // No unverified software statement is treated as authentication.
   if (json.getMembers().containsKey("software_statement")) OAuthServerConfiguration.text(string(json, "software_statement", null), 4096);
   if (json.getMembers().containsKey("token_endpoint_auth_signing_alg"))
    OAuthServerConfiguration.text(string(json, "token_endpoint_auth_signing_alg", null), OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
   if (json.getMembers().containsKey("jwks")) publicKeys(json.getMembers().get("jwks"));
   var flag = json.getMembers().get("dpop_bound_access_tokens");
   if (flag != null && !(flag instanceof JsonBoolean)) throw invalid();
   return new OAuthClientMetadataDocument(clientId, name, redirects, nativeApplication, grants.contains(OAuthServerGrant.REFRESH_TOKEN.wireName()),
    grants.contains(OAuthServerGrant.IDENTITY_ASSERTION.wireName()),
    flag != null && ((JsonBoolean) flag).getValue(), authenticates ? keys(json, clientId, limits, algorithm) : null);
  } catch (JsonParseException | IllegalArgumentException failure) { throw invalid(); }
 }
 private static void secrets(@NonNull JsonValue value) {
  if (value instanceof JsonObject json) {
   for (var entry : json.getMembers().entrySet()) {
    if (SECRET_MEMBERS.contains(entry.getKey())) throw invalid();
    if (entry.getKey().equals("kty") && entry.getValue() instanceof JsonString text && text.getValue().equals("oct")) throw invalid();
    secrets(entry.getValue());
   }
  } else if (value instanceof JsonArray array) for (JsonValue item : array.getElements()) secrets(item);
 }
 private static void publicKeys(@Nullable JsonValue value) {
  if (!(value instanceof JsonObject object) || !(object.getMembers().get("keys") instanceof JsonArray keys)) throw invalid();
  for (JsonValue item : keys.getElements()) {
   if (!(item instanceof JsonObject key)) throw invalid();
   String type = string(key, "kty", null);
   if (type.equals("RSA")) { string(key, "n", null); string(key, "e", null); }
   else if (type.equals("EC")) { string(key, "crv", null); string(key, "x", null); string(key, "y", null); }
   else if (type.equals("OKP")) { string(key, "crv", null); string(key, "x", null); }
   else throw invalid();
  }
 }
 /** What a client with a key must publish. A document that could never authenticate its client is refused before any user sees it. */
 private static @NonNull Keys keys(@NonNull JsonObject json, @NonNull String clientId, @NonNull OAuthServerIngressLimits limits,
   @Nullable JwsAlgorithm algorithm) {
  JsonObject inline = json.getMembers().get("jwks") instanceof JsonObject object ? object : null;
  if (inline == null) {
   URI uri = OAuthClientMetadataUri.keySet(string(json, "jwks_uri", null), clientId, limits.clientIdLength);
   return new Keys(null, uri, algorithm, uri.toString());
  }
  String published = inline.toJson();
  if (!(Jwks.fromJsonResult(published) instanceof JwksParseResult.Succeeded parsed)) throw invalid();
  return new Keys(StaticJwksSource.fromJwks(parsed.getJwks()), null, algorithm, published);
 }
 /** The one algorithm that the document names, if it names one and this issuer accepts it. */
 private static @Nullable JwsAlgorithm algorithm(@NonNull JsonObject json, @NonNull Set<@NonNull JwsAlgorithm> algorithms) {
  String declared = string(json, "token_endpoint_auth_signing_alg", "");
  return algorithms.stream().filter(allowed -> allowed.getWireValue().equals(declared)).findFirst().orElse(null);
 }
 /**
  * Whether the client must authenticate with its key. If both the client and this issuer support that, it is required, at
  * sign-in and at the token endpoint alike. Otherwise anyone could act as this client by naming it. If they have no algorithm
  * in common, or the client names no such method, the client must support being public.
  */
 private static boolean authentication(@NonNull JsonObject json, boolean keysAccepted) {
  boolean plural = json.getMembers().containsKey("token_endpoint_auth_methods_supported");
  boolean singular = json.getMembers().containsKey("token_endpoint_auth_method");
  Set<String> methods = plural ? methods(json, "token_endpoint_auth_methods_supported") : Set.of();
  String selected = singular ? method(string(json, "token_endpoint_auth_method", null)) : null;
  if (methods.stream().anyMatch(SECRET_METHODS::contains) || (selected != null && SECRET_METHODS.contains(selected))) throw invalid();
  if (plural && selected != null && !methods.contains(selected)) throw invalid();
  if (keysAccepted && (methods.contains(KEY_METHOD) || KEY_METHOD.equals(selected))) return true;
  if (plural ? !methods.contains("none") : selected != null && !selected.equals("none")) throw invalid();
  return false;
 }
 private static @NonNull Set<@NonNull String> methods(@NonNull JsonObject json, @NonNull String name) {
  JsonValue value = json.getMembers().get(name);
  if (!(value instanceof JsonArray array) || array.getElements().isEmpty() || array.getElements().size() > 128) throw invalid();
  Set<String> result = new LinkedHashSet<>();
  for (JsonValue item : array.getElements()) {
   if (!(item instanceof JsonString text)) throw invalid();
   result.add(method(text.getValue()));
  }
  return Set.copyOf(result);
 }
 private static @NonNull String method(@NonNull String value) {
  return OAuthServerConfiguration.text(value, OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
 }
 private static @NonNull String string(@NonNull JsonObject json, @NonNull String name, @Nullable String fallback) {
  JsonValue value = json.getMembers().get(name);
  if (value == null && fallback != null) return fallback;
  if (!(value instanceof JsonString text)) throw invalid();
  return text.getValue();
 }
 private static @NonNull List<@NonNull String> strings(@NonNull JsonObject json, @NonNull String name,
   @Nullable List<@NonNull String> fallback) {
  JsonValue value = json.getMembers().get(name);
  if (value == null && fallback != null) return fallback;
  if (!(value instanceof JsonArray array)) throw invalid();
  List<String> result = new ArrayList<>();
  for (JsonValue item : array.getElements()) {
   if (!(item instanceof JsonString text) || result.contains(text.getValue())) throw invalid();
   result.add(text.getValue());
  }
  return List.copyOf(result);
 }
 @NonNull String clientId() { return this.clientId; }
 @NonNull String clientName() { return this.clientName; }
 @NonNull List<@NonNull URI> redirectUris() { return this.redirectUris; }
 @NonNull String fingerprint() { return this.fingerprint; }
 /** Everything the consent page shows and the issuer checks; other members have no effect here. */
 boolean sameAs(@NonNull OAuthClientMetadataDocument other) {
  return this.fingerprint.equals(other.fingerprint) && this.clientName.equals(other.clientName);
 }
 boolean nativeApplication() { return this.nativeApplication; }
 boolean refreshTokenPermitted() { return this.refreshTokenPermitted; }
 /** Whether the client says that it exchanges identity assertions. Only a client that authenticates with its key may. */
 boolean identityAssertionPermitted() { return this.identityAssertionPermitted && this.keys != null; }
 /** Absent for a public client. */
 @Nullable Keys keys() { return this.keys; }
 @Override public @NonNull String toString() { return "OAuthClientMetadataDocument{metadata=redacted}"; }
 private static @NonNull OAuthServerAdmissionFailure invalid() { return OAuthServerClientAdmission.failure(INVALID_CLIENT); }
}
