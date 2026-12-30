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
import com.revetsec.internal.crypto.ConstantTime;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Exact bounded consent and issuance schemas; authentication alone does not prove protocol authority. */
final class OAuthAuthorizationRecord {
 private static final @NonNull Set<@NonNull String> INTERACTION = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "browserHash", "clientHash", "clientId", "redirect", "resource", "scopes", "challenge", "state");
 private static final @NonNull Set<@NonNull String> CODE = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "subjectIncarnation", "subjectEpoch", "grantId", "challenge");
 private static final @NonNull Set<@NonNull String> GRANT = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "subjectIncarnation", "subjectEpoch", "origin", "originId", "redirect",
   "subject", "clientId", "clientHash", "resource", "scopes", "refresh");
 private static final @NonNull Set<@NonNull String> USED_CODE = Set.copyOf(fields(CODE, "horizon"));
 private static final @NonNull Set<@NonNull String> ISSUED_GRANT = Set.copyOf(fields(GRANT,
   "horizon", "maximumAccessSeconds", "maximumAccessNanos", "refreshId"));
 private static final @NonNull Set<@NonNull String> ACCESS = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "subjectIncarnation", "subjectEpoch", "grantId", "subject", "clientId",
   "resource", "scopes", "issued", "retain");
 private static final @NonNull Set<@NonNull String> REFRESH = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "subjectIncarnation", "subjectEpoch", "grantId", "horizon");
 /** A replaced refresh token names the token that replaced it and when, so a retry within the grace period can be recognized. */
 private static final @NonNull Set<@NonNull String> USED_REFRESH = Set.copyOf(fields(REFRESH, "successor", "used"));
 private static final @NonNull Set<@NonNull String> CONSUMED_ASSERTION = Set.of("schema", "id", "purpose", "expires", "retain");
 private static final @NonNull Set<@NonNull String> CLIENT_ACCESS = Set.of("schema", "id", "status", "expires",
   "issuerIncarnation", "issuerEpoch", "clientId", "clientHash", "resource", "scopes", "issued", "retain");
 /** How a grant began. Its originId is the digest of that one credential, so that the two always name each other. */
 enum Origin {
  /** The user approved it in the browser. The client collected it with a code at the stored redirect URI. */
  AUTHORIZATION_CODE("authorization_code"),
  /** The client exchanged an identity assertion. There was no browser step, so there is no redirect URI and never a refresh token. */
  IDENTITY_ASSERTION("identity_assertion");
  private final @NonNull String stored;
  Origin(@NonNull String stored) { this.stored = stored; }
  private static @NonNull Origin fromStored(@NonNull String stored) {
   for (Origin origin : values()) if (origin.stored.equals(stored)) return origin;
   throw OAuthStoreFormat.invalid();
  }
 }
 private static void whole(@NonNull Instant value) { OAuthStoreFormat.retention(OAuthStoreKey.Kind.CODE, value); }
 private static @NonNull Set<@NonNull String> fields(@NonNull Set<@NonNull String> original, @NonNull String @NonNull ... extra) {
  Set<String> result = new LinkedHashSet<>(original); result.addAll(List.of(extra)); return Set.copyOf(result);
 }
 private final OAuthStoreKey.@NonNull Kind kind;
 private final @NonNull JsonObject payload;
 private OAuthAuthorizationRecord(OAuthStoreKey.@NonNull Kind kind, @NonNull JsonObject payload) {
  this.kind = kind; this.payload = payload;
 }
 static @NonNull OAuthAuthorizationRecord interaction(@NonNull String id, @NonNull String browserHash,
   @NonNull String clientHash, @NonNull OAuthServerAuthorizationAdmission admission,
   @NonNull OAuthStoreFence issuer, @NonNull Instant expires, @NonNull OAuthServerIngressLimits limits) {
  JsonObject.Builder b = base(id, "PENDING", expires, issuer).put("browserHash", browserHash).put("clientHash", clientHash)
   .put("clientId", admission.client().getClientId()).put("redirect", admission.redirect()).put("resource", admission.resource())
   .put("scopes", array(admission.scopes())).put("challenge", admission.challenge());
  String state = admission.state(); b.put("state", state == null ? JsonNull.defaultInstance() : JsonString.fromValue(state));
  return decode(OAuthStoreKey.Kind.INTERACTION, id, b.build(), limits, 1024).boundTo(admission.codeJkt(), limits, 1024);
 }
 static @NonNull OAuthAuthorizationRecord code(@NonNull String id, @NonNull String grantId,
   @NonNull OAuthAuthorizationRecord interaction, @NonNull OAuthStoreFence issuer, @NonNull OAuthStoreFence subject,
   @NonNull Instant expires, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  JsonObject p = subject(base(id, "UNUSED", expires, issuer), subject).put("grantId", grantId)
   .put("challenge", interaction.text("challenge")).build();
  return decode(OAuthStoreKey.Kind.CODE, id, p, limits, subjectLimit).boundTo(interaction.binding(), limits, subjectLimit);
 }
 static @NonNull OAuthAuthorizationRecord grant(@NonNull String id, @NonNull String codeId,
   @NonNull OAuthAuthorizationRecord interaction, @NonNull String subjectValue, @NonNull Set<@NonNull String> scopes,
   boolean refresh, @NonNull OAuthStoreFence issuer, @NonNull OAuthStoreFence subject,
   @NonNull Instant expires, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  JsonObject p = subject(base(id, "PENDING", expires, issuer), subject).put("origin", Origin.AUTHORIZATION_CODE.stored).put("originId", codeId)
   .put("redirect", interaction.text("redirect")).put("subject", subjectValue)
   .put("clientId", interaction.text("clientId")).put("clientHash", interaction.text("clientHash"))
   .put("resource", interaction.text("resource")).put("scopes", array(scopes)).put("refresh", refresh).build();
  return decode(OAuthStoreKey.Kind.GRANT, id, p, limits, subjectLimit);
 }
 /** The waiting grant that full approval of this interaction leads to, as it looks for a user ID of one character. Only its size matters. */
 @NonNull OAuthAuthorizationRecord approvedGrant(@NonNull OAuthStoreFence issuer, boolean refresh, @NonNull OAuthServerIngressLimits limits) {
  String id = text("id"); return grant(id, id, this, "s", scopes(limits), refresh, issuer, OAuthStoreFence.initialSubject(id), expires(), limits, 255);
 }
 /**
  * The longest form that this new grant takes later: its code, if it waits for one, was exchanged for everything that the user
  * approved, and then it was revoked. Only its size matters.
  */
 @NonNull OAuthAuthorizationRecord longestForm(@NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  return longestForm(limits, subjectLimit, false);
 }
 @NonNull OAuthAuthorizationRecord longestForm(@NonNull OAuthServerIngressLimits limits, int subjectLimit, boolean mayBind) {
  if (text("status").equals("ACTIVE")) return terminated(limits, subjectLimit);
  // A fraction of a second is stored too, and one nanosecond below the limit has the most digits.
  Duration lifetime = Limits.AS_ACCESS_TOKEN_LIFETIME.getCapDuration().minusNanos(1);
  return activated(expires(), OAuthGrantRetention.retain(expires().plus(lifetime)), lifetime, scopes(limits), refresh() ? text("id") : null, limits, subjectLimit)
   .boundTo(mayBind && refresh() ? "A".repeat(43) : null, limits, subjectLimit)
   .terminated(limits, subjectLimit);
 }
 /** A grant that is active at once, because its client exchanged an identity assertion. It ends with its one access token. */
 static @NonNull OAuthAuthorizationRecord grantFromAssertion(@NonNull String id, @NonNull String assertionId,
   @NonNull String subjectValue, @NonNull String clientId, @NonNull String clientHash, @NonNull String resource,
   @NonNull Set<@NonNull String> scopes, @NonNull OAuthStoreFence issuer, @NonNull OAuthStoreFence subject,
   @NonNull Instant expires, @NonNull Instant horizon, @NonNull Duration pin, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  whole(horizon);
  JsonObject p = subject(base(id, "ACTIVE", expires, issuer), subject).put("origin", Origin.IDENTITY_ASSERTION.stored).put("originId", assertionId)
   .put("redirect", JsonNull.defaultInstance()).put("subject", subjectValue).put("clientId", clientId).put("clientHash", clientHash)
   .put("resource", resource).put("scopes", array(scopes)).put("refresh", false).put("horizon", horizon.getEpochSecond())
   .put("maximumAccessSeconds", pin.getSeconds()).put("maximumAccessNanos", (long) pin.getNano()).put("refreshId", JsonNull.defaultInstance()).build();
  return decode(OAuthStoreKey.Kind.GRANT, id, p, limits, subjectLimit);
 }
 /** Proof that an assertion has been used. It names nothing that the assertion said. */
 static @NonNull OAuthAuthorizationRecord consumedAssertion(@NonNull String id, OAuthOneUseAssertion.@NonNull Purpose purpose,
   @NonNull Instant expires, @NonNull Instant retain, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  whole(expires); whole(retain);
  return decode(OAuthStoreKey.Kind.CONSUMED_ASSERTION, id, JsonObject.builder().put("schema", 1L).put("id", id).put("purpose", purpose.stored())
   .put("expires", expires.getEpochSecond()).put("retain", retain.getEpochSecond()).build(), limits, subjectLimit);
 }
 /** An access token that a client got for itself. It has no user, so it names no subject and no grant. */
 static @NonNull OAuthAuthorizationRecord clientAccess(@NonNull String jti, @NonNull String clientId, @NonNull String clientHash,
   @NonNull String resource, @NonNull Set<@NonNull String> scopes, @NonNull OAuthStoreFence issuer, @NonNull Instant issued,
   @NonNull Instant expires, @NonNull Instant retain, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  whole(retain);
  return decode(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN, jti, base(jti, "ISSUED", expires, issuer).put("clientId", clientId)
   .put("clientHash", clientHash).put("resource", resource).put("scopes", array(scopes)).put("issued", issued.getEpochSecond())
   .put("retain", retain.getEpochSecond()).build(), limits, subjectLimit);
 }
 private static @NonNull String bindingField(OAuthStoreKey.@NonNull Kind kind) {
  return switch (kind) {
   case INTERACTION, CODE -> "codeJkt";
   case GRANT -> "refreshJkt";
   case ACCESS_TOKEN, CLIENT_ACCESS_TOKEN -> "accessJkt";
   default -> throw OAuthStoreFormat.invalid();
  };
 }
 @Nullable String binding() {
  return number("schema") == 1 ? null : text(bindingField(this.kind));
 }
 /** Initial issuance only. Updates and terminal copies always retain the existing schema and key. */
 @NonNull OAuthAuthorizationRecord boundTo(@Nullable String key, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (key == null) return this;
  if (binding() != null) throw OAuthStoreFormat.invalid();
  return updated(Map.of("schema", com.revetsec.json.JsonNumber.fromValue(2L),
   bindingField(this.kind), JsonString.fromValue(key)), limits, subjectLimit);
 }
 static @NonNull OAuthAuthorizationRecord decode(OAuthStoreKey.@NonNull Kind kind, @NonNull String identifier,
   @NonNull JsonObject payload, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  // Only the proof of a used assertion has no state: it exists or it does not.
  String status = kind == OAuthStoreKey.Kind.CONSUMED_ASSERTION ? "USED"
   : OAuthStoreFormat.stringMember(payload, "status").orElseThrow(OAuthStoreFormat::invalid);
  Set<String> fields = switch (kind) {
   case INTERACTION -> INTERACTION;
   case CODE -> status.equals("USED") ? USED_CODE : CODE;
   case GRANT -> status.equals("ACTIVE") || status.equals("REVOKED") ? ISSUED_GRANT : GRANT;
   case ACCESS_TOKEN -> ACCESS; case REFRESH_TOKEN -> status.equals("USED") ? USED_REFRESH : REFRESH;
   case CONSUMED_ASSERTION -> CONSUMED_ASSERTION; case CLIENT_ACCESS_TOKEN -> CLIENT_ACCESS;
   default -> throw OAuthStoreFormat.invalid(); };
  long schema = OAuthStoreFormat.longMember(payload, "schema").orElse(-1L);
  if (schema == 2L) {
   String key = bindingField(kind);
   fields = fields(fields, key);
   nonce(OAuthStoreFormat.stringMember(payload, key).orElseThrow(OAuthStoreFormat::invalid));
   if (kind == OAuthStoreKey.Kind.GRANT && !status.equals("ACTIVE") && !status.equals("REVOKED"))
    throw OAuthStoreFormat.invalid();
  } else if (schema != 1L) throw OAuthStoreFormat.invalid();
  if (!payload.getMembers().keySet().equals(fields)) throw OAuthStoreFormat.invalid();
  OAuthAuthorizationRecord r = new OAuthAuthorizationRecord(kind, payload);
  OAuthStoreFormat.nonce(identifier); nonce(r.text("id"));
  if (!identifier.equals(r.text("id"))) throw OAuthStoreFormat.invalid();
  Instant expires = r.expires(); OAuthStoreFormat.retention(kind, expires);
  if (kind == OAuthStoreKey.Kind.CONSUMED_ASSERTION) {
   OAuthOneUseAssertion.Purpose.requireStored(r.text("purpose"));
   if (!r.instant("retain").isAfter(expires)) throw OAuthStoreFormat.invalid();
   return r;
  }
  nonce(r.text("issuerIncarnation")); nonnegative(r.number("issuerEpoch"));
  if (kind == OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN) {
   if (!status.equals("ISSUED") && !status.equals("REVOKED")) throw OAuthStoreFormat.invalid();
   nonce(r.text("clientHash")); OAuthServerConfiguration.text(r.text("clientId"), limits.clientIdLength);
   resource(r.text("resource")); r.scopes(limits); r.issuedBefore(expires);
   if (Duration.between(r.instant("issued"), expires).compareTo(Limits.AS_CLIENT_ACCESS_TOKEN_LIFETIME.getCapDuration()) > 0)
    throw OAuthStoreFormat.invalid();
  } else if (kind == OAuthStoreKey.Kind.INTERACTION) {
   if (!status.equals("PENDING") && !status.equals("COMPLETED")) throw OAuthStoreFormat.invalid();
   nonce(r.text("browserHash")); nonce(r.text("clientHash"));
   OAuthServerConfiguration.text(r.text("clientId"), limits.clientIdLength);
   OAuthServerConfiguration.redirects(List.of(URI.create(r.text("redirect"))));
   resource(r.text("resource")); r.scopes(limits);
   if (!OAuthServerAuthorizationAdmission.challenge(r.text("challenge"))) throw OAuthStoreFormat.invalid();
   r.state(limits.stateLength);
  } else {
   nonce(r.text("subjectIncarnation")); nonnegative(r.number("subjectEpoch"));
   if (kind == OAuthStoreKey.Kind.CODE) {
    if (!status.equals("UNUSED") && !status.equals("USED") && !status.equals("CANCELLED")) throw OAuthStoreFormat.invalid();
    if (status.equals("USED")) r.horizon();
    nonce(r.text("grantId"));
    if (!OAuthServerAuthorizationAdmission.challenge(r.text("challenge"))) throw OAuthStoreFormat.invalid();
   } else if (kind == OAuthStoreKey.Kind.GRANT) {
    if (!status.equals("PENDING") && !status.equals("DENIED") && !status.equals("ACTIVE") && !status.equals("REVOKED")) throw OAuthStoreFormat.invalid();
    nonce(r.text("originId")); nonce(r.text("clientHash"));
    OAuthServerConfiguration.text(r.text("subject"), subjectLimit);
    OAuthServerConfiguration.text(r.text("clientId"), limits.clientIdLength);
    resource(r.text("resource")); r.scopes(limits); r.refresh();
    if (schema == 2L && !r.refresh()) throw OAuthStoreFormat.invalid();
    if (Origin.fromStored(r.text("origin")) == Origin.AUTHORIZATION_CODE) OAuthServerConfiguration.redirects(List.of(URI.create(r.text("redirect"))));
    else if (!(payload.find("redirect").orElseThrow(OAuthStoreFormat::invalid) instanceof JsonNull) || r.refresh()
      || status.equals("PENDING") || status.equals("DENIED")) throw OAuthStoreFormat.invalid();
    if (status.equals("ACTIVE") || status.equals("REVOKED")) {
     Instant h = r.horizon(); Duration pin = r.maximumAccessLifetime();
     try { if (h.isBefore(OAuthGrantRetention.retain(expires.plus(pin)))) throw OAuthStoreFormat.invalid(); }
     catch (DateTimeException | ArithmeticException failure) { throw OAuthStoreFormat.invalid(); }
     JsonValue refreshId = payload.find("refreshId").orElseThrow(OAuthStoreFormat::invalid);
     if (r.refresh()) { if (!(refreshId instanceof JsonString s)) throw OAuthStoreFormat.invalid(); nonce(s.getValue()); }
     else if (!(refreshId instanceof JsonNull)) throw OAuthStoreFormat.invalid();
    }
   } else if (kind == OAuthStoreKey.Kind.ACCESS_TOKEN) {
    if (!status.equals("ISSUED")) throw OAuthStoreFormat.invalid(); nonce(r.text("grantId"));
    OAuthServerConfiguration.text(r.text("subject"), subjectLimit);
    OAuthServerConfiguration.text(r.text("clientId"), limits.clientIdLength);
    resource(r.text("resource")); r.scopes(limits);
    r.issuedBefore(expires);
   } else {
    if (!status.equals("ACTIVE") && !status.equals("USED")) throw OAuthStoreFormat.invalid(); nonce(r.text("grantId")); r.horizon();
    if (status.equals("USED")) {
     nonce(r.text("successor"));
     // A token is replaced while it is valid, and never by itself.
     if (r.text("successor").equals(r.text("id")) || !r.instant("used").isBefore(expires)) throw OAuthStoreFormat.invalid();
    }
   }
  }
  return r;
 }
 private void issuedBefore(@NonNull Instant expires) {
  if (!instant("issued").isBefore(expires) || instant("retain").isBefore(expires)) throw OAuthStoreFormat.invalid();
 }
 /** Whether exactly this credential began the grant. A code and an assertion never stand for each other. */
 boolean beganWith(@NonNull Origin origin, @NonNull String originId) {
  return text("origin").equals(origin.stored) && text("originId").equals(originId);
 }
 @NonNull OAuthAuthorizationRecord consumed(@NonNull Instant horizon, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (this.kind != OAuthStoreKey.Kind.CODE || !text("status").equals("UNUSED")) throw OAuthStoreFormat.invalid();
  whole(horizon);
  return updated(Map.of("status", JsonString.fromValue("USED"), "horizon", com.revetsec.json.JsonNumber.fromValue(horizon.getEpochSecond())), limits, subjectLimit);
 }
 @NonNull OAuthAuthorizationRecord activated(@NonNull Instant expiry, @NonNull Instant horizon, @NonNull Duration pin,
   @NonNull Set<@NonNull String> scopes, @Nullable String refreshId, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (this.kind != OAuthStoreKey.Kind.GRANT || !text("status").equals("PENDING")) throw OAuthStoreFormat.invalid();
  whole(expiry); whole(horizon);
  return updated(Map.of("status", JsonString.fromValue("ACTIVE"), "expires", com.revetsec.json.JsonNumber.fromValue(expiry.getEpochSecond()),
   "horizon", com.revetsec.json.JsonNumber.fromValue(horizon.getEpochSecond()), "maximumAccessSeconds", com.revetsec.json.JsonNumber.fromValue(pin.getSeconds()),
   "maximumAccessNanos", com.revetsec.json.JsonNumber.fromValue((long) pin.getNano()), "scopes", array(scopes),
   "refresh", com.revetsec.json.JsonBoolean.fromValue(refreshId != null),
   "refreshId", refreshId == null ? JsonNull.defaultInstance() : JsonString.fromValue(refreshId)), limits, subjectLimit);
 }
 @NonNull OAuthAuthorizationRecord terminated(@NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  String status = text("status"); String next;
  if (this.kind == OAuthStoreKey.Kind.GRANT && status.equals("PENDING")) next = "DENIED";
  else if (this.kind == OAuthStoreKey.Kind.GRANT && (status.equals("ACTIVE") || status.equals("REVOKED"))) next = "REVOKED";
  else if (this.kind == OAuthStoreKey.Kind.CODE && status.equals("UNUSED")) next = "CANCELLED";
  else if (this.kind == OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN && status.equals("ISSUED")) next = "REVOKED";
  else throw OAuthStoreFormat.invalid();
  return updated(Map.of("status", JsonString.fromValue(next)), limits, subjectLimit);
 }
 /** Rotate only the head; original scopes, absolute expiry, lifetime pin and H remain immutable. */
 @NonNull OAuthAuthorizationRecord rotated(@NonNull String refreshId, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (this.kind != OAuthStoreKey.Kind.GRANT || !text("status").equals("ACTIVE") || !refresh()) throw OAuthStoreFormat.invalid();
  nonce(refreshId);
  if (text("refreshId").equals(refreshId)) throw OAuthStoreFormat.invalid();
  return updated(Map.of("refreshId", JsonString.fromValue(refreshId)), limits, subjectLimit);
 }
 /** Remembers the client as it authenticated for the latest credential, so that a weaker client cannot continue the grant. */
 @NonNull OAuthAuthorizationRecord issuedTo(@NonNull String clientHash, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (this.kind != OAuthStoreKey.Kind.GRANT || !text("status").equals("ACTIVE")) throw OAuthStoreFormat.invalid();
  return updated(Map.of("clientHash", JsonString.fromValue(clientHash)), limits, subjectLimit);
 }
 /** Retires this token in favor of {@code successor} at {@code used}, rounded down to whole seconds. */
 @NonNull OAuthAuthorizationRecord refreshUsed(@NonNull String successor, @NonNull Instant used,
   @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  if (this.kind != OAuthStoreKey.Kind.REFRESH_TOKEN || !text("status").equals("ACTIVE")) throw OAuthStoreFormat.invalid();
  return updated(Map.of("status", JsonString.fromValue("USED"), "successor", JsonString.fromValue(successor),
   "used", com.revetsec.json.JsonNumber.fromValue(used.getEpochSecond())), limits, subjectLimit);
 }
 /** When a retry of this replaced token stops being accepted, or null if its replacement is no longer the current token. */
 @Nullable Instant retryEnd(@NonNull OAuthAuthorizationRecord grant, @NonNull Duration gracePeriod) {
  if (this.kind != OAuthStoreKey.Kind.REFRESH_TOKEN || !text("status").equals("USED") || gracePeriod.isZero()
    || !grant.text("status").equals("ACTIVE") || !text("successor").equals(grant.text("refreshId"))) return null;
  return instant("used").plus(gracePeriod);
 }
 private @NonNull OAuthAuthorizationRecord updated(@NonNull Map<@NonNull String, @NonNull JsonValue> changes,
   @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  Map<String, JsonValue> values = new java.util.LinkedHashMap<>(this.payload.getMembers()); values.putAll(changes);
  return decode(this.kind, text("id"), JsonObject.fromMembers(values), limits, subjectLimit);
 }
 static @NonNull OAuthAuthorizationRecord access(@NonNull String jti, @NonNull OAuthAuthorizationRecord grant,
   @NonNull Instant issued, @NonNull Instant expiry, @NonNull Instant retain, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  return access(jti, grant, issued, expiry, retain, grant.scopes(limits), limits, subjectLimit);
 }
 static @NonNull OAuthAuthorizationRecord access(@NonNull String jti, @NonNull OAuthAuthorizationRecord grant,
   @NonNull Instant issued, @NonNull Instant expiry, @NonNull Instant retain, @NonNull Set<@NonNull String> scopes,
   @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  whole(expiry); whole(retain);
  if (scopes.isEmpty() || !grant.scopes(limits).containsAll(scopes)) throw OAuthStoreFormat.invalid();
  JsonObject p = issuance(grant, jti, "ISSUED", expiry).put("subject", grant.text("subject")).put("clientId", grant.text("clientId"))
   .put("resource", grant.text("resource")).put("scopes", array(scopes))
   .put("issued", issued.getEpochSecond()).put("retain", retain.getEpochSecond()).build();
  return decode(OAuthStoreKey.Kind.ACCESS_TOKEN, jti, p, limits, subjectLimit);
 }
 static @NonNull OAuthAuthorizationRecord refresh(@NonNull String id, @NonNull OAuthAuthorizationRecord grant,
   @NonNull Instant expiry, @NonNull OAuthServerIngressLimits limits, int subjectLimit) {
  whole(expiry);
  JsonObject p = issuance(grant, id, "ACTIVE", expiry).put("horizon", grant.horizon().getEpochSecond()).build();
  if (!grant.refresh() || !grant.text("refreshId").equals(id) || expiry.isAfter(grant.expires())) throw OAuthStoreFormat.invalid();
  return decode(OAuthStoreKey.Kind.REFRESH_TOKEN, id, p, limits, subjectLimit);
 }
 private static JsonObject.@NonNull Builder issuance(@NonNull OAuthAuthorizationRecord grant, @NonNull String id,
   @NonNull String status, @NonNull Instant expiry) {
  if (grant.kind != OAuthStoreKey.Kind.GRANT || !grant.text("status").equals("ACTIVE")) throw OAuthStoreFormat.invalid();
  return JsonObject.builder().put("schema", 1L).put("id", id).put("status", status).put("expires", expiry.getEpochSecond())
   .put("issuerIncarnation", grant.text("issuerIncarnation")).put("issuerEpoch", grant.number("issuerEpoch"))
   .put("subjectIncarnation", grant.text("subjectIncarnation")).put("subjectEpoch", grant.number("subjectEpoch")).put("grantId", grant.text("id"));
 }
 @NonNull Instant retention() {
  if (this.kind == OAuthStoreKey.Kind.ACCESS_TOKEN || this.kind == OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN
    || this.kind == OAuthStoreKey.Kind.CONSUMED_ASSERTION) return instant("retain");
  String status = text("status");
  return status.equals("USED") || status.equals("ACTIVE") || status.equals("REVOKED") ? horizon() : expires();
 }
 @NonNull Instant horizon() {
  Instant value = instant("horizon"); if (value.isBefore(expires())) throw OAuthStoreFormat.invalid(); return value;
 }
 @NonNull Duration maximumAccessLifetime() {
  long seconds = number("maximumAccessSeconds"), nanos = number("maximumAccessNanos");
  if (nanos < 0 || nanos > 999999999) throw OAuthStoreFormat.invalid();
  return OAuthGrantRetention.duration(Duration.ofSeconds(seconds, nanos), Duration.ofSeconds(30), Duration.ofMinutes(15));
 }
 private @NonNull Instant instant(@NonNull String name) {
  try { Instant value = Instant.ofEpochSecond(number(name)); OAuthStoreFormat.retention(this.kind, value); return value; }
  catch (DateTimeException failure) { throw OAuthStoreFormat.invalid(); }
 }
 boolean sameLineage(@NonNull OAuthAuthorizationRecord other) {
  return text("issuerIncarnation").equals(other.text("issuerIncarnation")) && number("issuerEpoch") == other.number("issuerEpoch")
   && text("subjectIncarnation").equals(other.text("subjectIncarnation")) && number("subjectEpoch") == other.number("subjectEpoch");
 }
 private static JsonObject.@NonNull Builder base(@NonNull String id, @NonNull String status,
   @NonNull Instant expires, @NonNull OAuthStoreFence issuer) {
  if (!expires.equals(expires.truncatedTo(java.time.temporal.ChronoUnit.SECONDS))) throw OAuthStoreFormat.invalid();
  return JsonObject.builder().put("schema", 1L).put("id", id).put("status", status).put("expires", expires.getEpochSecond())
   .put("issuerIncarnation", issuer.incarnation()).put("issuerEpoch", issuer.epoch());
 }
 private static JsonObject.@NonNull Builder subject(JsonObject.@NonNull Builder b, @NonNull OAuthStoreFence subject) {
  return b.put("subjectIncarnation", subject.incarnation()).put("subjectEpoch", subject.epoch());
 }
 @NonNull OAuthAuthorizationRecord completed() {
  if (this.kind != OAuthStoreKey.Kind.INTERACTION || !text("status").equals("PENDING")) throw OAuthStoreFormat.invalid();
  Map<String, JsonValue> changed = new java.util.LinkedHashMap<>(this.payload.getMembers());
  changed.put("status", JsonString.fromValue("COMPLETED"));
  return new OAuthAuthorizationRecord(this.kind, JsonObject.fromMembers(changed));
 }
 /** The {@code sub} of an access token: its user, or the client itself when there is no user (RFC 9068 section 2.2). */
 @NonNull String tokenSubject() { return text(this.kind == OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN ? "clientId" : "subject"); }
 @NonNull String text(@NonNull String name) { return OAuthStoreFormat.stringMember(this.payload, name).orElseThrow(OAuthStoreFormat::invalid); }
 long number(@NonNull String name) { return OAuthStoreFormat.longMember(this.payload, name).orElseThrow(OAuthStoreFormat::invalid); }
 @NonNull Instant expires() {
  try { return Instant.ofEpochSecond(number("expires")); }
  catch (DateTimeException failure) { throw OAuthStoreFormat.invalid(); }
 }
 @NonNull Set<@NonNull String> scopes(@NonNull OAuthServerIngressLimits limits) {
  JsonValue value = this.payload.find("scopes").orElseThrow(OAuthStoreFormat::invalid);
  if (!(value instanceof JsonArray a) || a.getElements().isEmpty() || a.getElements().size() > limits.scopes)
   throw OAuthStoreFormat.invalid();
  Set<String> result = new LinkedHashSet<>();
  for (JsonValue item : a.getElements()) {
   if (!(item instanceof JsonString string)) throw OAuthStoreFormat.invalid();
   String scope = string.getValue(); OAuthServerConfiguration.scope(scope);
   if (scope.length() > limits.scopeLength || !result.add(scope)) throw OAuthStoreFormat.invalid();
  }
  return Set.copyOf(result);
 }
 @Nullable String state(int maximum) {
  JsonValue value = this.payload.find("state").orElseThrow(OAuthStoreFormat::invalid);
  if (value instanceof JsonNull) return null;
  if (!(value instanceof JsonString string) || string.getValue().length() > maximum) throw OAuthStoreFormat.invalid();
  String state = string.getValue(); if (!state.isEmpty()) OAuthServerConfiguration.text(state, maximum); return state;
 }
 boolean refresh() { return OAuthStoreFormat.booleanMember(this.payload, "refresh").orElseThrow(OAuthStoreFormat::invalid); }
 boolean matchesIssuer(@NonNull OAuthStoreFence fence) { return matches("issuer", fence); }
 boolean matchesSubject(@NonNull OAuthStoreFence fence) { return matches("subject", fence); }
 private boolean matches(@NonNull String prefix, @NonNull OAuthStoreFence fence) {
  return text(prefix + "Incarnation").equals(fence.incarnation()) && number(prefix + "Epoch") == fence.epoch();
 }
 @NonNull String toPayload() { return this.payload.toJson(); }
 private static void nonce(@NonNull String value) { OAuthStoreFormat.nonce(value); }
 private static void nonnegative(long value) { if (value < 0) throw OAuthStoreFormat.invalid(); }
 private static void resource(@NonNull String value) { OAuthServerConfiguration.resources(Map.of(value, Set.of()), 1); }
 private static @NonNull JsonArray array(@NonNull Set<@NonNull String> scopes) {
  return JsonArray.fromElements(scopes.stream().sorted().map(JsonString::fromValue).toList());
 }
 /** Canonical credential/browser bindings are independent random 32-byte values, not passwords or state. */
 static @NonNull String credentialDigest(@NonNull String credential) { nonce(credential); return digest(credential); }
 static @NonNull String verifierDigest(@NonNull String verifier) {
  if (verifier.length() < 43 || verifier.length() > 128) throw OAuthStoreFormat.invalid();
  for (int n = 0; n < verifier.length(); n++) {
   char c = verifier.charAt(n);
   if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || "-._~".indexOf(c) >= 0)) throw OAuthStoreFormat.invalid();
  }
  return digest(verifier);
 }
 static boolean equalDigest(@NonNull String expected, @NonNull String supplied) {
  nonce(expected); nonce(supplied);
  byte[] left = expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII), right = supplied.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
  try { return ConstantTime.isEqual(left, right); } finally { Arrays.fill(left, (byte) 0); Arrays.fill(right, (byte) 0); }
 }
 static @NonNull String digest(@NonNull String value) {
  byte[] bytes;
  try { bytes = StrictUtf8.encode(value); } catch (EncodingException failure) { throw OAuthStoreFormat.invalid(); }
  byte[] digest = null;
  try { digest = MessageDigest.getInstance("SHA-256").digest(bytes); return Base64Url.encode(digest); }
  catch (NoSuchAlgorithmException failure) { throw new IllegalStateException("SHA-256 is unavailable."); }
  finally { Arrays.fill(bytes, (byte) 0); if (digest != null) Arrays.fill(digest, (byte) 0); }
 }
 @Override public @NonNull String toString() { return "OAuthAuthorizationRecord{<redacted>}"; }
}
