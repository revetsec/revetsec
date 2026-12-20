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

import com.revetsec.ErrorCategory;
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.jose.CompactJwsParser;
import com.revetsec.internal.jose.JoseFailure;
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.internal.jose.JwtClaimsPolicy;
import com.revetsec.internal.jose.JwtClaimsReader;
import com.revetsec.internal.jose.JwtProcessor;
import com.revetsec.internal.jose.JwtValidationAccess;
import com.revetsec.internal.jose.RegisteredClaims;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtClaims;
import com.revetsec.jose.JwtValidator;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason;

/**
 * The identity assertions that this issuer accepts (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06): signed by an
 * identity provider that the application trusts, for this issuer alone, for the client that presents it, and for a short time.
 * <p>
 * Everything that the assertion alone can fail is checked first, so a request that cannot succeed causes no call and no fetch.
 * Those checks come before the question of trust, and every failure of trust or signature has the same answer. Only
 * the time and a trusted provider that does not answer can tell which identity providers are trusted.
 */
final class OAuthIdentityAssertionVerifier {
 private static final @NonNull Set<@NonNull String> TOKEN_TYPES = Set.of("oauth-id-jag+jwt");
 private static final @NonNull Set<@NonNull String> REQUIRED_CLAIMS = Set.of("sub", "client_id", "jti", "iat");
 /** What a trusted issuer may allow at most. Its own set is applied with its keys. */
 static final @NonNull Set<@NonNull JwsAlgorithm> POSSIBLE_ALGORITHMS = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.RS384, JwsAlgorithm.RS512,
  JwsAlgorithm.PS256, JwsAlgorithm.PS384, JwsAlgorithm.PS512, JwsAlgorithm.ES256, JwsAlgorithm.ES384, JwsAlgorithm.ES512, JwsAlgorithm.ED25519, JwsAlgorithm.EDDSA);
 private final @NonNull String issuer;
 private final @NonNull OAuthIdentityAssertionAuthorizer authorizer;
 private final @NonNull Duration maximumLifetime, skew;
 private final @NonNull Clock clock;
 private final @NonNull OAuthIdentityIssuerKeys keys;
 private final @NonNull JoseHeaderPolicy header;
 OAuthIdentityAssertionVerifier(@NonNull String issuer, @NonNull OAuthIdentityAssertionPolicy policy, @NonNull Duration skew, @NonNull Clock clock,
   @NonNull OAuthIdentityIssuerKeys keys) {
  this.issuer = requireNonNull(issuer); this.authorizer = policy.getAuthorizer().orElseThrow(); this.maximumLifetime = policy.getMaximumAssertionLifetime();
  this.skew = requireNonNull(skew); this.clock = requireNonNull(clock); this.keys = requireNonNull(keys);
  this.header = JoseHeaderPolicy.fromSettings(Limits.COMPACT_JWT_SIZE.getDefaultIntValue(), POSSIBLE_ALGORITHMS, TOKEN_TYPES, true);
 }
 /** A checked assertion. Only {@link #verify} creates it. */
 static final class Verified {
  private final @NonNull String connectionId;
  private final @NonNull JwtClaims claims;
  private final @NonNull Facts facts;
  private Verified(@NonNull String connectionId, @NonNull JwtClaims claims, @NonNull Facts facts) {
   this.connectionId = connectionId; this.claims = claims; this.facts = facts;
  }
  @NonNull OAuthOneUseAssertion oneUse() { return this.facts.oneUse(); }
  /** The resources that the assertion names, or null if it names none. */
  @Nullable Set<@NonNull String> resources() { return this.facts.resources(); }
  /** The {@code scope} claim as sent, or null. */
  @Nullable String scope() { return this.facts.scope(); }
  @NonNull OAuthIdentityAssertionContext context(@NonNull String clientId, @NonNull String resource, @NonNull Set<@NonNull String> scopes, @NonNull String grantValue) {
   return new OAuthIdentityAssertionContext(this.connectionId, this.claims, this.facts.tenant(), this.facts.audienceTenant(), clientId, resource, scopes, grantValue);
  }
  @Override public @NonNull String toString() { return "Verified{<redacted>}"; }
 }
 private record Facts(@NonNull String issuer, @Nullable String tenant, @Nullable String audienceTenant, @Nullable Set<@NonNull String> resources,
   @Nullable String scope, @NonNull OAuthOneUseAssertion oneUse) {
  @Override public @NonNull String toString() { return "Facts{<redacted>}"; }
 }
 /** @param clientId the client that presents the assertion; it need not be authenticated yet */
 @NonNull Verified verify(@NonNull String assertion, @NonNull String clientId, @NonNull Deadline deadline) {
  Facts facts = read(assertion, clientId);
  OAuthIdentityAssertionIssuer trusted = trusted(facts, deadline);
  JwksSource source = trusted.getJwksSource().orElseGet(() -> this.keys.keys(trusted.getIssuer()));
  JwtValidationAccess.Operations access = JwtValidationAccess.get();
  JwtValidator validator = access.buildWithoutRuntimeProbe(JwtValidator.withIssuer(trusted.getIssuer()).jwksSource(source)
   .expectedAudiences(Set.of(this.issuer)).requiredClaims(REQUIRED_CLAIMS).allowedTypes(TOKEN_TYPES).typeRequired(true)
   .allowedAlgorithms(trusted.getAllowedAlgorithms()).clockSkew(this.skew).clock(this.clock).maximumTokenLength(this.header.getMaximumTokenLength()));
  JwtClaims claims;
  try { claims = access.validate(validator, assertion, deadline::remainingNanos).getClaims(); }
  catch (JoseException failure) { OAuthServerClientAdmission.remaining(deadline); throw rejected(reason(failure.getReason())); }
  catch (JwksUnavailableException failure) {
   // Wrong data at the provider's address is a wrong key. An unreachable provider says nothing about the assertion.
   if (failure.getCategory() == ErrorCategory.MALFORMED_INPUT) throw rejected(AssertionRejectionReason.KEY_OR_SIGNATURE);
   throw OAuthServerTransportException.fromReason(OAuthServerException.Reason.IDENTITY_ISSUER_UNAVAILABLE, false);
  }
  OAuthServerClientAdmission.remaining(deadline);
  // Only now, because the answer would otherwise show that the provider is trusted.
  requireAudienceTenant(facts, trusted);
  return new Verified(trusted.getConnectionId(), claims, facts);
 }
 /** Asks the application once more whether it trusts the issuer of a checked assertion, and that it is still the same connection. */
 void requireStillTrusted(@NonNull Verified assertion, @NonNull Deadline deadline) {
  OAuthIdentityAssertionIssuer trusted = trusted(assertion.facts, deadline);
  if (!trusted.getConnectionId().equals(assertion.connectionId)) throw rejected(AssertionRejectionReason.ISSUER_NOT_TRUSTED);
  requireAudienceTenant(assertion.facts, trusted);
 }
 private static void requireAudienceTenant(@NonNull Facts facts, @NonNull OAuthIdentityAssertionIssuer trusted) {
  if (!Objects.equals(facts.audienceTenant(), trusted.getAudienceTenant().orElse(null))) throw rejected(AssertionRejectionReason.AUDIENCE);
 }
 private @NonNull OAuthIdentityAssertionIssuer trusted(@NonNull Facts facts, @NonNull Deadline deadline) {
  OAuthIdentityAssertionIssuerHint hint = new OAuthIdentityAssertionIssuerHint(facts.issuer(), facts.tenant(), facts.audienceTenant());
  OAuthIdentityAssertionIssuer trusted = OAuthServerClientAdmission.callback(deadline, remaining -> this.authorizer.findIssuer(hint, remaining))
   .orElseThrow(() -> rejected(AssertionRejectionReason.ISSUER_NOT_TRUSTED));
  // The application's lookup may compare loosely, for example without letter case. Another issuer's keys would then count here.
  // A shared issuer's other customers must learn nothing about this one, so both checks come before its keys are used.
  if (!facts.issuer().equals(trusted.getIssuer()) || !Objects.equals(facts.tenant(), trusted.getTenant().orElse(null))) throw rejected(AssertionRejectionReason.ISSUER_NOT_TRUSTED);
  return trusted;
 }
 private @NonNull Facts read(@NonNull String assertion, @NonNull String clientId) {
  try {
   JwtProcessor.prepare(assertion, this.header);
   RegisteredClaims claims = JwtClaimsReader.read(CompactJwsParser.parse(assertion, this.header.getMaximumTokenLength()).getPayload(), this.header.getJsonLimits());
   String from = claims.issuer(), id = claims.jwtId();
   if (from == null || from.isEmpty() || id == null || id.isEmpty() || "".equals(claims.subject())) throw rejected(AssertionRejectionReason.MALFORMED);
   // Trusted only as far as to select a connection: the signature is checked afterwards, against that connection's keys.
   Instant now = requireNonNull(this.clock.instant());
   JwtClaimsPolicy.fromSettings(from, Set.of(this.issuer), REQUIRED_CLAIMS, this.skew).check(claims, null, now);
   // Naming a second server would let that server use the assertion here.
   if (!claims.audiences().equals(List.of(this.issuer))) throw rejected(AssertionRejectionReason.AUDIENCE);
   if (!clientId.equals(text(claims, "client_id"))) throw rejected(AssertionRejectionReason.CLIENT_MISMATCH);
   Instant expires = requireNonNull(claims.expiresAt());
   if (expires.isAfter(requireNonNull(claims.issuedAt()).plus(this.maximumLifetime))) throw rejected(AssertionRejectionReason.TIME);
   // This issuer has no such permissions to grant, and leaving them out silently would give another token than the provider meant.
   if (claims.claims().getMembers().containsKey("authorization_details")) throw rejected(AssertionRejectionReason.MALFORMED);
   String tenant = text(claims, "tenant"), audienceTenant = text(claims, "aud_tenant"), scope = text(claims, "scope");
   if ("".equals(tenant) || "".equals(audienceTenant)) throw rejected(AssertionRejectionReason.MALFORMED);
   return new Facts(from, tenant, audienceTenant, resources(claims.claims().getMembers().get("resource")), scope,
    OAuthOneUseAssertion.fromIdentity(OAuthOneUseAssertion.Purpose.IDENTITY_ASSERTION, expires.plus(this.skew), OAuthOneUseAssertion.retainUntil(expires),
     bytes(from), bytes(tenant == null ? "" : tenant), bytes(id)));
  } catch (JoseFailure failure) { throw rejected(reason(failure.getReason())); }
 }
 private static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(StandardCharsets.UTF_8); }
 /** An optional text claim. Any other kind of value makes the assertion malformed, it never counts as absent. */
 private static @Nullable String text(@NonNull RegisteredClaims claims, @NonNull String name) {
  JsonValue value = claims.claims().getMembers().get(name);
  if (value == null) return null;
  if (value instanceof JsonString string) return string.getValue();
  throw rejected(AssertionRejectionReason.MALFORMED);
 }
 private static @Nullable Set<@NonNull String> resources(@Nullable JsonValue claim) {
  if (claim == null) return null;
  Set<String> named = new LinkedHashSet<>();
  for (JsonValue value : claim instanceof JsonArray array ? array.getElements() : List.of(claim)) {
   if (!(value instanceof JsonString string)) throw rejected(AssertionRejectionReason.MALFORMED);
   named.add(string.getValue());
  }
  if (named.isEmpty()) throw rejected(AssertionRejectionReason.MALFORMED);
  return named;
 }
 private static @NonNull AssertionRejectionReason reason(JoseException.@NonNull Reason reason) {
  return switch (reason) {
   case AUDIENCE_MISMATCH -> AssertionRejectionReason.AUDIENCE;
   case EXPIRED, NOT_YET_VALID, ISSUED_IN_FUTURE -> AssertionRejectionReason.TIME;
   case ALGORITHM_NOT_ALLOWED, UNKNOWN_KEY, AMBIGUOUS_KEY, KEY_ALGORITHM_MISMATCH, SIGNATURE_MALFORMED, SIGNATURE_MISMATCH, KEY_ISSUER_MISMATCH ->
    AssertionRejectionReason.KEY_OR_SIGNATURE;
   default -> AssertionRejectionReason.MALFORMED;
  };
 }
 private static @NonNull OAuthServerAdmissionFailure rejected(@NonNull AssertionRejectionReason reason) { return OAuthServerAdmissionFailure.identityAssertion(reason); }
 @Override public @NonNull String toString() { return "OAuthIdentityAssertionVerifier{<redacted>}"; }
}
