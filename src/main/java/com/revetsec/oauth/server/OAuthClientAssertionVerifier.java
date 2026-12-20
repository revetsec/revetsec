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
import com.revetsec.internal.jose.Algorithms;
import com.revetsec.internal.jose.CompactJws;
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
import com.revetsec.jose.JwtValidator;
import org.jspecify.annotations.NonNull;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INFRASTRUCTURE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason;

/**
 * The client assertions that this issuer accepts (RFC 7523 section 3, with the audience rule of RFC 10070): signed by the
 * client itself, for this issuer alone, for a short time and for one use.
 * <p>
 * The check has two steps. {@link #read} checks everything that needs no key, so that a request which cannot succeed never
 * causes a key lookup or a fetch. {@link #verify} then checks the signature, and the claims again. Between the two steps the
 * assertion is only what somebody sent: it may select a client to look up and a used-assertion record to read, nothing else.
 */
final class OAuthClientAssertionVerifier {
 private static final @NonNull String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
 // Libraries send no type or JWT; RFC 10070 recommends the specific one. Every other type names another kind of token.
 private static final @NonNull Set<@NonNull String> TOKEN_TYPES = Set.of("JWT", "client-authentication+jwt");
 private static final @NonNull Set<@NonNull String> REQUIRED_CLAIMS = Set.of("sub");
 private final @NonNull String issuer;
 private final @NonNull Set<@NonNull JwsAlgorithm> algorithms;
 private final @NonNull Duration skew;
 private final @NonNull Clock clock;
 private final @NonNull JoseHeaderPolicy header;
 OAuthClientAssertionVerifier(@NonNull String issuer, @NonNull Set<@NonNull JwsAlgorithm> algorithms, @NonNull Duration skew, @NonNull Clock clock) {
  this.issuer = requireNonNull(issuer); this.algorithms = checkedAlgorithms(algorithms); this.skew = requireNonNull(skew); this.clock = requireNonNull(clock);
  this.header = JoseHeaderPolicy.fromSettings(Limits.COMPACT_JWT_SIZE.getDefaultIntValue(), this.algorithms, TOKEN_TYPES, false);
 }
 /**
  * A copy of an application's choice. HMAC would need the client's secret in clear, and no registered signing algorithm name
  * for client authentication covers ML-DSA yet.
  */
 static @NonNull Set<@NonNull JwsAlgorithm> checkedAlgorithms(@NonNull Set<@NonNull JwsAlgorithm> value) {
  Set<JwsAlgorithm> copy = Set.copyOf(value);
  for (JwsAlgorithm algorithm : copy) {
   Algorithms.Family family = Algorithms.familyOf(algorithm);
   if (family == Algorithms.Family.HMAC || family == Algorithms.Family.ML_DSA) throw OAuthServerConfiguration.invalid();
  }
  return copy;
 }
 /** An assertion whose signature has not been checked. */
 static final class Unverified {
  private final @NonNull String clientId, compact;
  private final @NonNull OAuthOneUseAssertion oneUse;
  private Unverified(@NonNull String clientId, @NonNull String compact, @NonNull OAuthOneUseAssertion oneUse) {
   this.clientId = clientId; this.compact = compact; this.oneUse = oneUse;
  }
  /** The client that the assertion claims to come from. */
  @NonNull String clientId() { return this.clientId; }
  /** What a replay of the same signed content has in common, whatever its signature looks like. */
  @NonNull OAuthOneUseAssertion oneUse() { return this.oneUse; }
  @Override public @NonNull String toString() { return "Unverified{<redacted>}"; }
 }
 @NonNull Unverified read(OAuthServerRequest.@NonNull ClientAssertion presented, @NonNull OAuthServerRequest request) {
  if (!ASSERTION_TYPE.equals(presented.type())) throw rejected(AssertionRejectionReason.MALFORMED);
  try {
   JwtProcessor.prepare(presented.value(), this.header);
   CompactJws parsed = CompactJwsParser.parse(presented.value(), this.header.getMaximumTokenLength());
   RegisteredClaims claims = JwtClaimsReader.read(parsed.getPayload(), this.header.getJsonLimits());
   String clientId = claims.subject();
   if (clientId == null || clientId.isEmpty()) throw rejected(AssertionRejectionReason.MALFORMED);
   // The parameter is optional, because the assertion names the client (RFC 7521 section 4.2).
   String named = request.value("client_id");
   if (named != null && !named.equals(clientId)) throw rejected(AssertionRejectionReason.CLIENT_MISMATCH);
   Instant now = requireNonNull(this.clock.instant());
   JwtClaimsPolicy.fromSettings(clientId, Set.of(this.issuer), REQUIRED_CLAIMS, this.skew).check(claims, null, now);
   // Naming a second server would let that server use the assertion here.
   if (!claims.audiences().equals(List.of(this.issuer))) throw rejected(AssertionRejectionReason.AUDIENCE);
   Instant expires = requireNonNull(claims.expiresAt());
   Instant end = expires.plus(this.skew);
   if (end.isAfter(now.plus(Limits.AS_CLIENT_ASSERTION_LIFETIME.getCapDuration()).plus(this.skew).plus(this.skew)))
    throw rejected(AssertionRejectionReason.TIME);
   return new Unverified(clientId, presented.value(), OAuthOneUseAssertion.fromIdentity(OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION,
    end, OAuthOneUseAssertion.retainUntil(expires), clientId.getBytes(StandardCharsets.UTF_8), parsed.getSigningInput()));
  } catch (JoseFailure failure) { throw rejected(reason(failure.getReason())); }
 }
 /** Proves that the client signed the assertion. Remote keys can be fetched here. */
 void verify(@NonNull Unverified assertion, @NonNull OAuthServerClientAuthentication client, @NonNull Deadline deadline) {
  JwksSource keys = client.jwksSource();
  if (keys == null) throw rejected(AssertionRejectionReason.CLIENT_MISMATCH);
  JwsAlgorithm declared = client.assertionAlgorithm();
  JwtValidationAccess.Operations access = JwtValidationAccess.get();
  JwtValidator validator = access.buildWithoutRuntimeProbe(JwtValidator.withIssuer(assertion.clientId()).jwksSource(keys)
   .expectedAudiences(Set.of(this.issuer)).requiredClaims(REQUIRED_CLAIMS).allowedTypes(TOKEN_TYPES)
   .allowedAlgorithms(declared == null ? this.algorithms : Set.of(declared))
   .clockSkew(this.skew).clock(this.clock).maximumTokenLength(this.header.getMaximumTokenLength()));
  OAuthServerClientAdmission.remaining(deadline);
  try { access.validate(validator, assertion.compact, deadline::remainingNanos); }
  catch (JoseException failure) { OAuthServerClientAdmission.remaining(deadline); throw rejected(reason(failure.getReason())); }
  // The caller is neither authenticated nor refused. Wrong keys at the client's address must not look like a wrong assertion.
  catch (JwksUnavailableException failure) { throw OAuthServerClientAdmission.failure(INFRASTRUCTURE); }
  OAuthServerClientAdmission.remaining(deadline);
 }
 private static @NonNull AssertionRejectionReason reason(JoseException.@NonNull Reason reason) {
  return switch (reason) {
   case ISSUER_MISMATCH -> AssertionRejectionReason.CLIENT_MISMATCH;
   case AUDIENCE_MISMATCH -> AssertionRejectionReason.AUDIENCE;
   case EXPIRED, NOT_YET_VALID, ISSUED_IN_FUTURE -> AssertionRejectionReason.TIME;
   case ALGORITHM_NOT_ALLOWED, UNKNOWN_KEY, AMBIGUOUS_KEY, KEY_ALGORITHM_MISMATCH, SIGNATURE_MALFORMED, SIGNATURE_MISMATCH, KEY_ISSUER_MISMATCH ->
    AssertionRejectionReason.KEY_OR_SIGNATURE;
   default -> AssertionRejectionReason.MALFORMED;
  };
 }
 private static @NonNull OAuthServerAdmissionFailure rejected(@NonNull AssertionRejectionReason reason) { return OAuthServerAdmissionFailure.clientAssertion(reason); }
 @Override public @NonNull String toString() { return "OAuthClientAssertionVerifier{<redacted>}"; }
}
