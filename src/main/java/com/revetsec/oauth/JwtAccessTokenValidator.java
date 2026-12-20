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
package com.revetsec.oauth;

import static java.util.Objects.requireNonNull;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.Limits;
import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.http.*;
import com.revetsec.internal.jose.*;
import com.revetsec.jose.*;
import com.revetsec.json.*;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.*;
import java.util.*;
import java.util.concurrent.locks.ReentrantLock;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * RFC9068 JWT bearer-access-token validator for exact issuer and explicitly configured audiences.
 * Build performs no I/O. Header/signature-shape checks precede lazy discovery and JWKS; no incoming credential is retained in proof.
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@ThreadSafe
public final class JwtAccessTokenValidator implements AccessTokenValidator {

	/**
	 * Claims that ID tokens carry: OpenID Connect Core 1.0 sections 2, 3.3.2.11 and 5.1, the registered JWT claims,
	 * {@code sid} and {@code s_hash}, and {@code client_id}, which providers such as Cloud Foundry UAA also put in ID
	 * tokens. Requiring one of them cannot tell an access token from an ID token.
	 */
	private static final Set<@NonNull String> IDENTITY_TOKEN_CLAIMS = Set.of("iss", "sub", "aud", "exp", "iat", "nbf", "jti",
			"auth_time", "nonce", "acr", "amr", "azp", "at_hash", "c_hash", "s_hash", "sid", "client_id",
			"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile", "picture",
			"website", "email", "email_verified", "gender", "birthdate", "zoneinfo", "locale", "phone_number",
			"phone_number_verified", "address", "updated_at");

	private final Builder settings;

	private final JoseHeaderPolicy header;

	private final ReentrantLock stateLock = new ReentrantLock();

	@Nullable
	private State state;

	@Nullable
	private final ResourceServerMetadataCache<State> cache;

	private JwtAccessTokenValidator(@NonNull Builder settings) {
		this.settings = settings;
		this.header = JoseHeaderPolicy.fromSettings(settings.maximumTokenLength, settings.allowedAlgorithms, settings.compatibility == null ? Set.of("at+jwt") : Set.of("at+jwt", "JWT"), settings.compatibility == null);
		if (settings.jwksSource != null) {
			this.state = stateFor(null);
			this.cache = null;
		} else {
			this.cache = new ResourceServerMetadataCache<>(URI.create(settings.issuer), ResourceServerMetadata.Role.JWT, HttpExchange.fromHttpClient(settings.httpClient, settings.outboundUriPolicy, settings.allowInsecureLoopback), settings.outboundUriPolicy, settings.allowInsecureLoopback, settings.requestTimeout, settings.clock, settings.observer, settings.minimumTimeToLive, settings.defaultTimeToLive, settings.maximumTimeToLive, settings.discoveryCooldown, settings.discoveryMaximumStaleness, this::stateFor, System::nanoTime, this::publish);
		}
	}

	private @NonNull State stateFor(@Nullable ResourceServerMetadata metadata) {
		if (this.settings.jwksSource == null && !UriChecks.isPermitted(requireNonNull(metadata).endpoint(), this.settings.outboundUriPolicy, this.settings.allowInsecureLoopback))
			throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
		this.stateLock.lock();
		try {
			State previous = this.state;
			JwksSource source = this.settings.jwksSource;
			if (source == null && previous != null && previous.endpoint != null && previous.endpoint.toString().equals(requireNonNull(metadata).endpoint().toString()))
				source = previous.source;
			if (source == null)
				source = RemoteJwksSource.withUri(requireNonNull(metadata).endpoint()).httpClient(this.settings.httpClient).outboundUriPolicy(this.settings.outboundUriPolicy).clock(this.settings.clock).observer(this.settings.observer).allowInsecureLoopback(this.settings.allowInsecureLoopback).acknowledgeUnpatchedRuntime(this.settings.acknowledgeUnpatchedRuntime).requestTimeout(this.settings.requestTimeout).build();
			Set<String> required = new HashSet<>(this.settings.requiredClaims);
			required.addAll(Set.of("exp", "iat", "sub"));
			if (this.settings.compatibility == null)
				required.addAll(Set.of("client_id", "jti"));
			// The public build checked the allowed ML-DSA algorithms; a provider removed since then fails closed at
			// verification.
			JwtValidator validator = JwtValidationAccess.get().buildWithoutRuntimeProbe(JwtValidator.withIssuer(this.settings.issuer).jwksSource(source).expectedAudiences(this.settings.expectedAudiences).allowedAlgorithms(this.settings.allowedAlgorithms).allowedTypes(this.header.getAllowedTypes()).typeRequired(this.header.isTypeRequired()).requiredClaims(required).clockSkew(this.settings.clockSkew).clock(this.settings.clock).maximumTokenLength(this.settings.maximumTokenLength).observer(this.settings.observer));
			return new State(metadata == null ? null : metadata.endpoint(), source, validator);
		} finally {
			this.stateLock.unlock();
		}
	}

	private void publish(@NonNull State ready) {
		this.stateLock.lock();
		try {
			this.state = ready;
		} finally {
			this.stateLock.unlock();
		}
	}

	private @NonNull State state(@NonNull Deadline deadline) {
		if (this.cache != null)
			return this.cache.get(deadline);
		this.stateLock.lock();
		try {
			return requireNonNull(this.state);
		} finally {
			this.stateLock.unlock();
		}
	}

	private record State(@Nullable URI endpoint, @NonNull JwksSource source, @NonNull JwtValidator validator) {

		@Override
		public @NonNull String toString() {
			return "State{data=<redacted>}";
		}
	}

	/**
	 * Starts a validator for one exact issuer.
	 * @param issuer expected issuer, never normalized
	 * @return builder
	 * @since 1.0.0
	 */
	@NonNull
	public static Builder withIssuer(@NonNull String issuer) {
		return new Builder(issuer);
	}

	/**
	 * Warms discovery and remote signing keys using one total deadline. It fails when only an expired discovery
	 * document or key set is available, or when no key in the key set can verify an algorithm that this validator
	 * allows. Static keys are not checked.
	 * @throws com.revetsec.jose.JwksUnavailableException if the key set could not be fetched, or with
	 * {@link com.revetsec.jose.JwksUnavailableException.Reason#NO_USABLE_KEY} if it has no key for this validator
	 * @since 1.0.0
	 */
	public void warmUp() {
		Deadline deadline = Deadline.fromNow(this.settings.totalDeadline);
		State ready = this.cache != null ? this.cache.warmUp(deadline) : state(deadline);
		if (ready.source instanceof RemoteJwksSource remote)
			JwtValidationAccess.get().warmUp(remote, List.of(this.settings.allowedAlgorithms), deadline::remainingNanos);
	}

 /** Shared issuer transaction path; no new deadline or public proof factory. */
 @NonNull VerifiedAccessToken validate(@NonNull BearerToken token,@NonNull Deadline deadline) {
  requireNonNull(token);requireNonNull(deadline);
  checkBudget(deadline);
		try {
			Checked checked = check(token, deadline, false);
			VerifiedAccessToken result = new VerifiedAccessToken(this.settings.issuer, checked.subject, checked.clientId, checked.scopes, checked.claims.getAudiences(), checked.claims.getExpiresAt().orElse(null), checked.claims.toJsonObject());
   checkBudget(deadline);
			ObserverDispatch.dispatch(this.settings.observer, AccessTokenObserver::didValidateAccessToken);
			return result;
		} catch (AccessTokenValidationException rejection) {
			ObserverDispatch.dispatch(this.settings.observer, o -> o.didRejectAccessToken(rejection));
			throw rejection;
		}
	}

	/**
	 * For {@link DpopAccessTokenValidator} only, which compares the returned {@code cnf} claim with the proof's key and
	 * sends the terminal observer event. Every other check is the same as for a bearer token.
	 */
	@NonNull DpopBoundAccessToken validateDpopBound(@NonNull BearerToken token, @NonNull Deadline deadline) {
		requireNonNull(token);
		checkBudget(deadline);
		Checked checked = check(token, deadline, true);
		DpopBoundAccessToken result = new DpopBoundAccessToken(this.settings.issuer, checked.subject, checked.clientId, checked.scopes, checked.claims.getAudiences(), checked.claims.getExpiresAt().orElse(null), checked.claims.toJsonObject());
		checkBudget(deadline);
		return result;
	}

	DpopAccessTokenValidator.@NonNull Settings dpopSettings() {
		return new DpopAccessTokenValidator.Settings(this.settings.clock, this.settings.totalDeadline, this.settings.maximumTokenLength, this.settings.observer);
	}

	private record Checked(@NonNull String subject, @Nullable String clientId, @NonNull Set<@NonNull String> scopes, @NonNull JwtClaims claims) {

		@Override
		public @NonNull String toString() {
			return "Checked{data=<redacted>}";
		}
	}

	private @NonNull Checked check(@NonNull BearerToken token, @NonNull Deadline deadline, boolean dpopBound) {
		if (token.value().length() > this.settings.maximumTokenLength)
			throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.MALFORMED_REQUEST);
		PreparedJws prepared;
		try {
			prepared = JwtProcessor.prepare(token.value(), this.header);
		} catch (JoseFailure failure) {
			throw AccessTokenValidationException.fromJoseReason(failure.getReason());
		}
		boolean untyped = prepared.findType().map(t -> JoseHeaderPolicy.normalizeType(t).orElse("").equals("application/jwt")).orElse(true);
		if (untyped)
			ObserverDispatch.dispatch(this.settings.observer, o -> o.didUseCompatibilityMode(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS));
		Jwt jwt;
		try {
			JwtValidator validator = state(deadline).validator;
			JwtValidationAccess.Operations operations = JwtValidationAccess.get();
			jwt = dpopBound ? operations.validateDpopBound(validator, prepared, deadline::remainingNanos) : operations.validatePrepared(validator, prepared, deadline::remainingNanos);
		} catch (JoseException failure) {
			throw AccessTokenValidationException.fromJoseReason(failure.getReason());
		}
		JsonObject claims = jwt.getClaims().toJsonObject();
		if (untyped)
			for (String name : Set.of("nonce", "at_hash", "c_hash")) if (claims.getMembers().containsKey(name))
				throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.UNTYPED_IDENTITY_CLAIM_PRESENT);
		for (Map.Entry<String, String> required : this.settings.requiredClaimValues.entrySet())
			if (!(claims.getMembers().get(required.getKey()) instanceof JsonString actual) || !actual.getValue().equals(required.getValue()))
				throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.REQUIRED_CLAIM_MISMATCH);
		String subject = AccessTokenClaims.requiredString(claims, "sub");
		String client = claims.getMembers().containsKey("client_id") ? AccessTokenClaims.requiredString(claims, "client_id") : null;
		if (this.settings.compatibility == null) {
			AccessTokenClaims.requiredString(claims, "client_id");
			AccessTokenClaims.requiredString(claims, "jti");
		}
		Set<String> scopes = AccessTokenClaims.scopes(claims.getMembers().get(this.settings.scopeClaimName), true);
		return new Checked(subject, client, scopes, jwt.getClaims());
	}

 private static void checkBudget(@NonNull Deadline deadline) {
  if(Thread.currentThread().isInterrupted()) throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED,null);
  if(deadline.isExpired()) throw OAuthTransportException.fromReason(OAuthException.Reason.NETWORK_FAILURE,null);
 }

	/**
	 * Returns a local credential verdict; provider failures remain exceptions.
	 * @param token unverified bearer credential
	 * @return outcome
	 * @since 1.0.0
	 */
	@Override
	@CheckReturnValue
	@NonNull
	public AccessTokenValidationResult validateResult(@NonNull BearerToken token) {
		try {
			return AccessTokenValidationResult.fromToken(validate(token, Deadline.fromNow(this.settings.totalDeadline)));
		} catch (AccessTokenValidationException rejection) {
			return AccessTokenValidationResult.fromRejection(rejection);
		}
	}

	/**
	 * Returns a redacted configuration description.
	 * @return description
	 * @since 1.0.0
	 */
	@Override
	@NonNull
	public String toString() {
		return "JwtAccessTokenValidator{data=<redacted>}";
	}

	/**
	 * Configures an immutable resource validator. Nullable setters restore defaults; missing audiences fail at build.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {

		private final String issuer;

		@Nullable
		private Set<@NonNull String> expectedAudiences;

		private Set<@NonNull JwsAlgorithm> allowedAlgorithms = Set.of(JwsAlgorithm.RS256);

		private Set<@NonNull String> requiredClaims = Set.of();

		private Map<@NonNull String, @NonNull String> requiredClaimValues = Map.of();

		private String scopeClaimName = "scope";

		@Nullable
		private AccessTokenCompatibilityMode compatibility;

		private int maximumTokenLength = Limits.BEARER_CREDENTIAL_SIZE.getDefaultIntValue();

		private Duration clockSkew = Limits.JOSE_CLOCK_SKEW.getDefaultDuration();

		private Clock clock = Clock.systemUTC();

		@Nullable
		private JwksSource jwksSource;

		@Nullable
		private HttpClient httpClient;

		private OutboundUriPolicy outboundUriPolicy = OutboundUriPolicy.defaultInstance();

		private Duration requestTimeout = Limits.REQUEST_TIMEOUT.getDefaultDuration();

		private Duration totalDeadline = Limits.TOTAL_DEADLINE.getDefaultDuration();

		private Duration minimumTimeToLive = Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.getDefaultDuration();

		private Duration defaultTimeToLive = Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.getDefaultDuration();

		private Duration maximumTimeToLive = Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.getDefaultDuration();

		private Duration discoveryCooldown = Limits.DISCOVERY_COOLDOWN.getDefaultDuration();

		private Duration discoveryMaximumStaleness = Limits.DISCOVERY_MAXIMUM_STALENESS.getDefaultDuration();

		private boolean allowInsecureLoopback;

		private boolean acknowledgeUnpatchedRuntime;

		private AccessTokenObserver observer = AccessTokenObserver.disabledInstance();

		private Builder(@NonNull String issuer) {
			this.issuer = requireNonNull(issuer);
			if (issuer.isEmpty())
				throw new IllegalArgumentException("An issuer is required.");
		}

		private Builder(@NonNull Builder original) {
			this.issuer = original.issuer;
			this.expectedAudiences = original.expectedAudiences;
			this.allowedAlgorithms = original.allowedAlgorithms;
			this.requiredClaims = original.requiredClaims;
			this.requiredClaimValues = original.requiredClaimValues;
			this.scopeClaimName = original.scopeClaimName;
			this.compatibility = original.compatibility;
			this.maximumTokenLength = original.maximumTokenLength;
			this.clockSkew = original.clockSkew;
			this.clock = original.clock;
			this.jwksSource = original.jwksSource;
			this.httpClient = original.httpClient;
			this.outboundUriPolicy = original.outboundUriPolicy;
			this.requestTimeout = original.requestTimeout;
			this.totalDeadline = original.totalDeadline;
			this.minimumTimeToLive = original.minimumTimeToLive;
			this.defaultTimeToLive = original.defaultTimeToLive;
			this.maximumTimeToLive = original.maximumTimeToLive;
			this.discoveryCooldown = original.discoveryCooldown;
			this.discoveryMaximumStaleness = original.discoveryMaximumStaleness;
			this.allowInsecureLoopback = original.allowInsecureLoopback;
			this.acknowledgeUnpatchedRuntime = original.acknowledgeUnpatchedRuntime;
			this.observer = original.observer;
		}

		/**
		 * Sets required exact audiences.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder expectedAudiences(@Nullable Set<@NonNull String> value) {
			this.expectedAudiences = value == null ? null : AccessTokenClaims.names(value, true);
			return this;
		}

		/**
		 * Sets the public-key algorithm set; the default is RS256 alone. ML-DSA is never in the default, and allowing it
		 * requires a Java runtime that provides each allowed parameter set (see {@link #build()}). ML-DSA access tokens
		 * can exceed common 8 KiB request-header limits.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder allowedAlgorithms(@Nullable Set<@NonNull JwsAlgorithm> value) {
			this.allowedAlgorithms = value == null ? Set.of(JwsAlgorithm.RS256) : Set.copyOf(value);
			return this;
		}

		/**
		 * Sets additional required claims. A token must carry each one with a value other than JSON null; use
		 * {@link #requiredClaimValues(Map)} to check the value too.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder requiredClaims(@Nullable Set<@NonNull String> value) {
			this.requiredClaims = value == null ? Set.of() : AccessTokenClaims.names(value, false);
			return this;
		}

		/**
		 * Sets claims that must be JSON strings with exactly these values, with or without a compatibility mode. Use it
		 * when a provider marks its access tokens with a claim, such as Keycloak's {@code typ} of {@code Bearer} or
		 * Amazon Cognito's {@code token_use} of {@code access}. A token is rejected with
		 * {@link AccessTokenValidationException.Reason#REQUIRED_CLAIM_MISMATCH} if a claim is absent, is not a string or
		 * has another value.
		 * @param value required values by claim name, or null to restore the default, which requires none
		 * @return this builder
		 * @throws IllegalArgumentException if a claim name or a value is empty
		 * @since 1.2.0
		 */
		@NonNull
		public Builder requiredClaimValues(@Nullable Map<@NonNull String, @NonNull String> value) {
			Map<String, String> copied = value == null ? Map.of() : Map.copyOf(value);
			if (copied.containsKey("") || copied.containsValue(""))
				throw new IllegalArgumentException("Required claim names and values must not be empty.");
			this.requiredClaimValues = copied;
			return this;
		}

		/**
		 * Names the claim that holds the scopes: {@code scope}, the default, or {@code scp}. Either claim may be one
		 * string of scope names separated by single spaces, or a JSON array with one name per element. A token with any
		 * other value there is refused. A token without the claim has no scopes.
		 * @param value {@code scope} or {@code scp}, or null to restore the default {@code scope}
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder scopeClaimName(@Nullable String value) {
			if (value != null && !Set.of("scope", "scp").contains(value))
				throw new IllegalArgumentException("The scope claim must be scope or scp.");
			this.scopeClaimName = value == null ? "scope" : value;
			return this;
		}

		/**
		 * Sets explicit compatibility mode. {@link AccessTokenCompatibilityMode#UNTYPED_ACCESS_TOKENS} also needs a
		 * claim, or a claim value, that the provider puts only in access tokens. Otherwise an ID token could pass as an
		 * access token. For example, Okta's access tokens have {@code cid}, so use
		 * {@code requiredClaims(Set.of("cid"))}; for Keycloak, use
		 * {@code requiredClaimValues(Map.of("typ", "Bearer"))}. {@link #build()} refuses claims that ID tokens commonly
		 * carry, but it cannot know the claims of your provider, so check both kinds of token.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder compatibility(@Nullable AccessTokenCompatibilityMode value) {
			this.compatibility = value;
			return this;
		}

		/**
		 * Sets credential cap.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder maximumTokenLength(@Nullable Integer value) {
			this.maximumTokenLength = value == null ? Limits.BEARER_CREDENTIAL_SIZE.getDefaultIntValue() : Limits.BEARER_CREDENTIAL_SIZE.require(value);
			return this;
		}

		/**
		 * Sets clock skew.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder clockSkew(@Nullable Duration value) {
			this.clockSkew = value == null ? Limits.JOSE_CLOCK_SKEW.getDefaultDuration() : Limits.JOSE_CLOCK_SKEW.require(value);
			return this;
		}

		/**
		 * Sets clock.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder clock(@Nullable Clock value) {
			this.clock = value == null ? Clock.systemUTC() : value;
			return this;
		}

		/**
		 * Sets key source that bypasses discovery.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder jwksSource(@Nullable JwksSource value) {
			this.jwksSource = value;
			return this;
		}

		/**
		 * Sets transport. An injected client must use Redirect.NEVER and have no Authenticator or CookieHandler;
		 * build rejects noncompliance without sending a request. The application owns injected TLS/proxy
		 * configuration and network egress beyond the URI policy.
		 * @param value injected client meeting these restrictions, or null for the lazy default
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder httpClient(@Nullable HttpClient value) {
			this.httpClient = value;
			return this;
		}

		/**
		 * Sets outbound URI policy.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder outboundUriPolicy(@Nullable OutboundUriPolicy value) {
			this.outboundUriPolicy = value == null ? OutboundUriPolicy.defaultInstance() : value;
			return this;
		}

		/**
		 * Sets request timeout.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder requestTimeout(@Nullable Duration value) {
			this.requestTimeout = value == null ? Limits.REQUEST_TIMEOUT.getDefaultDuration() : Limits.REQUEST_TIMEOUT.require(value);
			return this;
		}

		/**
		 * Sets shared deadline.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder totalDeadline(@Nullable Duration value) {
			this.totalDeadline = value == null ? Limits.TOTAL_DEADLINE.getDefaultDuration() : Limits.TOTAL_DEADLINE.require(value);
			return this;
		}

		/**
		 * Sets minimum metadata TTL.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder minimumTimeToLive(@Nullable Duration value) {
			this.minimumTimeToLive = value == null ? Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.require(value);
			return this;
		}

		/**
		 * Sets fallback metadata TTL.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder defaultTimeToLive(@Nullable Duration value) {
			this.defaultTimeToLive = value == null ? Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.require(value);
			return this;
		}

		/**
		 * Sets maximum metadata TTL.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder maximumTimeToLive(@Nullable Duration value) {
			this.maximumTimeToLive = value == null ? Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.require(value);
			return this;
		}

		/**
		 * Sets discovery attempt window.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder discoveryCooldown(@Nullable Duration value) {
			this.discoveryCooldown = value == null ? Limits.DISCOVERY_COOLDOWN.getDefaultDuration() : Limits.DISCOVERY_COOLDOWN.require(value);
			return this;
		}

		/**
		 * Sets how long after it expires a discovery document may still answer while refetches fail. It answers only
		 * after the provider could not be reached in time or answered 429 or 5xx, and while the next attempt waits or is
		 * under way. Any other failed refetch, such as a 403, a redirect or a document that fails a check, ends its use
		 * at once, and so does a clock that is set back. An endpoint the provider moves during such an outage is
		 * followed late, by at most this long. {@code warmUp()} never accepts an expired document.
		 * @param value from zero, which never uses an expired document, to 24 hours; null restores the default, 12 hours
		 * @return this builder
		 * @since 1.2.0
		 */
		@NonNull
		public Builder discoveryMaximumStaleness(@Nullable Duration value) {
			this.discoveryMaximumStaleness = value == null ? Limits.DISCOVERY_MAXIMUM_STALENESS.getDefaultDuration() : Limits.DISCOVERY_MAXIMUM_STALENESS.require(value);
			return this;
		}

		/**
		 * Sets explicit local HTTP opt-in.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder allowInsecureLoopback(@Nullable Boolean value) {
			this.allowInsecureLoopback = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Sets explicit unpatched network-runtime acknowledgement.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder acknowledgeUnpatchedRuntime(@Nullable Boolean value) {
			this.acknowledgeUnpatchedRuntime = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Sets observer.
		 * @param value setting, or null to restore its default or absence
		 * @return this builder
		 * @since 1.0.0
		 */
		@NonNull
		public Builder observer(@Nullable AccessTokenObserver value) {
			this.observer = value == null ? AccessTokenObserver.disabledInstance() : value;
			return this;
		}

		/**
		 * Builds without I/O or new threads. It checks that the Java runtime provides every allowed ML-DSA parameter
		 * set and never substitutes another algorithm.
		 * @return validator
		 * @throws IllegalStateException    if expected audiences are missing; unless a static key source is set, if
		 *                                  the Java runtime is below Revetsec's minimum for network I/O and that was
		 *                                  not acknowledged; or if this Java runtime does not provide the parameter
		 *                                  set of an allowed ML-DSA algorithm
		 * @throws IllegalArgumentException if a setting is invalid, or if untyped access tokens are enabled and neither
		 *                                  {@link #requiredClaimValues(Map)} nor {@link #requiredClaims(Set)} names a
		 *                                  claim other than {@code client_id} and the standard claims of OpenID Connect
		 *                                  ID tokens
		 * @since 1.0.0
		 */
		@NonNull
		public JwtAccessTokenValidator build() {
			return build(Runtime.version());
		}

		@NonNull JwtAccessTokenValidator build(Runtime.@NonNull Version runtime) {
			if (this.expectedAudiences == null)
				throw new IllegalStateException("Expected audiences are required.");
			if (this.allowedAlgorithms.isEmpty() || this.allowedAlgorithms.stream().anyMatch(a -> Algorithms.familyOf(a) == Algorithms.Family.HMAC))
				throw new IllegalArgumentException("At least one public-key algorithm is required.");
			if (this.compatibility != null && IDENTITY_TOKEN_CLAIMS.containsAll(this.requiredClaims)
					&& IDENTITY_TOKEN_CLAIMS.containsAll(this.requiredClaimValues.keySet()))
				throw new IllegalArgumentException("Untyped access tokens need a claim that tells them apart from ID tokens. "
						+ "Set requiredClaimValues to a claim and value, or requiredClaims to a claim, that your provider puts "
						+ "only in access tokens.");
			Limits.requireRequestTimeoutWithinTotalDeadline(this.requestTimeout, this.totalDeadline);
			Limits.requireDiscoveryTimeToLiveOrder(this.minimumTimeToLive, this.defaultTimeToLive, this.maximumTimeToLive, this.discoveryCooldown);
			if (!(this.jwksSource instanceof StaticJwksSource)) {
				RuntimeFloor.require(runtime, this.acknowledgeUnpatchedRuntime);
				if (this.jwksSource == null) {
					URI issuerUri = URI.create(this.issuer);
					if (issuerUri.getRawQuery() != null || issuerUri.getRawFragment() != null)
						throw new IllegalArgumentException("Issuer query/fragment is invalid.");
					UriChecks.requirePermitted(issuerUri, this.outboundUriPolicy, this.allowInsecureLoopback);
				}
			}
			AlgorithmAvailability.requireMlDsa(this.allowedAlgorithms);
			JwtAccessTokenValidator validator = new JwtAccessTokenValidator(new Builder(this));
			AccessTokenCompatibilityMode mode = this.compatibility;
			if (mode != null)
				ObserverDispatch.dispatch(this.observer, o -> o.didEnableCompatibilityMode(mode));
			if (!(this.jwksSource instanceof StaticJwksSource) && RuntimeFloor.isBelowFloor(runtime) && this.acknowledgeUnpatchedRuntime)
				ObserverDispatch.dispatch(this.observer, o -> o.didUseUnpatchedRuntime(runtime.toString()));
			return validator;
		}
	}
}
