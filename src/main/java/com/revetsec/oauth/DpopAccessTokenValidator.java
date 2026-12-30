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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.internal.Limits;
import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.jose.AlgorithmAvailability;
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Validates DPoP-bound access tokens for an API (RFC 9449 section 7): the {@code Authorization: DPoP} credential, the
 * proof in the {@code DPoP} header, and that the token is bound to the key that signed the proof. A stolen token is
 * then useless without the client's private key.
 * <p>
 * It wraps an ordinary {@link AccessTokenValidator}, for JWTs or introspection, and runs all of that validator's
 * checks. It also uses that validator's clock, total deadline, maximum token length and observer. The wrapped
 * validator itself still refuses every key-bound token, so a bound token never passes as a bearer token.
 * <p>
 * Every check must pass, in this order: one DPoP credential and one proof; the proof's type {@code dpop+jwt},
 * algorithm, embedded key and signature; its {@code jti}, {@code htm}, {@code htu}, {@code iat} and {@code ath} claims
 * against this request and token; the access token, through the wrapped validator; the token's {@code cnf} claim, which
 * must hold the proof key's {@code jkt} thumbprint and nothing else, except Keycloak's {@code kc-jkt-type} with the
 * value {@code DPoP}; and the proof's first use in the {@link DpopReplayCache}. Freshness is rechecked on both sides
 * of that cache call because token verification and the cache write can both take time. No key is ever fetched from a proof.
 * <p>
 * The observer gets one terminal event for each call: {@link AccessTokenObserver#didValidateAccessToken()} or
 * {@link AccessTokenObserver#didRejectAccessToken(AccessTokenValidationException)}. A request without a DPoP credential
 * and an infrastructure failure send neither.
 * <p>
 * A proof covers the method and URI, not the request body, and a client can sign proofs ahead of time: Revetsec does
 * not issue DPoP nonces. Keep bound tokens short-lived. With Revetsec's authorization server, use the
 * issuer's online proof-aware validation when current grant status is required.
 * <p>
 * Build one instance for each public origin and share it across requests.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public final class DpopAccessTokenValidator {
	private static final Set<@NonNull JwsAlgorithm> DEFAULT_ALGORITHMS = Set.of(JwsAlgorithm.ES256);

	/** What this class takes from the validator it wraps. */
	@Immutable
	record Settings(@NonNull Clock clock, @NonNull Duration totalDeadline, int maximumTokenLength,
			@NonNull AccessTokenObserver observer) { }

	private final @NonNull AccessTokenValidator accessTokenValidator;
	private final @NonNull Settings settings;
	private final @NonNull DpopTargetUri target;
	private final @NonNull DpopReplayCache replayCache;
	private final @NonNull Set<@NonNull JwsAlgorithm> allowedAlgorithms;
	private final @NonNull Duration proofWindow;
	private final @NonNull JoseHeaderPolicy proofHeader;

	private DpopAccessTokenValidator(@NonNull Builder builder, @NonNull DpopTargetUri target, @NonNull DpopReplayCache replayCache) {
		this.accessTokenValidator = builder.accessTokenValidator;
		this.settings = this.accessTokenValidator instanceof JwtAccessTokenValidator jwt ? jwt.dpopSettings()
				: ((TokenIntrospectionClient) this.accessTokenValidator).dpopSettings();
		this.target = target;
		this.replayCache = replayCache;
		this.allowedAlgorithms = Collections.unmodifiableSet(EnumSet.copyOf(builder.allowedAlgorithms));
		this.proofWindow = builder.proofWindow;
		this.proofHeader = JoseHeaderPolicy.fromSettings(builder.maximumProofLength, this.allowedAlgorithms, Set.of("dpop+jwt"), true);
	}

	/**
	 * Starts a validator over the one that checks the access tokens themselves.
	 * @param accessTokenValidator a JWT or introspection validator, which can also serve bearer requests
	 * @return builder
	 * @throws NullPointerException if the validator is null
	 * @since 1.2.0
	 */
	public static @NonNull Builder withAccessTokenValidator(@NonNull AccessTokenValidator accessTokenValidator) {
		return new Builder(accessTokenValidator);
	}

	/**
	 * Checks one request. Call it once for each request: a second call with the same proof is a replay.
	 * <p>
	 * Pass every received value of both headers, duplicates included, without joining or trimming them. Nothing a client
	 * can send makes this method throw.
	 *
	 * @param method the HTTP method as received
	 * @param rawPath the request path as received, or the public path if a proxy rewrites it; undecoded and without the query
	 * @param authorizationHeaderValues all Authorization values
	 * @param dpopHeaderValues all DPoP values
	 * @return outcome
	 * @throws NullPointerException if an argument or a header value is null
	 * @throws OAuthException if the provider, the clock or the replay cache is unavailable; the reason is
	 * {@link OAuthException.Reason#DPOP_REPLAY_CACHE_UNAVAILABLE} or {@link OAuthException.Reason#DPOP_REPLAY_CACHE_FULL}
	 * for the cache. Answer 503; never treat it as a refused or an accepted credential
	 * @throws com.revetsec.jose.JwksUnavailableException if remote signing keys are unavailable
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull DpopAccessTokenResult validateResult(@NonNull String method, @NonNull String rawPath,
			@NonNull List<@NonNull String> authorizationHeaderValues, @NonNull List<@NonNull String> dpopHeaderValues) {
		requireNonNull(method); requireNonNull(rawPath); requireNonNull(dpopHeaderValues);
		if (authorizationHeaderValues.isEmpty() || (authorizationHeaderValues.size() == 1
				&& !BearerToken.hasScheme(requireNonNull(authorizationHeaderValues.get(0)), "dpop")))
			return DpopAccessTokenResult.fromAbsent();
		try {
			VerifiedAccessToken token = validate(method, rawPath, authorizationHeaderValues, dpopHeaderValues,
					Deadline.fromNow(this.settings.totalDeadline()));
			ObserverDispatch.dispatch(this.settings.observer(), AccessTokenObserver::didValidateAccessToken);
			return DpopAccessTokenResult.fromToken(token);
		} catch (AccessTokenValidationException rejection) {
			ObserverDispatch.dispatch(this.settings.observer(), o -> o.didRejectAccessToken(rejection));
			return DpopAccessTokenResult.fromRejection(rejection);
		} catch (OAuthErrorResponseException failure) {
			if (!failure.isEndpointRejection()) throw failure;
			return DpopAccessTokenResult.fromEndpoint(failure);
		}
	}

	/** The issuer checks the same proof key, using its own authoritative time and replay barrier. */
	static @NonNull VerifiedAccessToken validateForIssuer(@NonNull JwtAccessTokenValidator validator, @NonNull BearerToken token,
			@NonNull String thumbprint, @NonNull Deadline deadline) {
		return validator.validateDpopBound(token, deadline).requireBoundTo(thumbprint);
	}

	private @NonNull VerifiedAccessToken validate(@NonNull String method, @NonNull String rawPath,
			@NonNull List<@NonNull String> authorizationHeaderValues, @NonNull List<@NonNull String> dpopHeaderValues,
			@NonNull Deadline deadline) {
		if (!(BearerToken.fromFieldValues(authorizationHeaderValues, "dpop", this.settings.maximumTokenLength())
				instanceof BearerTokenResult.Present present))
			throw rejected(AccessTokenValidationException.Reason.MALFORMED_REQUEST);
		BearerToken token = present.getToken();
		if (dpopHeaderValues.isEmpty()) throw rejected(AccessTokenValidationException.Reason.PROOF_MISSING);
		if (dpopHeaderValues.size() != 1) throw rejected(AccessTokenValidationException.Reason.PROOF_MALFORMED);

		DpopProof proof = DpopProof.fromCompact(requireNonNull(dpopHeaderValues.get(0)), this.proofHeader);
		if (!proof.method().equals(method)) throw rejected(AccessTokenValidationException.Reason.PROOF_METHOD_MISMATCH);
		if (!this.target.matches(rawPath, proof.uri())) throw rejected(AccessTokenValidationException.Reason.PROOF_URI_MISMATCH);
		requireCurrent(proof);
		if (!proof.isForToken(token)) throw rejected(AccessTokenValidationException.Reason.PROOF_TOKEN_HASH_MISMATCH);

		DpopBoundAccessToken bound = this.accessTokenValidator instanceof JwtAccessTokenValidator jwt
				? jwt.validateDpopBound(token, deadline)
				: ((TokenIntrospectionClient) this.accessTokenValidator).validateDpopBound(token, deadline);
		VerifiedAccessToken verified = bound.requireBoundTo(proof.keyThumbprint());

		// A node one window behind still accepts at equality. Retain the mark through that last instant.
		Duration retention = this.proofWindow.multipliedBy(2).minus(requireCurrent(proof)).plusNanos(1);
		requireFirstUse(proof, retention, deadline);
		// A queued write can outlast the proof or an earlier mark. Never undo a successful write.
		requireCurrent(proof);
		return verified;
	}

	/** Checks iat against the clock now, and returns the proof's age, negative if it was issued in the future. */
	private @NonNull Duration requireCurrent(@NonNull DpopProof proof) {
		Instant now = OAuthClock.read(this.settings.clock());
		Duration age = Duration.between(proof.issuedAt(), now);
		if (age.abs().compareTo(this.proofWindow) > 0) throw rejected(AccessTokenValidationException.Reason.PROOF_NOT_CURRENT);
		return age;
	}

	private void requireFirstUse(@NonNull DpopProof proof, @NonNull Duration retention, @NonNull Deadline deadline) {
		Duration remaining = deadline.remaining();
		DpopReplayCache.MarkResult mark = null;
		if (!remaining.isNegative() && !remaining.isZero()) {
			try { mark = this.replayCache.markIfAbsent(proof.replayKey(), retention, remaining); }
			catch (RuntimeException unavailable) { mark = DpopReplayCache.MarkResult.INDETERMINATE; }
		}
		if (mark == DpopReplayCache.MarkResult.ALREADY_PRESENT) throw rejected(AccessTokenValidationException.Reason.PROOF_REPLAYED);
		if (mark == DpopReplayCache.MarkResult.CAPACITY_REFUSED)
			throw OAuthConfigurationException.fromReason(OAuthException.Reason.DPOP_REPLAY_CACHE_FULL);
		// A cache that answers too late has not kept to its budget, so its answer is not used either.
		if (mark != DpopReplayCache.MarkResult.MARKED || deadline.isExpired())
			throw OAuthConfigurationException.fromReason(OAuthException.Reason.DPOP_REPLAY_CACHE_UNAVAILABLE);
	}

	private static @NonNull AccessTokenValidationException rejected(AccessTokenValidationException.@NonNull Reason reason) {
		return AccessTokenValidationException.fromReason(reason);
	}

	/**
	 * Returns the accepted proof algorithms, for {@link DpopChallenge#withAlgorithms} and
	 * {@link ProtectedResourceMetadata.Builder#dpopSigningAlgorithmsSupported}.
	 * @return unmodifiable set, never empty
	 * @since 1.2.0
	 */
	public @NonNull Set<@NonNull JwsAlgorithm> getAllowedAlgorithms() { return this.allowedAlgorithms; }

	/**
	 * Returns a redacted configuration description.
	 * @return description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() { return "DpopAccessTokenValidator{data=<redacted>}"; }

	/**
	 * Configures an immutable DPoP validator. Null restores a default; a missing required value fails at build.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull AccessTokenValidator accessTokenValidator;
		private @Nullable URI publicBaseUri;
		private @Nullable DpopReplayCache replayCache;
		private @NonNull Set<@NonNull JwsAlgorithm> allowedAlgorithms = DEFAULT_ALGORITHMS;
		private @NonNull Duration proofWindow = Limits.DPOP_PROOF_WINDOW.getDefaultDuration();
		private int maximumProofLength = Limits.DPOP_PROOF_SIZE.getDefaultIntValue();
		private boolean allowInsecureLoopback;
		private Builder(@NonNull AccessTokenValidator accessTokenValidator) {
			this.accessTokenValidator = requireNonNull(accessTokenValidator);
		}

		/**
		 * Sets the address clients call, which is required and comes from your configuration, never from a request
		 * header. A proof's htu must equal it followed by the raw request path. Include a path prefix only if a proxy
		 * removes one before the request reaches the application.
		 * <p>
		 * A prefix cannot itself be an endpoint here: with the prefix {@code /mcp}, a request path of {@code /} means
		 * {@code /mcp/}, so proofs for {@code /mcp} are refused. Leave the prefix out then, and pass the public path to
		 * {@link DpopAccessTokenValidator#validateResult}.
		 * @param value an absolute HTTPS URI without user info, query or fragment, or null to unset it
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder publicBaseUri(@Nullable URI value) { this.publicBaseUri = value; return this; }
		/**
		 * Sets the record of used proofs, which is required. Share one cache between all nodes that serve the API, and
		 * give them the same {@link #proofWindow}; {@link InMemoryDpopReplayCache} covers a single process.
		 * @param value the cache, or null to unset it
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder replayCache(@Nullable DpopReplayCache value) { this.replayCache = value; return this; }
		/**
		 * Sets the accepted proof algorithms. The default is ES256 alone.
		 * @param value asymmetric algorithms, or null to restore the default
		 * @return this builder
		 * @throws IllegalArgumentException if the set is empty or holds an HMAC algorithm
		 * @since 1.2.0
		 */
		public @NonNull Builder allowedAlgorithms(@Nullable Set<@NonNull JwsAlgorithm> value) {
			this.allowedAlgorithms = value == null ? DEFAULT_ALGORITHMS : DpopProof.requireAlgorithms(value); return this;
		}
		/**
		 * Sets how far a proof's iat may lie from the current time, in either direction. A longer window needs more
		 * replay-cache entries and leaves a stolen, unused proof usable for longer.
		 * <p>
		 * Validators that share a replay cache for one public origin need the same window and clocks no further
		 * apart than one window. A used proof is remembered through twice that window. While a new window is rolled
		 * out, a proof could otherwise be used a second time on a node with the larger window. Windows can run side by
		 * side if the larger one plus the clock difference is at most twice the smaller one. Make a bigger change in
		 * steps, or refuse DPoP requests on all nodes during the change. After each step, and before accepting
		 * requests again, wait for twice the largest window of the whole change plus the clock difference.
		 * @param value from 10 seconds through 5 minutes, or null to restore 60 seconds
		 * @return this builder
		 * @throws IllegalArgumentException if the value is out of range
		 * @since 1.2.0
		 */
		public @NonNull Builder proofWindow(@Nullable Duration value) {
			this.proofWindow = value == null ? Limits.DPOP_PROOF_WINDOW.getDefaultDuration() : Limits.DPOP_PROOF_WINDOW.require(value); return this;
		}
		/**
		 * Sets the longest proof accepted, in characters. A proof signed with ML-DSA-65 or ML-DSA-87 needs more than the
		 * default, and your server must accept a header of that size.
		 * @param value from 2 KiB through 64 KiB, or null to restore 8 KiB
		 * @return this builder
		 * @throws IllegalArgumentException if the value is out of range
		 * @since 1.2.0
		 */
		public @NonNull Builder maximumProofLength(@Nullable Integer value) {
			this.maximumProofLength = value == null ? Limits.DPOP_PROOF_SIZE.getDefaultIntValue() : Limits.DPOP_PROOF_SIZE.require(value); return this;
		}
		/**
		 * Permits a plain HTTP public base URI on a recognized loopback literal or exactly localhost, for development.
		 * @param value whether to allow loopback HTTP, or null to restore false
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder allowInsecureLoopback(@Nullable Boolean value) {
			this.allowInsecureLoopback = Boolean.TRUE.equals(value); return this;
		}
		/**
		 * Builds without I/O or new threads.
		 * @return the immutable validator
		 * @throws IllegalStateException if the public base URI or the replay cache is missing, or the Java runtime does
		 * not provide an allowed ML-DSA algorithm
		 * @throws IllegalArgumentException if the public base URI is not acceptable
		 * @since 1.2.0
		 */
		public @NonNull DpopAccessTokenValidator build() {
			if (this.publicBaseUri == null) throw new IllegalStateException("A public base URI is required.");
			if (this.replayCache == null) throw new IllegalStateException("A DPoP replay cache is required.");
			AlgorithmAvailability.requireMlDsa(this.allowedAlgorithms);
			return new DpopAccessTokenValidator(this, DpopTargetUri.fromPublicBaseUri(this.publicBaseUri, this.allowInsecureLoopback),
					this.replayCache);
		}
	}
}
