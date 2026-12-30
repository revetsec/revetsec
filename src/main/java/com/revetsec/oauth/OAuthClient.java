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

import com.revetsec.StateSealer;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.HostClassifier;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.Limits;
import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.HttpExchangeRequest;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.ResponseProfile;
import com.revetsec.internal.http.RuntimeFloor;
import com.revetsec.internal.http.UriChecks;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.net.http.HttpClient;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * OAuth 2.0 authorization-code, client-credentials, device, JWT bearer, token-exchange, refresh and revocation client.
 * Code authorization always uses fresh PKCE S256. Discovery is lazy; constructing a client does no network I/O and starts no thread. Browser
 * callbacks must be supplied with a pending source and the exact callback URI selected by trusted application
 * routing, never reconstructed from request headers. Tokens are raw credentials, not verified identity results.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@ThreadSafe
public final class OAuthClient {
	static { OidcTransactionAccess.set(new OidcOperations()); }

	@ThreadSafe
	private static final class OidcOperations implements OidcTransactionAccess.Operations {
  @Override public @NonNull VerifiedAccessToken validateIssuerProof(@NonNull JwtAccessTokenValidator validator,@NonNull BearerToken token,@NonNull String thumbprint,@NonNull Deadline deadline) {
   return DpopAccessTokenValidator.validateForIssuer(validator, token, thumbprint, deadline);
  }
  @Override public @NonNull VerifiedAccessToken validateAccessToken(@NonNull JwtAccessTokenValidator validator,@NonNull BearerToken token,@NonNull Deadline deadline) {
   return validator.validate(token,deadline);
  }
  @Override public @NonNull String bearerValue(@NonNull BearerToken token) {return requireNonNull(token).value();}
		@Override public void proofOrigin(@NonNull URI target, boolean loopback) {
			DpopTargetUri.fromPublicBaseUri(target, loopback);
		}
		@Override public void checkRefresh(@NonNull OAuthClient client, @NonNull RefreshToken token, @NonNull TokenRequestOptions options) { client.checkRefresh(token, options); }
		@Override public @NonNull List<@NonNull String> familyPolicy(@NonNull OAuthClient client, @NonNull TokenRequestOptions options) {
			if (options.allowDpopUpgrade()) throw new IllegalArgumentException("Coordinated upgrades require a new grant.");
			return List.of(client.issuer, client.clientId, client.clientAuthentication.methodName(),
					client.staticMetadata == null ? "" : client.staticMetadata.getTokenEndpoint().toString(),
					Boolean.toString(client.requireDpop), Boolean.toString(options.resourcesOverridden()),
					Boolean.toString(client.clientAuthentication.isUnencodedBasic()));
		}
		@Override public @NonNull AccessToken restoreAccess(@NonNull String value, java.time.@NonNull Instant expiry, @Nullable DpopKey key) {
			DpopProofWriter.requireCredential(value);
			return new AccessToken(value, key == null ? "Bearer" : "DPoP", expiry, key);
		}
		@Override public @NonNull OAuthTokenRequestResult delegated(@NonNull OAuthClient client, @NonNull RefreshToken token, @NonNull TokenRequestOptions options, @NonNull Deadline deadline, OidcTransactionAccess.@NonNull RefreshAdmission admission) {
			return client.refreshResult(token, options, deadline.boundedBy(client.totalDeadline), admission);
		}
		@Override public @NonNull OAuthRevocationResult revoke(@NonNull OAuthClient client, @NonNull String token, @NonNull Deadline deadline, HttpExchange.@NonNull Submission submission) {
			return client.revokeResult(token, TokenTypeHint.REFRESH_TOKEN, deadline.boundedBy(client.totalDeadline), submission);
		}
		@Override public @NonNull BearerTokenResult proofCredential(@NonNull List<@NonNull String> fields, int maximum) {
			return BearerToken.fromFieldValues(fields, "dpop", maximum);
		}
		@Override public OidcTransactionAccess.@NonNull Proof verifyProof(@NonNull String compact, @NonNull String method,
				@NonNull URI origin, @NonNull String path, boolean loopback, int maximum, @Nullable BearerToken token) {
			var policy = com.revetsec.internal.jose.JoseHeaderPolicy.fromSettings(maximum,
					Set.of(com.revetsec.jose.JwsAlgorithm.ES256), Set.of("dpop+jwt"), true);
			DpopProof proof = DpopProof.fromCompact(compact, policy, token != null);
			if (!proof.method().equals(method))
				throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.PROOF_METHOD_MISMATCH);
			if (!DpopTargetUri.fromPublicBaseUri(origin, loopback).matches(path, proof.uri()))
				throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.PROOF_URI_MISMATCH);
			if (token != null && !proof.isForToken(token))
				throw AccessTokenValidationException.fromReason(AccessTokenValidationException.Reason.PROOF_TOKEN_HASH_MISMATCH);
			return new OidcTransactionAccess.Proof(proof.keyThumbprint(), proof.replayKey(), proof.issuedAt());
		}
		@Override public @NonNull DpopRequestSigner userInfoSigner(@NonNull Clock clock, boolean loopback) {
			return new DpopRequestSigner(clock, loopback, true);
		}
		@Override public @NonNull DpopSignedRequest signUserInfo(@NonNull DpopRequestSigner signer, @NonNull TokenResponse tokens, @NonNull URI endpoint, @NonNull Deadline deadline) {
			return signer.sign(tokens.getAccessToken(), "GET", endpoint, null, deadline);
		}
		@Override public void checkUserInfoToken(@NonNull TokenResponse tokens) {
			DpopRequestSigner.requireToken(tokens.getAccessToken());
		}
		@Override public @NonNull OAuthException userInfoStatusFailure(int status, @Nullable Duration retryAfter, @Nullable DpopResponseResult proof) {
			String code = proof instanceof DpopResponseResult.NoRetry result && result.nonceRefusal() ? "use_dpop_nonce" : "";
			return OAuthErrorResponseException.fromResponse(status, code, Optional.ofNullable(retryAfter));
		}
		@Override public boolean accessTokenExpired(@NonNull TokenResponse tokens, @NonNull Clock clock) {
			return tokens.remainingAccessTokenLifetime(clock).map(remaining -> remaining.compareTo(Duration.ZERO) <= 0).orElse(false);
		}
		@Override public void checkHmacAuthentication(@NonNull ClientAuthentication authentication, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> algorithms) { authentication.checkHmac(algorithms); }
		@Override public @NonNull OAuthException endpointFailure(OAuthException.@NonNull Reason reason) {
			return switch (reason) {
				case METADATA_INVALID, PROMPT_UNSUPPORTED, ID_TOKEN_ALGORITHM_UNSUPPORTED, USERINFO_ALGORITHM_UNSUPPORTED -> OAuthValidationException.fromReason(reason);
				case ISSUER_MISMATCH -> OAuthConfigurationException.fromReason(reason);
				case DOCUMENT_MALFORMED -> OAuthResponseException.fromReason(reason);
				case ISSUER_POLICY_UNAVAILABLE, CLOCK_UNAVAILABLE -> OAuthConfigurationException.fromReason(reason);
				case NETWORK_FAILURE, INTERRUPTED, ATTEMPT_LIMIT -> OAuthTransportException.fromReason(reason, null);
				default -> throw new IllegalArgumentException("Unsupported endpoint failure reason.");
			};
		}
		@Override public @NonNull OAuthException endpointExchangeFailure(com.revetsec.internal.http.@NonNull HttpExchangeException failure) {
			return OAuthHttpErrors.fromExchange(failure);
		}
		@Override public @NonNull OAuthException copyEndpointFailure(@NonNull OAuthException failure, long elapsedNanos) {
			return OAuthHttpErrors.copyForCaller(failure, elapsedNanos);
		}
		@Override public @NonNull OAuthException endpointStatusFailure(int status, @Nullable Duration retryAfter) {
			return OAuthErrorResponseException.fromResponse(status, "", Optional.ofNullable(retryAfter));
		}
		@Override public @NonNull OAuthException metadataStatusFailure(int status, @Nullable Duration retryAfter) {
			return OAuthErrorResponseException.fromMetadataResponse(status, Optional.ofNullable(retryAfter));
		}
		@Override public boolean isEndpointRejection(@NonNull OAuthErrorResponseException failure) {
			return failure.isEndpointRejection();
		}
		@Override public @NonNull DeviceAuthorizationResult beginDevice(@NonNull OAuthClient client, @NonNull TokenRequestOptions options,
				@NonNull AuthorizationServerMetadata metadata, @NonNull Deadline deadline) {
			return client.beginDevice(options, metadata, deadline);
		}
		@Override public @NonNull DeviceTokenPollResult pollDevice(@NonNull DeviceAuthorization grant, OidcTransactionAccess.@NonNull DevicePoll poll,
				@NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmac) {
			return grant.pollWithProfile(poll, hmac);
		}
		@Override public OidcTransactionAccess.@NonNull RefreshCompletion refresh(@NonNull OAuthClient client, @NonNull RefreshToken token,
				@NonNull TokenRequestOptions options, @NonNull AuthorizationServerMetadata metadata, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms, OidcTransactionAccess.@Nullable RefreshAdmission admission) {
			TokenEndpointPayload payload = client.refreshPayload(token, options, metadata, deadline, hmacAlgorithms, admission);
			return payload.oidcCompletion();
		}

		@Override public @NonNull AuthorizationStartResult captureStart(@NonNull Supplier<@NonNull AuthorizationRedirect> start) {
			return AuthorizationStartResult.capture(start);
		}
		@Override public @NonNull AuthorizationRedirect begin(@NonNull OAuthClient client, @NonNull AuthorizationRequestOptions options,
				@NonNull AuthorizationServerMetadata metadata, @Nullable Duration maxAge, @NonNull Set<@NonNull String> acrValues, @NonNull List<@NonNull String> acrPreferences, @NonNull Deadline deadline) {
			return client.begin(options, "oidc", metadata, maxAge, acrValues, acrPreferences, deadline);
		}
		@Override public OidcTransactionAccess.@NonNull CallbackOutcome complete(@NonNull OAuthClient client, @NonNull AuthorizationResponse response,
				@NonNull PendingAuthorizationSource source, @NonNull URI callback, @NonNull Function<@NonNull Deadline, @NonNull AuthorizationServerMetadata> metadata, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms) {
			PendingAuthorization pending = client.checkedPending(response, source, callback, "oidc", deadline);
			if (response.getError().isPresent())
				return new OidcTransactionAccess.AuthorizationError(OAuthEndpointError.fromWireValue(response.getError().orElseThrow()),
						pending.getApplicationData());
			CodeCompletion completion = client.exchangeCode(response, pending, metadata, deadline, hmacAlgorithms);
			TokenEndpointPayload payload = completion.payload();
			return new OidcTransactionAccess.Completion(payload.idToken(), payload.accessToken(), payload.tokenType(),
					completion.code(), requireNonNull(pending.nonce()), pending.maxAge(), pending.acrValues(),
					() -> payload.oidcTokens().withApplicationData(pending.getApplicationData()), payload.clientSecret());
		}
	}

	private record CodeCompletion(@NonNull TokenEndpointPayload payload, @NonNull String code) {
		@Override public @NonNull String toString() { return "CodeCompletion{credentials=<redacted>}"; }
	}

	private final boolean requireDpop;
	private final @NonNull DpopNonces proofNonces = new DpopNonces(2);
	private final @Nullable StateSealer dpopKeySealer;
	private final boolean proofLoopback;
	private final @NonNull String issuer;
	private final @Nullable AuthorizationServerMetadata staticMetadata;
	private final @Nullable AuthorizationServerCache cache;
	private final @NonNull String clientId;
	private final @NonNull ClientAuthentication clientAuthentication;
	private final @Nullable URI redirectUri;
	private final @NonNull Set<@NonNull String> scopes;
	private final @NonNull List<@NonNull URI> resources;
	private final @NonNull IssuerParameterPolicy issuerParameterPolicy;
	private final boolean requirePkceAdvertised;
	private final boolean requirePushedAuthorizationRequests;
	private final boolean googleDeviceAuthorizationCompatibility;
	private final @NonNull Duration pendingAuthorizationLifetime;
	private final @NonNull HttpExchange exchange;
	private final @NonNull Duration requestTimeout;
	private final @NonNull Duration totalDeadline;
	private final @NonNull Clock clock;
	private final @NonNull OAuthObserver observer;
	private final @NonNull ReentrantLock randomLock = new ReentrantLock();
	private @Nullable SecureRandom random;
	private final ResourceSettings resourceSettings;

	private OAuthClient(@NonNull Builder builder, @NonNull HttpExchange exchange) {
		this.issuer = builder.issuer;
		this.staticMetadata = builder.staticMetadata;
		this.clientId = requireNonNull(builder.clientId);
		this.clientAuthentication = requireNonNull(builder.clientAuthentication);
		this.redirectUri = builder.redirectUri;
		this.scopes = builder.scopes;
		this.resources = builder.resources;
		this.issuerParameterPolicy = builder.issuerParameterPolicy;
		this.requirePkceAdvertised = builder.requirePkceAdvertised;
		this.requirePushedAuthorizationRequests = builder.requirePushedAuthorizationRequests;
		this.googleDeviceAuthorizationCompatibility = builder.googleDeviceAuthorizationCompatibility;
		this.pendingAuthorizationLifetime = builder.pendingAuthorizationLifetime;
		this.exchange = exchange;
		this.requestTimeout = builder.requestTimeout;
		this.totalDeadline = builder.totalDeadline;
		this.requireDpop = builder.requireDpop;
		this.dpopKeySealer = builder.dpopKeySealer;
		this.proofLoopback = builder.allowInsecureLoopback;
		this.clock = builder.clock;
		this.observer = builder.observer;
        this.resourceSettings = new ResourceSettings(this.issuer, this.staticMetadata, exchange, builder.outboundUriPolicy,
                builder.allowInsecureLoopback, builder.requestTimeout, builder.totalDeadline, builder.clock,
                builder.minimumTimeToLive, builder.defaultTimeToLive, builder.maximumTimeToLive, builder.discoveryCooldown, builder.discoveryMaximumStaleness);
		this.cache = builder.staticMetadata == null ? new AuthorizationServerCache(URI.create(builder.issuer),
				exchange, builder.outboundUriPolicy, builder.allowInsecureLoopback, builder.requestTimeout,
				builder.clock, builder.observer, builder.minimumTimeToLive, builder.defaultTimeToLive,
				builder.maximumTimeToLive, builder.discoveryCooldown, builder.discoveryMaximumStaleness) : null;
	}

	/**
	 * Starts a client with lazy RFC 8414 then OIDC discovery.
	 *
	 * @param issuer exact configured issuer URI
	 * @return the builder
	 * @since 1.0.0
	 */
	public static @NonNull Builder withIssuer(@NonNull String issuer) {
		return new Builder(requireNonNull(issuer), null);
	}

	/**
	 * Starts a client with manually supplied metadata; build validates every known endpoint.
	 *
	 * @param metadata metadata
	 * @return the builder
	 * @since 1.0.0
	 */
	public static @NonNull Builder withAuthorizationServerMetadata(@NonNull AuthorizationServerMetadata metadata) {
		requireNonNull(metadata);
		return new Builder(metadata.getIssuer(), metadata);
	}

	/**
	 * Loads metadata now, under the same cache and deadline policy as normal use, except that it fails when only an
	 * expired document is available. A static client does no I/O.
	 *
	 * @since 1.0.0
	 */
	public void warmUp() {
		if (this.cache != null) this.cache.warmUp(Deadline.fromNow(this.totalDeadline));
	}

	/**
	 * Starts a browser code flow with client-default scopes and resources.
	 *
	 * @return the redirect and pending authorization
	 * @since 1.0.0
	 */
	public @NonNull AuthorizationRedirect beginAuthorization() {
		return beginAuthorization(AuthorizationRequestOptions.builder().build());
	}

	/**
	 * Starts a browser code flow with per-request options. It may perform discovery and submit a PAR request.
	 *
	 * @param options the options
	 * @return the redirect and pending authorization
	 * @since 1.0.0
	 */
	public @NonNull AuthorizationRedirect beginAuthorization(@NonNull AuthorizationRequestOptions options) {
		requireNonNull(options);
		Deadline deadline = browserAuthorizationDeadline();
		AuthorizationServerMetadata server = metadata(deadline);
		if (this.cache != null && server.getBrowserAuthorizationEndpoint().isEmpty())
			throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
		return beginOAuth(options, server, deadline);
	}

	/**
	 * Prepares a browser authorization with the client's defaults, reporting protocol and availability outcomes.
	 * @return the start outcome
	 * @since 1.1.0
	 */
	@CheckReturnValue
	public @NonNull AuthorizationStartResult beginAuthorizationResult() {
		return beginAuthorizationResult(AuthorizationRequestOptions.builder().build());
	}

	/**
	 * Prepares a browser authorization once, including any discovery and required PAR exchange.
	 * Only a prepared result carries state to store and a redirect to send.
	 * @param options per-request options
	 * @return the start outcome
	 * @throws IllegalStateException if this client has no configured redirect URI
	 * @since 1.1.0
	 */
	@CheckReturnValue
	public @NonNull AuthorizationStartResult beginAuthorizationResult(@NonNull AuthorizationRequestOptions options) {
		requireNonNull(options);
		Deadline deadline = browserAuthorizationDeadline();
		return AuthorizationStartResult.capture(() -> {
			AuthorizationServerMetadata server = metadata(deadline);
			if (server.getBrowserAuthorizationEndpoint().isEmpty())
				throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
			return beginOAuth(options, server, deadline);
		});
	}

	private @NonNull Deadline browserAuthorizationDeadline() {
		if (this.redirectUri == null) throw new IllegalStateException("A redirect URI is required for authorization code flow.");
		return Deadline.fromNow(this.totalDeadline);
	}

	private @NonNull AuthorizationRedirect beginOAuth(@NonNull AuthorizationRequestOptions options,
			@NonNull AuthorizationServerMetadata server, @NonNull Deadline deadline) {
		return begin(options, "oauth", server, null, Set.of(), List.of(), deadline);
	}
	private @NonNull AuthorizationRedirect begin(@NonNull AuthorizationRequestOptions options, @NonNull String kind,
			@NonNull AuthorizationServerMetadata metadata, @Nullable Duration maxAge, @NonNull Set<@NonNull String> acrValues,
			@NonNull List<@NonNull String> acrPreferences, @NonNull Deadline deadline) {
		if (this.redirectUri == null)
			throw new IllegalStateException("A redirect URI is required for authorization code flow.");
		ClientAssertionPreparation.checkActive(deadline);
		if (this.requireDpop) metadata.requireDpopSupport();
		URI authorizationEndpoint = metadata.getAuthorizationEndpoint();
		if (metadata.getCodeChallengeMethodsSupported().isPresent()) {
			if (!metadata.getCodeChallengeMethodsSupported().orElseThrow().contains("S256"))
				throw OAuthValidationException.fromReason(OAuthException.Reason.PKCE_UNSUPPORTED);
		} else if (this.requirePkceAdvertised) {
			throw OAuthValidationException.fromReason(OAuthException.Reason.PKCE_UNSUPPORTED);
		}
		DpopKey grantKey = newProofKey();
		String state = randomBase64Url();
		String verifier = randomBase64Url();
		String nonce = randomBase64Url();
		String challenge = challenge(verifier);
		Set<String> requestedScopes = options.scopesOverridden() ? options.getScopes() : this.scopes;
		List<URI> requestedResources = options.resourcesOverridden() ? options.getResources() : this.resources;
		OAuthRequestWriter query = new OAuthRequestWriter().add("response_type", "code")
				.add("client_id", this.clientId).add("redirect_uri", this.redirectUri.toString())
				.add("state", state).add("code_challenge", challenge).add("code_challenge_method", "S256");
		if (!requestedScopes.isEmpty()) query.add("scope", String.join(" ", new TreeSet<>(requestedScopes)));
		query.resources(requestedResources);
		if (grantKey != null) query.add("dpop_jkt", grantKey.getThumbprint());
		if (kind.equals("oidc")) {
			query.add("nonce", nonce);
			if (maxAge != null) query.add("max_age", Long.toString(maxAge.toSeconds()));
			if (!acrPreferences.isEmpty()) query.add("acr_values", String.join(" ", acrPreferences));
		}
		if (options.getResponseMode() == AuthorizationRequestOptions.ResponseMode.FORM_POST)
			query.add("response_mode", "form_post");
		options.getPrompt().ifPresent(prompt -> query.add("prompt", prompt));
		options.getLoginHint().ifPresent(hint -> query.add("login_hint", hint));
		query.addAll(options.getAdditionalParameters());
		URI uri;
		PushedAuthorizationResponse pushed = null;
		boolean usePar = this.requirePushedAuthorizationRequests || metadata.isPushedAuthorizationRequestsRequired();
		String fixedQuery = authorizationEndpoint.getRawQuery();
		if (fixedQuery != null && !fixedQuery.isEmpty()) {
			try {
				for (var fixed : QueryParameters.parse(fixedQuery).getValuesByName().entrySet()) {
					String name = fixed.getKey();
					if (!usePar && name.equals("response_mode") && options.getResponseMode() == AuthorizationRequestOptions.ResponseMode.QUERY
							&& fixed.getValue().equals(List.of("query"))) continue;
					if (AuthorizationRequestOptions.isReservedParameter(name) || options.getAdditionalParameters().containsKey(name))
						throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
				}
			} catch (EncodingException invalid) {
				throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
			}
		}
		if (usePar) {
			URI endpoint = metadata.getPushedAuthorizationRequestEndpoint().orElseThrow(() ->
					OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID));
			pushed = pushAuthorizationRequest(metadata, endpoint, query, deadline, grantKey);
			uri = new OAuthRequestWriter().add("client_id", this.clientId).add("request_uri", pushed.requestUri()).appendTo(authorizationEndpoint);
		} else {
			uri = query.appendTo(authorizationEndpoint);
		}
		Instant createdAt = OAuthClock.read(this.clock);
		Instant expiresAt;
		try {
			expiresAt = createdAt.plus(this.pendingAuthorizationLifetime);
		} catch (DateTimeException overflow) {
			throw OAuthConfigurationException.fromReason(OAuthException.Reason.CLOCK_UNAVAILABLE);
		}
		PendingAuthorization pending = new PendingAuthorization(kind, this.issuer, this.clientId, this.redirectUri,
				state, verifier, nonce, requestedScopes, requestedResources, options.getResponseMode(), createdAt,
				expiresAt, options.getApplicationData(),
				this.issuerParameterPolicy == IssuerParameterPolicy.REQUIRED
						|| metadata.isAuthorizationResponseIssuerSupported(), authorizationEndpoint,
				metadata.getTokenEndpoint(), maxAge, acrValues, options.getPrompt().orElse(null),
				grantKey == null ? null : grantKey.sealPending(requireNonNull(this.dpopKeySealer), state, this.pendingAuthorizationLifetime));
		URI safe = AuthorizationServerCache.reduced(authorizationEndpoint);
		ObserverDispatch.dispatch(this.observer, observer -> observer.didBeginAuthorization(safe));
		ClientAssertionPreparation.checkActive(deadline);
		Instant readyAt = OAuthClock.read(this.clock);
		if (readyAt.isBefore(createdAt))
			throw OAuthConfigurationException.fromReason(OAuthException.Reason.CLOCK_UNAVAILABLE);
		if (!readyAt.isBefore(expiresAt))
			throw OAuthValidationException.fromReason(OAuthException.Reason.PENDING_AUTHORIZATION_EXPIRED);
		if (pushed != null) pushed.requireFresh();
		ClientAssertionPreparation.checkActive(deadline);
		return new AuthorizationRedirect(uri, pending, pushed);
	}

	/**
	 * Completes the flow once, returning endpoint tokens, a checked authorization error, a local callback
	 * security rejection, an endpoint client rejection, or a fixed pending-store failure. Metadata, transport,
	 * malformed responses and transient endpoint failures remain exceptions. Clear the pending cookie on every outcome. Atomic consumption and replay behavior are
	 * preserved: local checks precede I/O and an atomic store supplies client-side single use.
	 * @param response parsed callback
	 * @param source browser-bound pending source
	 * @param actualCallbackUri receiving route URI from trusted routing configuration
	 * @return the completion outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull AuthorizationCompletionResult completeAuthorizationResult(@NonNull AuthorizationResponse response,
			@NonNull PendingAuthorizationSource source, @NonNull URI actualCallbackUri) {
		try {
			Deadline deadline = Deadline.fromNow(this.totalDeadline);
			PendingAuthorization pending = checkedPending(response, source, actualCallbackUri, "oauth", deadline);
			if (response.getError().isPresent())
				return AuthorizationCompletionResult.fromAuthorizationError(OAuthEndpointError.fromWireValue(response.getError().orElseThrow()),
						pending.getApplicationData());
			CodeCompletion completion = exchangeCode(response, pending, this::metadata, deadline, Set.of());
			return AuthorizationCompletionResult.fromTokens(completion.payload().toTokenResponse().withApplicationData(pending.getApplicationData()));
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return AuthorizationCompletionResult.fromEndpoint(failure);
		} catch (OAuthValidationException rejection) {
			if (!isLocalCallbackRejection(rejection.getReason())) throw rejection;
			return AuthorizationCompletionResult.fromReason(rejection.getReason());
		} catch (PendingAuthorizationStoreException failure) {
			return AuthorizationCompletionResult.fromStoreFailure(failure.getReason());
		}
	}

	private static boolean isLocalCallbackRejection(OAuthException.@NonNull Reason reason) {
		return switch (reason) {
			case STATE_MISMATCH, BROWSER_BINDING_MISMATCH, PENDING_AUTHORIZATION_INVALID,
				PENDING_AUTHORIZATION_EXPIRED, PENDING_AUTHORIZATION_NOT_FOUND, CLIENT_MISMATCH,
				ISSUER_MISMATCH, ISSUER_MISSING, CALLBACK_URI_MISMATCH, RESPONSE_MODE_MISMATCH -> true;
			default -> false;
		};
	}

	private @NonNull PendingAuthorization checkedPending(@NonNull AuthorizationResponse response, @NonNull PendingAuthorizationSource source,
			@NonNull URI actualCallbackUri, @NonNull String kind, @NonNull Deadline deadline) {
		requireNonNull(response);
		requireNonNull(source);
		requireNonNull(actualCallbackUri);
		PendingAuthorization pending;
		try {
			pending = PendingAuthorizationResolver.resolve(source, response.getState().orElse(""), this.clock, deadline);
			if (!pending.kind().equals(kind) || (pending.sealedKey() != null && !this.requireDpop))
				throw OAuthValidationException.fromReason(OAuthException.Reason.PENDING_AUTHORIZATION_INVALID);
			if (!pending.getClientId().equals(this.clientId))
				throw OAuthValidationException.fromReason(OAuthException.Reason.CLIENT_MISMATCH);
			if (!pending.getIssuer().equals(this.issuer))
				throw OAuthValidationException.fromReason(OAuthException.Reason.ISSUER_MISMATCH);
			if (pending.responseMode() != response.getResponseMode())
				throw OAuthValidationException.fromReason(OAuthException.Reason.RESPONSE_MODE_MISMATCH);
			if (!pending.getRedirectUri().toString().equals(actualCallbackUri.toString()))
				throw OAuthValidationException.fromReason(OAuthException.Reason.CALLBACK_URI_MISMATCH);
			Optional<String> responseIssuer = response.getIssuer();
			if (responseIssuer.isEmpty() && pending.issuerRequired())
				throw OAuthValidationException.fromReason(OAuthException.Reason.ISSUER_MISSING);
			if (responseIssuer.isPresent() && !responseIssuer.orElseThrow().equals(pending.getIssuer()))
				throw OAuthValidationException.fromReason(OAuthException.Reason.ISSUER_MISMATCH);
		} catch (OAuthValidationException rejection) {
			ObserverDispatch.dispatch(this.observer, observer -> observer.didRejectCallback(rejection));
			throw rejection;
		}
		return pending;
	}

	@Nullable DpopKey newProofKey() {
		return this.requireDpop ? DpopKey.generate(secureRandom()) : null;
	}

	private @Nullable DpopKey redemptionKey(@NonNull PendingAuthorization pending) {
		String sealed = pending.sealedKey();
		if (sealed == null) return newProofKey();
		if (this.requireDpop && this.dpopKeySealer != null
				&& DpopKey.openPending(sealed, this.dpopKeySealer, pending.state()) instanceof DpopKeyParseResult.Succeeded restored)
			return restored.getKey();
		throw OAuthValidationException.fromReason(OAuthException.Reason.PENDING_AUTHORIZATION_INVALID);
	}

	private @NonNull CodeCompletion exchangeCode(@NonNull AuthorizationResponse response, @NonNull PendingAuthorization pending,
			@NonNull Function<@NonNull Deadline, @NonNull AuthorizationServerMetadata> metadataSupplier,
			@NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms) {
		String code = response.getCode().orElseThrow(() ->
				OAuthResponseException.fromReason(OAuthException.Reason.CALLBACK_MALFORMED));
		AuthorizationServerMetadata metadata;
		try { metadata = metadataSupplier.apply(deadline); }
		catch (OAuthException failure) { assertionMetadataFailure(OAuthEndpoint.TOKEN, failure, this.observer); throw failure; }
		if (!metadata.getBrowserAuthorizationEndpoint().map(URI::toString).equals(Optional.of(pending.authorizationEndpoint().toString()))
				|| !metadata.getTokenEndpoint().toString().equals(pending.tokenEndpoint().toString()))
			throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_ENDPOINT_DRIFT);
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "authorization_code")
				.add("code", code).add("redirect_uri", pending.getRedirectUri().toString())
				.add("code_verifier", pending.verifier()).resources(pending.resources());
		return new CodeCompletion(tokenPayloadRequest(metadata, form, pending.getRequestedScopes(), deadline, hmacAlgorithms, null, null, redemptionKey(pending), null), code);
	}

	/**
	 * Starts an RFC 8628 device grant. Display the returned instructions to the user and poll the
	 * returned authorization on the application's schedule. No browser callback is required.
	 * @param options optional scopes, resource indicators, and provider parameters
	 * @return device instructions, local expiration or a fixed endpoint rejection
	 * @throws IllegalArgumentException if the Google device profile is enabled and the effective scope set is empty
	 * @throws IllegalStateException if the server has no device authorization endpoint
	 * @since 1.1.0
	 */
	@CheckReturnValue
	public @NonNull DeviceAuthorizationResult beginDeviceAuthorizationResult(@NonNull TokenRequestOptions options) {
		rejectUpgrade(options);
		if (options.getAdditionalParameters().containsKey("device_code"))
			throw new IllegalArgumentException("device_code is reserved for device token polling.");
		Set<String> requestedScopes = options.getScopes().orElse(this.scopes);
		if (this.googleDeviceAuthorizationCompatibility && requestedScopes.isEmpty())
			throw new IllegalArgumentException("Google device authorization requires at least one scope.");
		Deadline deadline = Deadline.fromNow(this.totalDeadline);
		AuthorizationServerMetadata metadata = assertionMetadata(deadline, OAuthEndpoint.DEVICE_AUTHORIZATION);
		return beginDevice(options, metadata, deadline);
	}

	private @NonNull DeviceAuthorizationResult beginDevice(@NonNull TokenRequestOptions options, @NonNull AuthorizationServerMetadata metadata,
			@NonNull Deadline deadline) {
		Set<String> requestedScopes = options.getScopes().orElse(this.scopes);
		if (this.requireDpop) metadata.requireDpopSupport();
		URI endpoint = metadata.getDeviceAuthorizationEndpoint().orElseThrow(() ->
				new IllegalStateException("The authorization server has no device authorization endpoint."));
		Map<String, String> headers = new HashMap<>();
		Map<String, String> authentication = new HashMap<>();
		ClientAssertion assertion = null;
		if (this.googleDeviceAuthorizationCompatibility) {
			authentication.put("client_id", this.clientId);
		} else {
			assertion = prepareAuthentication(new ResourceServerMetadata(this.issuer,
					endpoint, metadata.getTokenEndpointAuthMethodsSupported().orElse(null),
					metadata.getTokenEndpointAuthSigningAlgValuesSupported().orElse(null), metadata.getTokenEndpoint()),
					OAuthEndpoint.DEVICE_AUTHORIZATION, deadline, this.observer);
			if (assertion == null) this.clientAuthentication.apply(this.clientId, headers, authentication);
			else addAssertion(authentication, assertion);
			if (this.clientAuthentication.isUnencodedBasic())
				ObserverDispatch.dispatch(this.observer, OAuthObserver::didUseUnencodedBasic);
		}
		OAuthRequestWriter form = new OAuthRequestWriter().addAll(authentication);
		if (!requestedScopes.isEmpty()) form.add("scope", String.join(" ", new TreeSet<>(requestedScopes)));
		form.resources(options.resourcesOverridden() ? options.getResources() : this.resources)
				.addAll(options.getAdditionalParameters());
		RequestStart start = new RequestStart();
		RawResponse response = send(endpoint, OAuthEndpoint.DEVICE_AUTHORIZATION, ResponseProfile.TOKEN,
				form.body(), headers, deadline, assertion, null, start);
		try {
			if (response.status() != 200) throw TokenResponseParser.error(response, () -> OAuthClock.read(this.clock), this.googleDeviceAuthorizationCompatibility);
			DeviceAuthorization authorization = DeviceAuthorization.parse(this, metadata, requestedScopes, response, start.nanos,
					() -> OAuthClock.read(this.clock));
			ClientAssertionPreparation.checkActive(deadline);
			return authorization.canStartPolling() ? new DeviceAuthorizationResult.Started(authorization)
					: DeviceAuthorizationResult.Expired.INSTANCE;
		} catch (OAuthException failure) {
			ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(OAuthEndpoint.DEVICE_AUTHORIZATION,
					AuthorizationServerCache.reduced(endpoint), failure, response.elapsed()));
			if (failure instanceof OAuthErrorResponseException endpointError && isEndpointRejection(endpointError))
				return new DeviceAuthorizationResult.Rejected(endpointError);
			throw failure;
		}
	}

	@NonNull Deadline devicePollDeadline(@NonNull Duration remaining) {
		return Deadline.fromNow(this.totalDeadline).boundedBy(remaining);
	}

	@NonNull TokenEndpointPayload pollDevicePayload(@NonNull AuthorizationServerMetadata metadata, @NonNull String deviceCode,
			@NonNull Set<@NonNull String> scopes, @NonNull Deadline deadline, HttpExchange.@NonNull Submission submission,
			@NonNull DeviceAuthorization device, OidcTransactionAccess.@Nullable DevicePoll oidc, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmac) {
		AuthorizationServerMetadata current = oidc == null ? assertionMetadata(deadline, OAuthEndpoint.TOKEN) : oidc.metadata(deadline);
		if (!current.getTokenEndpoint().toString().equals(metadata.getTokenEndpoint().toString())
				|| !current.getDeviceAuthorizationEndpoint().map(URI::toString)
						.equals(metadata.getDeviceAuthorizationEndpoint().map(URI::toString)))
			throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_ENDPOINT_DRIFT);
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
				.add("device_code", deviceCode);
		return tokenPayloadRequest(current, form, scopes, deadline, hmac, submission, null, device.grantKey(), device);
	}

	/**
	 * Requests one client-credentials token and returns issued tokens or a fixed endpoint client rejection.
	 * A public client cannot use this grant. Transport, metadata, malformed responses and transient endpoint
	 * failures remain exceptions. Only a valid DPoP nonce challenge permits one resubmission within the original deadline.
	 * @param options scope, resource and safe additional form options
	 * @return the token-request outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull OAuthTokenRequestResult requestClientCredentialsResult(@NonNull TokenRequestOptions options) {
		return requestClientCredentialsResult(options, Deadline.fromNow(this.totalDeadline));
	}

	@NonNull OAuthTokenRequestResult requestClientCredentialsResult(@NonNull TokenRequestOptions options, @NonNull Deadline deadline) {
		try {
			return OAuthTokenRequestResult.fromTokens(requestClientCredentialsTokens(options, deadline));
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return OAuthTokenRequestResult.fromEndpoint(failure);
		}
	}

	/**
	 * Requests a refresh and returns issued tokens or a fixed endpoint client rejection. The caller restricts
	 * scopes to the original grant and retains the old refresh token when no replacement is returned. Transport,
	 * metadata, malformed responses and transient endpoint failures remain exceptions. Only a valid DPoP nonce challenge permits one resubmission within the original deadline.
	 * @param refreshToken current refresh credential
	 * @param options per-request scope and resources
	 * @return the token-request outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull OAuthTokenRequestResult refreshResult(@NonNull RefreshToken refreshToken,
			@NonNull TokenRequestOptions options) {
		return refreshResult(refreshToken, options, Deadline.fromNow(this.totalDeadline), null);
	}

	private @NonNull OAuthTokenRequestResult refreshResult(@NonNull RefreshToken refreshToken, @NonNull TokenRequestOptions options,
			@NonNull Deadline deadline, OidcTransactionAccess.@Nullable RefreshAdmission admission) {
		try {
			return OAuthTokenRequestResult.fromTokens(refreshTokens(refreshToken, options, deadline, admission));
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return OAuthTokenRequestResult.fromEndpoint(failure);
		}
	}

	/**
	 * Sends one RFC 7009 revocation POST and returns acceptance or a fixed endpoint client rejection.
	 * A 200 response also accepts unknown tokens, and its body is ignored. Transport, metadata, malformed responses
	 * and transient endpoint failures remain exceptions. No request is automatically retried.
	 * @param token token to revoke
	 * @param hint token type hint
	 * @return the revocation outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull OAuthRevocationResult revokeResult(@NonNull String token, @NonNull TokenTypeHint hint) {
		return revokeResult(token, hint, Deadline.fromNow(this.totalDeadline), null);
	}

	private @NonNull OAuthRevocationResult revokeResult(@NonNull String token, @NonNull TokenTypeHint hint, @NonNull Deadline deadline, HttpExchange.@Nullable Submission submission) {
		try {
			revokeToken(token, hint, deadline, submission);
			return OAuthRevocationResult.fromSuccess();
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return OAuthRevocationResult.fromEndpoint(failure);
		}
	}

	/**
	 * Presents a token that another party issued as an RFC 7523 JWT bearer grant, and returns issued tokens or a fixed
	 * endpoint client rejection. Two uses are Microsoft Entra's on-behalf-of flow, where an API presents the access token
	 * it received (add {@code requested_token_use=on_behalf_of} as an additional parameter), and redeeming the token of a
	 * {@link OAuthTokenExchangeResult.SecurityTokenIssued} at another authorization server.
	 * <p>
	 * The token is sent to the authorization server of this client, which must be the one that issued the token or one that
	 * is meant to accept it. Revetsec does not compare them. The client's own scopes and resources are not applied: only
	 * what {@code options} names is requested. The server may accept an assertion once, so after
	 * {@link OAuthEndpointError#INVALID_GRANT} get a new one. Transport, metadata, malformed responses and transient
	 * endpoint failures remain exceptions. Only a valid DPoP nonce challenge permits one resubmission within the original deadline.
	 *
	 * @param assertion the token to present; its type is not sent
	 * @param options scope, resource and safe additional form options
	 * @return the token-request outcome
	 * @throws IllegalStateException if this is a public client, before any request is sent
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull OAuthTokenRequestResult requestJwtBearerResult(@NonNull SecurityToken assertion,
			@NonNull TokenRequestOptions options) {
		requireNonNull(assertion);
		requireNonNull(options);
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
				.add("assertion", assertion.value());
		try {
			return OAuthTokenRequestResult.fromTokens(presentedTokenRequest(form, options, null).toTokenResponse());
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return OAuthTokenRequestResult.fromEndpoint(failure);
		}
	}

	/**
	 * Exchanges one token for another (RFC 8693), for example the access token that a caller presented to this API for one
	 * that a second API accepts. Validate the caller's token first; this method does not.
	 * <p>
	 * The token is sent to the authorization server of this client, which must be the one that issued the token or one that
	 * is meant to accept it. Revetsec does not compare them.
	 * <p>
	 * The issued token is released only when the server reports exactly the requested type, or an access token when none
	 * was requested. The client's own scopes and resources are not applied: only what {@code options} names is requested.
	 * Transport, metadata, malformed responses and transient endpoint failures remain exceptions. Nothing is cached.
	 * Only a valid DPoP nonce challenge permits one resubmission within the original deadline. If you cache an issued token, the key must cover the complete subject
	 * token and every target and scope, never only the user.
	 *
	 * @param request the tokens, requested type and audiences
	 * @param options scope, resource and safe additional form options
	 * @return the exchange outcome
	 * @throws IllegalStateException if this is a public client, before any request is sent
	 * @throws IllegalArgumentException if {@code options} has an additional {@code audience} parameter; use
	 *                                  {@link TokenExchangeRequest.Builder#audiences}
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull OAuthTokenExchangeResult requestTokenExchangeResult(@NonNull TokenExchangeRequest request,
			@NonNull TokenRequestOptions options) {
		SecurityTokenType expected = requireNonNull(request).expectedTokenType();
		if (requireNonNull(options).getAdditionalParameters().containsKey("audience"))
			throw new IllegalArgumentException("A token exchange takes its audiences from the request.");
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
		request.writeTo(form);
		try {
			return OAuthTokenExchangeResult.fromPayload(presentedTokenRequest(form, options, expected), expected);
		} catch (OAuthErrorResponseException failure) {
			if (!isEndpointRejection(failure)) throw failure;
			return OAuthTokenExchangeResult.fromEndpoint(failure);
		}
	}

	/** Sends a grant built from a presented token. The client's scopes and resources describe its own sign-in, so they stay out. */
	private @NonNull TokenEndpointPayload presentedTokenRequest(@NonNull OAuthRequestWriter form, @NonNull TokenRequestOptions options,
			@Nullable SecurityTokenType issuedTokenType) {
		rejectUpgrade(options);
		if (this.clientAuthentication.isPublicClient())
			throw new IllegalStateException("A public client cannot present another party's token.");
		Deadline deadline = Deadline.fromNow(this.totalDeadline);
		AuthorizationServerMetadata metadata = assertionMetadata(deadline, OAuthEndpoint.TOKEN);
		options.getScopes().ifPresent(scopes -> {
			if (!scopes.isEmpty()) form.add("scope", String.join(" ", new TreeSet<>(scopes)));
		});
		form.resources(options.getResources()).addAll(options.getAdditionalParameters());
		return tokenPayloadRequest(metadata, form, options.getScopes().orElse(null), deadline, Set.of(), null, issuedTokenType);
	}

	private static boolean isEndpointRejection(@NonNull OAuthErrorResponseException failure) {
		return failure.isEndpointRejection();
	}

	/**
	 * Requests one client-credentials token. A public client cannot use this grant.
	 *
	 * @param options scope, resource and safe additional form options
	 * @return raw token response
	 * @since 1.0.0
	 */
	private @NonNull TokenResponse requestClientCredentialsTokens(@NonNull TokenRequestOptions options, @NonNull Deadline deadline) {
		rejectUpgrade(options);
		if (!supportsClientCredentials())
			throw new IllegalStateException("A public client cannot request client credentials.");
		AuthorizationServerMetadata metadata = assertionMetadata(deadline, OAuthEndpoint.TOKEN);
		Set<String> requestedScopes = options.getScopes().orElse(this.scopes);
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "client_credentials");
		if (!requestedScopes.isEmpty()) form.add("scope", String.join(" ", new TreeSet<>(requestedScopes)));
		form.resources(options.resourcesOverridden() ? options.getResources() : this.resources)
				.addAll(options.getAdditionalParameters());
		return tokenRequest(metadata, form, requestedScopes, deadline);
	}

	/**
	 * Requests a refresh. Only a valid DPoP nonce challenge permits one resubmission within the original deadline. The caller sends only scopes within the original grant; an
	 * absent scope option remains absent. If the response omits a replacement refresh token, retain the old one.
	 *
	 * @param refreshToken the current refresh token
	 * @param options per-request scope and resources
	 * @return raw token response
	 * @since 1.0.0
	 */
	private @NonNull TokenResponse refreshTokens(@NonNull RefreshToken refreshToken, @NonNull TokenRequestOptions options,
			@NonNull Deadline deadline, OidcTransactionAccess.@Nullable RefreshAdmission admission) {
		checkRefresh(refreshToken, options);
		AuthorizationServerMetadata metadata = assertionMetadata(deadline, OAuthEndpoint.TOKEN);
		return refreshPayload(refreshToken, options, metadata, deadline, Set.of(), admission).toTokenResponse();
	}

	private static void rejectUpgrade(@NonNull TokenRequestOptions options) {
		if (options.allowDpopUpgrade()) throw new IllegalArgumentException("DPoP upgrade requires an unbound public refresh grant.");
	}

	private void checkRefresh(@NonNull RefreshToken refreshToken, @NonNull TokenRequestOptions options) {
		requireNonNull(options);
		DpopKey key = refreshToken.getDpopKey().orElse(null);
		if (key != null && !this.requireDpop)
			throw new IllegalArgumentException("A bound refresh token requires an enabled DPoP client.");
		if (this.requireDpop && key == null && this.clientAuthentication.isPublicClient() && !options.allowDpopUpgrade())
			throw new IllegalArgumentException("A public client requires a key or an explicit grant upgrade.");
		if (key != null || !this.requireDpop || !this.clientAuthentication.isPublicClient()) rejectUpgrade(options);
	}

	private @NonNull TokenEndpointPayload refreshPayload(@NonNull RefreshToken refreshToken, @NonNull TokenRequestOptions options,
			@NonNull AuthorizationServerMetadata metadata, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms,
			OidcTransactionAccess.@Nullable RefreshAdmission admission) {
		OAuthRequestWriter form = new OAuthRequestWriter().add("grant_type", "refresh_token")
				.add("refresh_token", refreshToken.getValue());
		options.getScopes().ifPresent(scopes -> {
			if (!scopes.isEmpty()) form.add("scope", String.join(" ", new TreeSet<>(scopes)));
		});
		form.resources(options.getResources()).addAll(options.getAdditionalParameters());
		DpopKey key = refreshToken.getDpopKey().orElse(null);
		return tokenPayloadRequest(metadata, form, options.getScopes().orElse(null), deadline, hmacAlgorithms, admission, null,
				key == null ? newProofKey() : key, null);
	}

	/**
	 * Sends one RFC 7009 revocation POST, with no automatic retry. A 200 body is ignored.
	 *
	 * @param token the token to revoke
	 * @param hint its type hint
	 * @since 1.0.0
	 */
	private void revokeToken(@NonNull String token, @NonNull TokenTypeHint hint, @NonNull Deadline deadline, HttpExchange.@Nullable Submission submission) {
		if (requireNonNull(token).isEmpty()) throw new IllegalArgumentException("A token must not be empty.");
		requireNonNull(hint);
		AuthorizationServerMetadata metadata = assertionMetadata(deadline, OAuthEndpoint.REVOCATION);
		URI endpoint = metadata.getRevocationEndpoint().orElseThrow(() ->
				new IllegalStateException("The authorization server has no revocation endpoint."));
		Map<String, String> headers = new HashMap<>();
		Map<String, String> authentication = new HashMap<>();
		ClientAssertion assertion = prepareAuthentication(new ResourceServerMetadata(this.issuer, endpoint,
				metadata.getRevocationEndpointAuthMethodsSupported().orElse(null), metadata.getRevocationEndpointAuthSigningAlgValuesSupported().orElse(null),
				metadata.getTokenEndpoint()), OAuthEndpoint.REVOCATION, deadline, this.observer);
		if (assertion == null) this.clientAuthentication.apply(this.clientId, headers, authentication);
		else addAssertion(authentication, assertion);
		if (this.clientAuthentication.isUnencodedBasic())
			ObserverDispatch.dispatch(this.observer, OAuthObserver::didUseUnencodedBasic);
		OAuthRequestWriter form = new OAuthRequestWriter().add("token", token)
				.add("token_type_hint", hint.wireValue()).addAll(authentication);
		RawResponse response = send(endpoint, OAuthEndpoint.REVOCATION, ResponseProfile.REVOCATION,
				form.body(), headers, deadline, assertion, submission, null);
		if (response.status() != 200)
			throw TokenResponseParser.error(response, () -> OAuthClock.read(this.clock));
	}

	private @NonNull PushedAuthorizationResponse pushAuthorizationRequest(@NonNull AuthorizationServerMetadata metadata, @NonNull URI endpoint,
			@NonNull OAuthRequestWriter form, @NonNull Deadline deadline, @Nullable DpopKey key) {
		PostResult post = authenticatedPost(metadata, endpoint, OAuthEndpoint.PUSHED_AUTHORIZATION, form, deadline, Set.of(), null, key, null);
		RawResponse response = post.response();
		RequestStart start = post.start();
		try {
			if (!response.isSuccessful()) throw TokenResponseParser.error(response, () -> OAuthClock.read(this.clock));
			PushedAuthorizationResponse pushed = PushedAuthorizationResponse.parse(response, start.nanos);
			pushed.requireFresh();
			return pushed;
		} catch (OAuthException failure) {
			ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(OAuthEndpoint.PUSHED_AUTHORIZATION,
					AuthorizationServerCache.reduced(endpoint), failure, response.elapsed()));
			throw failure;
		}
	}

	private @NonNull TokenResponse tokenRequest(@NonNull AuthorizationServerMetadata metadata, @NonNull OAuthRequestWriter form,
			@Nullable Set<@NonNull String> requestedScopes, @NonNull Deadline deadline) {
		return tokenPayloadRequest(metadata, form, requestedScopes, deadline, Set.of(), null).toTokenResponse();
	}

	private @NonNull TokenEndpointPayload tokenPayloadRequest(@NonNull AuthorizationServerMetadata metadata, @NonNull OAuthRequestWriter form,
			@Nullable Set<@NonNull String> requestedScopes, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms,
			HttpExchange.@Nullable Submission submission) {
		return tokenPayloadRequest(metadata, form, requestedScopes, deadline, hmacAlgorithms, submission, null);
	}

	private @NonNull TokenEndpointPayload tokenPayloadRequest(@NonNull AuthorizationServerMetadata metadata, @NonNull OAuthRequestWriter form,
			@Nullable Set<@NonNull String> requestedScopes, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms,
			HttpExchange.@Nullable Submission submission, @Nullable SecurityTokenType issuedTokenType) {
		return tokenPayloadRequest(metadata, form, requestedScopes, deadline, hmacAlgorithms, submission, issuedTokenType, newProofKey(), null);
	}

	private @NonNull TokenEndpointPayload tokenPayloadRequest(@NonNull AuthorizationServerMetadata metadata, @NonNull OAuthRequestWriter form,
			@Nullable Set<@NonNull String> requestedScopes, @NonNull Deadline deadline, @NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmacAlgorithms,
			HttpExchange.@Nullable Submission submission, @Nullable SecurityTokenType issuedTokenType, @Nullable DpopKey key,
			@Nullable DeviceAuthorization device) {
		URI endpoint = metadata.getTokenEndpoint();
		PostResult post = authenticatedPost(metadata, endpoint, OAuthEndpoint.TOKEN, form, deadline, hmacAlgorithms, submission, key, device);
		RequestStart start = post.start();
		RawResponse response = post.response();
		try {
			TokenEndpointPayload payload = TokenResponseParser.parsePayload(response, requireNonNull(start.instant), start.nanos,
					requestedScopes, () -> OAuthClock.read(this.clock));
			if (issuedTokenType != null) payload.requireIssuedTokenType(issuedTokenType);
			return payload.withKey(key).withClientSecret(hmacAlgorithms.isEmpty() ? null : post.secret());
		} catch (OAuthException failure) {
			URI safe = AuthorizationServerCache.reduced(endpoint);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(
					OAuthEndpoint.TOKEN, safe, failure, response.elapsed()));
			throw failure;
		}
	}

	@NotThreadSafe
	private record PostResult(@NonNull RawResponse response, @NonNull RequestStart start, @Nullable String secret) {
		@Override public @NonNull String toString() { return "PostResult{<redacted>}"; }
	}

	/** Each send starts with the original ordered grant fields, including repeated resource indicators. */
	private @NonNull PostResult authenticatedPost(@NonNull AuthorizationServerMetadata metadata, @NonNull URI endpoint,
			@NonNull OAuthEndpoint kind, @NonNull OAuthRequestWriter grant, @NonNull Deadline deadline,
			@NonNull Set<com.revetsec.jose.@NonNull JwsAlgorithm> hmac, HttpExchange.@Nullable Submission submission,
			@Nullable DpopKey key, @Nullable DeviceAuthorization device) {
		String scope = "";
		String nonce = null;
		if (key != null) {
			metadata.requireDpopSupport();
			this.proofNonces.select(metadata.getTokenEndpoint(), metadata.getPushedAuthorizationRequestEndpoint().orElse(null));
			scope = DpopProofWriter.origin(endpoint);
			nonce = device == null ? null : device.nextNonce();
			if (nonce == null) nonce = this.proofNonces.lookup(scope);
		}
		for (int sendNumber = 1; ; sendNumber++) {
			ClientAssertionPreparation.checkActive(deadline);
			Map<String, String> headers = new HashMap<>();
			Map<String, String> authentication = new HashMap<>();
			ClientAssertion assertion = prepareAuthentication(new ResourceServerMetadata(this.issuer, endpoint,
					metadata.getTokenEndpointAuthMethodsSupported().orElse(null), metadata.getTokenEndpointAuthSigningAlgValuesSupported().orElse(null),
					metadata.getTokenEndpoint()), kind, deadline, this.observer);
			String secret = null;
			if (assertion != null) addAssertion(authentication, assertion);
			else if (kind == OAuthEndpoint.TOKEN)
				secret = this.clientAuthentication.applyForOidc(this.clientId, headers, authentication, hmac);
			else this.clientAuthentication.apply(this.clientId, headers, authentication);
			if (kind == OAuthEndpoint.PUSHED_AUTHORIZATION) authentication.remove("client_id");
			if (this.clientAuthentication.isUnencodedBasic())
				ObserverDispatch.dispatch(this.observer, OAuthObserver::didUseUnencodedBasic);
			String body = grant.copy().addAll(authentication).body();
			if (submission instanceof OidcTransactionAccess.RefreshAdmission admission) {
				admission.admit();
				ClientAssertionPreparation.checkActive(deadline);
			}
			if (key != null) headers.put("DPoP", DpopProofWriter.write(key, "POST", endpoint, this.proofLoopback,
					nonce, null, null, this.clock, secureRandom(), deadline));
			RequestStart start = new RequestStart();
			RawResponse response = send(endpoint, kind, ResponseProfile.TOKEN, body, headers, deadline, assertion, submission, start);
			if (key != null) {
				String received = this.proofNonces.accept(scope, response.headers().map());
				if (sendNumber == 1 && received != null && !received.equals(nonce)
						&& TokenResponseParser.explicitNonceRefusal(response)) {
					if (device != null) device.deferNonce(received);
					else {
						nonce = received;
						continue;
					}
				}
			}
			return new PostResult(response, start, secret);
		}
	}

	/** Set immediately before transport admission on the requesting thread. */
	@NotThreadSafe
	private static final class RequestStart {
		private long nanos;
		private @Nullable Instant instant;
	}

	private @NonNull RawResponse send(@NonNull URI endpoint, @NonNull OAuthEndpoint kind, @NonNull ResponseProfile profile,
			@NonNull String formBody, @NonNull Map<@NonNull String, @NonNull String> headers, @NonNull Deadline deadline,
			@Nullable ClientAssertion assertion, HttpExchange.@Nullable Submission submission, @Nullable RequestStart start) {
		URI safe = AuthorizationServerCache.reduced(endpoint);
		ObserverDispatch.dispatch(this.observer, observer -> observer.willRequestEndpoint(kind, safe));
		long started = System.nanoTime();
		try {
			RawResponse response = this.exchange.executeIfAdmitted(new HttpExchangeRequest(endpoint, profile, formBody, headers,
					Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue(),
					Limits.HTTP_ERROR_BODY_SIZE.getDefaultIntValue(), this.requestTimeout), deadline, submission, () -> {
						Instant now = kind == OAuthEndpoint.TOKEN || assertion != null ? OAuthClock.read(this.clock) : null;
						if (assertion != null) assertion.requireFresh(requireNonNull(now));
						if (start != null) {
							start.instant = now;
							start.nanos = System.nanoTime();
						}
					});
			if (response == null) {
				if (Thread.currentThread().isInterrupted())
					throw OAuthTransportException.fromReason(OAuthException.Reason.INTERRUPTED, null);
				throw new java.util.concurrent.CancellationException("Device poll closed before submission.");
			}
			ObserverDispatch.dispatch(this.observer, observer -> observer.didRequestEndpoint(
					kind, safe, response.status(), response.elapsed()));
			return response;
		} catch (OAuthException failure) {
			Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(kind, safe, failure, elapsed));
			throw failure;
		} catch (HttpExchangeException failure) {
			OAuthException mapped = OAuthHttpErrors.fromExchange(failure);
			Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(kind, safe, mapped, elapsed));
			throw mapped;
		}
	}

	private @NonNull AuthorizationServerMetadata assertionMetadata(@NonNull Deadline deadline, @NonNull OAuthEndpoint role) {
		try { return metadata(deadline); }
		catch (OAuthException failure) { assertionMetadataFailure(role, failure, this.observer); throw failure; }
	}
	void assertionMetadataFailure(@NonNull OAuthEndpoint role, @NonNull OAuthException failure, @NonNull OAuthObserver targetObserver) {
		if (!this.clientAuthentication.usesAssertion()) return;
		useAssertionAudience(targetObserver);
		ObserverDispatch.dispatch(targetObserver, observer -> observer.didFailClientAssertionPreparation(role, failure));
	}
	private void useAssertionAudience(@NonNull OAuthObserver targetObserver) {
		if (this.clientAuthentication.assertionAudience() == ClientAssertionAudience.TOKEN_ENDPOINT)
			ObserverDispatch.dispatch(targetObserver, observer -> observer.didUseClientAssertionAudience(ClientAssertionAudience.TOKEN_ENDPOINT));
	}
	private @Nullable ClientAssertion prepareAuthentication(@NonNull ResourceServerMetadata target,
			@NonNull OAuthEndpoint role, @NonNull Deadline deadline, @NonNull OAuthObserver targetObserver) {
		if (!this.clientAuthentication.usesAssertion()) return null;
		useAssertionAudience(targetObserver);
		try {
			return this.clientAuthentication.isPrivateKeyJwt()
					? ClientAssertionPreparation.prepare(this.clientAuthentication, this.clientId, target, role, this.resourceSettings, secureRandom(), deadline)
					: SuppliedClientAssertion.prepare(this.clientAuthentication, target, role, this.resourceSettings, deadline);
		}
		catch (OAuthException failure) {
			ObserverDispatch.dispatch(targetObserver, observer -> observer.didFailClientAssertionPreparation(role, failure));
			throw failure;
		}
	}
	private void addAssertion(@NonNull Map<@NonNull String, @NonNull String> form, @NonNull ClientAssertion assertion) {
		form.put("client_id", this.clientId);
		form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
		form.put("client_assertion", assertion.value());
	}

	private @NonNull AuthorizationServerMetadata metadata(@NonNull Deadline deadline) {
		return this.staticMetadata != null ? this.staticMetadata : requireNonNull(this.cache).get(deadline);
	}

    record ResourceSettings(@NonNull String issuer, @Nullable AuthorizationServerMetadata metadata, @NonNull HttpExchange exchange,
            @NonNull OutboundUriPolicy policy, boolean allowLoopback, @NonNull Duration requestTimeout, @NonNull Duration totalDeadline, @NonNull Clock clock,
            @NonNull Duration minimumTtl, @NonNull Duration defaultTtl, @NonNull Duration maximumTtl, @NonNull Duration cooldown, @NonNull Duration maximumStaleness) {
        @Override public @NonNull String toString() { return "ResourceSettings{data=<redacted>}"; }
    }
	boolean usesGoogleDeviceAuthorizationCompatibility() { return this.googleDeviceAuthorizationCompatibility; }

    @NonNull ResourceSettings resourceSettings() { return this.resourceSettings; }
    void requireIntrospectionAuthentication(@Nullable Set<@NonNull String> methods) {
        if (this.clientAuthentication.isPublicClient()) throw new IllegalArgumentException("Introspection requires confidential client authentication.");
        if (!this.clientAuthentication.usesAssertion() && methods != null && !methods.contains(this.clientAuthentication.methodName())) throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
    }
    @SuppressWarnings("ReferenceEquality") // Observer delivery deduplicates the same instance, never equal values.
    @NonNull OAuthObserver resourceObserver(@NonNull AccessTokenObserver resource) {
        if (resource == this.observer) return resource;
        return new OAuthObserver() {
            @Override public void willRequestEndpoint(@NonNull OAuthEndpoint kind, @NonNull URI uri) { endpointObservers(resource, o -> o.willRequestEndpoint(kind, uri)); }
            @Override public void didRequestEndpoint(@NonNull OAuthEndpoint kind, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) { endpointObservers(resource, o -> o.didRequestEndpoint(kind, uri, status, elapsed)); }
            @Override public void didFailEndpoint(@NonNull OAuthEndpoint kind, @NonNull URI uri, @NonNull OAuthException failure, @NonNull Duration elapsed) { endpointObservers(resource, o -> o.didFailEndpoint(kind, uri, failure, elapsed)); }
            @Override public void didServeStaleMetadata(@NonNull URI uri, @NonNull Duration remaining) { endpointObservers(resource, o -> o.didServeStaleMetadata(uri, remaining)); }
            @Override public void didUseClientAssertionAudience(@NonNull ClientAssertionAudience audience) { endpointObservers(resource, o -> o.didUseClientAssertionAudience(audience)); }
            @Override public void didFailClientAssertionPreparation(@NonNull OAuthEndpoint kind, @NonNull OAuthException failure) { endpointObservers(resource, o -> o.didFailClientAssertionPreparation(kind, failure)); }
        };
    }
    @SuppressWarnings("ReferenceEquality") // Distinct observer instances each receive the event.
    private void endpointObservers(@NonNull OAuthObserver resource, java.util.function.@NonNull Consumer<@NonNull OAuthObserver> hook) {
        ObserverDispatch.dispatch(this.observer, hook);
        if (resource != this.observer) ObserverDispatch.dispatch(resource, hook);
    }
    @NonNull RawResponse introspectionRequest(@NonNull BearerToken token, @NonNull ResourceServerMetadata target, @NonNull Deadline deadline, @NonNull AccessTokenObserver resource) {
        Map<String, String> headers = new HashMap<>(); Map<String, String> authentication = new HashMap<>();
        URI endpoint = target.endpoint();
        ClientAssertion assertion = prepareAuthentication(target, OAuthEndpoint.INTROSPECTION, deadline, resourceObserver(resource));
        if (assertion == null) this.clientAuthentication.apply(this.clientId, headers, authentication);
        else addAssertion(authentication, assertion);
        if (this.clientAuthentication.isUnencodedBasic()) endpointObservers(resource, OAuthObserver::didUseUnencodedBasic);
        OAuthRequestWriter form = new OAuthRequestWriter().add("token", token.value()).add("token_type_hint", "access_token").addAll(authentication);
        URI safe = AuthorizationServerCache.reduced(endpoint);
        endpointObservers(resource, o -> o.willRequestEndpoint(OAuthEndpoint.INTROSPECTION, safe));
        long started = System.nanoTime();
        try {
            ClientAssertionPreparation.checkReady(assertion, this.clock, deadline);
            RawResponse response = this.exchange.execute(new HttpExchangeRequest(endpoint, ResponseProfile.INTROSPECTION, form.body(), headers,
                    Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue(), Limits.HTTP_ERROR_BODY_SIZE.getDefaultIntValue(), this.requestTimeout), deadline);
            endpointObservers(resource, o -> o.didRequestEndpoint(OAuthEndpoint.INTROSPECTION, safe, response.status(), response.elapsed()));
            return response;
        } catch (OAuthException failure) {
            endpointObservers(resource, o -> o.didFailEndpoint(OAuthEndpoint.INTROSPECTION, safe, failure, Duration.ofNanos(System.nanoTime() - started)));
            throw failure;
		} catch (HttpExchangeException failure) {
            OAuthException mapped = OAuthHttpErrors.fromExchange(failure);
            endpointObservers(resource, o -> o.didFailEndpoint(OAuthEndpoint.INTROSPECTION, safe, mapped, Duration.ofNanos(System.nanoTime() - started)));
            throw mapped;
        }
    }
    void introspectionResponseFailure(@NonNull URI endpoint, @NonNull OAuthException failure, @NonNull Duration elapsed, @NonNull AccessTokenObserver resource) {
        URI safe = AuthorizationServerCache.reduced(endpoint);
        endpointObservers(resource, o -> o.didFailEndpoint(OAuthEndpoint.INTROSPECTION, safe, failure, elapsed));
    }

	boolean supportsClientCredentials() { return !this.clientAuthentication.isPublicClient(); }
	@NonNull Clock clock() { return this.clock; }
	@NonNull Duration totalDeadline() { return this.totalDeadline; }

	// Some JCA providers start cleaner threads at SecureRandom construction. Defer that work until use.
	private @NonNull SecureRandom secureRandom() {
		this.randomLock.lock();
		try {
			if (this.random == null) this.random = new SecureRandom();
			return this.random;
		} finally {
			this.randomLock.unlock();
		}
	}

	private @NonNull String randomBase64Url() {
		byte[] bytes = new byte[32];
		try {
			secureRandom().nextBytes(bytes);
			return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
		} finally {
			Arrays.fill(bytes, (byte) 0);
		}
	}

	static @NonNull String challenge(@NonNull String verifier) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(
					verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
			try {
				return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
			} finally {
				Arrays.fill(digest, (byte) 0);
			}
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException("SHA-256 is unavailable.");
		}
	}

	/**
	 * Redacts client configuration and credentials.
	 *
	 * @return a redacted description
	 * @since 1.0.0
	 */
	@Override
	public @NonNull String toString() { return "OAuthClient{configuration=<redacted>}"; }

	/**
	 * Configures an OAuth client. Building performs validation only: no discovery, HTTP request or new thread.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull String issuer;
		private final @Nullable AuthorizationServerMetadata staticMetadata;
		private @Nullable String clientId;
		private @Nullable ClientAuthentication clientAuthentication;
		private @Nullable URI redirectUri;
		private @NonNull Set<@NonNull String> scopes = Set.of();
		private @NonNull List<@NonNull URI> resources = List.of();
		private @NonNull IssuerParameterPolicy issuerParameterPolicy = IssuerParameterPolicy.METADATA_DRIVEN;
		private boolean requirePkceAdvertised;
		private boolean requirePushedAuthorizationRequests;
		private boolean googleDeviceAuthorizationCompatibility;
		private @NonNull Duration pendingAuthorizationLifetime = Limits.PENDING_STATE_LIFETIME.getDefaultDuration();
		private @Nullable HttpClient httpClient;
		private @NonNull OutboundUriPolicy outboundUriPolicy = OutboundUriPolicy.defaultInstance();
		private @NonNull Duration requestTimeout = Limits.REQUEST_TIMEOUT.getDefaultDuration();
		private @NonNull Duration totalDeadline = Limits.TOTAL_DEADLINE.getDefaultDuration();
		private @NonNull Clock clock = Clock.systemUTC();
		private @NonNull OAuthObserver observer = OAuthObserver.disabledInstance();
		private boolean requireDpop;
		private @Nullable StateSealer dpopKeySealer;

		/** Requires ES256 proofs and DPoP access tokens. Browser flows need a key sealer.
		 * @param value true to require proofs, null or false to disable
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder requireDpop(@Nullable Boolean value) {
			this.requireDpop = Boolean.TRUE.equals(value);
			return this;
		}

		/** Protects pending grant keys in both browser storage modes.
		 * @param value trusted sealer, or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder dpopKeySealer(@Nullable StateSealer value) {
			this.dpopKeySealer = value;
			return this;
		}

		private boolean allowInsecureLoopback;
		private boolean acknowledgeUnpatchedRuntime;
		private @NonNull Duration minimumTimeToLive = Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.getDefaultDuration();
		private @NonNull Duration defaultTimeToLive = Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.getDefaultDuration();
		private @NonNull Duration maximumTimeToLive = Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.getDefaultDuration();
		private @NonNull Duration discoveryCooldown = Limits.DISCOVERY_COOLDOWN.getDefaultDuration();
		private @NonNull Duration discoveryMaximumStaleness = Limits.DISCOVERY_MAXIMUM_STALENESS.getDefaultDuration();

		private Builder(@NonNull String issuer, @Nullable AuthorizationServerMetadata staticMetadata) {
			this.issuer = issuer;
			this.staticMetadata = staticMetadata;
		}

		/**
		 * Sets the client identifier registered with the authorization server.
		 *
		 * @param value nonempty client ID, or null which clears the required setting
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder clientId(@Nullable String value) {
			if (value != null && value.isEmpty()) throw new IllegalArgumentException("A client ID must not be empty.");
			this.clientId = value; return this;
		}

		/**
		 * Sets the client's token-endpoint authentication method.
		 *
		 * @param value one client authentication strategy, or null which clears the required setting
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder clientAuthentication(@Nullable ClientAuthentication value) {
			this.clientAuthentication = value; return this;
		}

		/**
		 * Sets the registered redirect URI for authorization-code flows.
		 *
		 * @param value exact registered code-flow callback URI, or null for token-only clients
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder redirectUri(@Nullable URI value) { this.redirectUri = value; return this; }

		/**
		 * Sets the scopes used when a request has no scope override.
		 *
		 * @param value complete client-default scopes, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder scopes(@Nullable Set<@NonNull String> value) {
			this.scopes = AuthorizationRequestOptions.builder().scopes(value).build().getScopes(); return this;
		}

		/**
		 * Sets the default resource indicators for token requests.
		 *
		 * @param value complete client-default resources, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder resources(@Nullable List<@NonNull URI> value) {
			this.resources = AuthorizationRequestOptions.builder().resources(value).build().getResources(); return this;
		}

		/**
		 * Sets how the callback issuer parameter is required.
		 *
		 * @param value callback issuer policy, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder issuerParameterPolicy(@Nullable IssuerParameterPolicy value) {
			this.issuerParameterPolicy = value == null ? IssuerParameterPolicy.METADATA_DRIVEN : value; return this;
		}

		/**
		 * Requires metadata to advertise S256 before an authorization flow begins.
		 *
		 * @param value whether metadata must advertise S256, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder requirePkceAdvertised(@Nullable Boolean value) { this.requirePkceAdvertised = Boolean.TRUE.equals(value); return this; }

		/**
		 * Requires RFC 9126 pushed authorization requests for every browser authorization. A server that
		 * requires PAR always uses it, regardless of this setting. A failed push ends the operation.
		 * @param value true to require PAR, or null to use the server's requirement (the default)
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder requirePushedAuthorizationRequests(@Nullable Boolean value) {
			this.requirePushedAuthorizationRequests = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Enables Google's conventions for starting this client's device grants. The initial device request sends the
		 * client identifier and scopes without the client secret. Its response can name the verification page
		 * {@code verification_url} and report an exceeded request quota in {@code error_code}.
		 * Configure client-secret POST for the token endpoint and select at least one scope for the grant.
		 * The default uses RFC 8628. Polling follows the same rules with and without this setting.
		 * @param value whether to enable Google compatibility, or null to restore the default
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder googleDeviceAuthorizationCompatibility(@Nullable Boolean value) {
			this.googleDeviceAuthorizationCompatibility = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Sets the lifetime of browser-bound pending authorization.
		 *
		 * @param value pending lifetime from 1 to 60 minutes, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder pendingAuthorizationLifetime(@Nullable Duration value) {
			this.pendingAuthorizationLifetime = value == null ? Limits.PENDING_STATE_LIFETIME.getDefaultDuration() : Limits.PENDING_STATE_LIFETIME.require(value); return this;
		}

		/**
		 * Injects an application-managed HTTP client. It must use Redirect.NEVER and have no Authenticator or
		 * CookieHandler; build rejects noncompliance without sending a request. The application owns injected
		 * TLS/proxy configuration and network egress beyond the URI policy.
		 *
		 * @param value injected client meeting these restrictions, or null for the lazy default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder httpClient(@Nullable HttpClient value) { this.httpClient = value; return this; }

		/**
		 * Sets the policy used to approve outbound endpoint URIs.
		 *
		 * @param value outbound URI policy, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder outboundUriPolicy(@Nullable OutboundUriPolicy value) {
			this.outboundUriPolicy = value == null ? OutboundUriPolicy.defaultInstance() : value; return this;
		}

		/**
		 * Sets the timeout for one HTTP exchange.
		 *
		 * @param value per-request timeout, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder requestTimeout(@Nullable Duration value) {
			this.requestTimeout = value == null ? Limits.REQUEST_TIMEOUT.getDefaultDuration() : Limits.REQUEST_TIMEOUT.require(value); return this;
		}

		/**
		 * Sets the deadline shared by all exchanges in one public call.
		 *
		 * @param value total deadline per public call, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder totalDeadline(@Nullable Duration value) {
			this.totalDeadline = value == null ? Limits.TOTAL_DEADLINE.getDefaultDuration() : Limits.TOTAL_DEADLINE.require(value); return this;
		}

		/**
		 * Sets the clock used for pending state, token expiry and cache freshness.
		 *
		 * @param value clock for token expiry and cache freshness, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder clock(@Nullable Clock value) { this.clock = value == null ? Clock.systemUTC() : value; return this; }

		/**
		 * Sets the observer for bounded OAuth events.
		 *
		 * @param value observer, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder observer(@Nullable OAuthObserver value) {
			this.observer = value == null ? OAuthObserver.disabledInstance() : value; return this;
		}

		/**
		 * Allows plain HTTP to exact loopback hosts for local tests.
		 *
		 * @param value allow plain HTTP to exact loopback hosts for tests, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder allowInsecureLoopback(@Nullable Boolean value) {
			this.allowInsecureLoopback = Boolean.TRUE.equals(value); return this;
		}

		/**
		 * Acknowledges the risk of building on an unpatched runtime.
		 *
		 * @param value explicit acknowledgment of an unpatched runtime, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder acknowledgeUnpatchedRuntime(@Nullable Boolean value) {
			this.acknowledgeUnpatchedRuntime = Boolean.TRUE.equals(value); return this;
		}

		/**
		 * Sets the lowest permitted discovery cache lifetime.
		 *
		 * @param value minimum discovery cache lifetime, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder minimumTimeToLive(@Nullable Duration value) {
			this.minimumTimeToLive = value == null ? Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_MINIMUM_TIME_TO_LIVE.require(value); return this;
		}

		/**
		 * Sets the fallback lifetime when discovery supplies no usable cache lifetime.
		 *
		 * @param value fallback discovery cache lifetime, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder defaultTimeToLive(@Nullable Duration value) {
			this.defaultTimeToLive = value == null ? Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_DEFAULT_TIME_TO_LIVE.require(value); return this;
		}

		/**
		 * Sets the highest permitted discovery cache lifetime.
		 *
		 * @param value maximum discovery cache lifetime, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder maximumTimeToLive(@Nullable Duration value) {
			this.maximumTimeToLive = value == null ? Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.getDefaultDuration() : Limits.DISCOVERY_MAXIMUM_TIME_TO_LIVE.require(value); return this;
		}

		/**
		 * Sets the cooldown after a failed discovery attempt.
		 *
		 * @param value discovery attempt ceiling window, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder discoveryCooldown(@Nullable Duration value) {
			this.discoveryCooldown = value == null ? Limits.DISCOVERY_COOLDOWN.getDefaultDuration() : Limits.DISCOVERY_COOLDOWN.require(value); return this;
		}

		/**
		 * Sets how long after it expires a discovery document may still answer while refetches fail. It answers only
		 * after the provider could not be reached in time or answered 429 or 5xx, and while the next attempt waits or is
		 * under way. Any other failed refetch, such as a 403, a redirect or a document that fails a check, ends its use
		 * at once, and so does a clock that is set back. An endpoint the provider moves during such an outage is
		 * followed late, by at most this long. {@code warmUp()} never accepts an expired document.
		 * A {@link TokenIntrospectionClient} built over this client uses the same setting.
		 *
		 * @param value from zero, which never uses an expired document, to 24 hours; null restores the default, 12 hours
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder discoveryMaximumStaleness(@Nullable Duration value) {
			this.discoveryMaximumStaleness = value == null ? Limits.DISCOVERY_MAXIMUM_STALENESS.getDefaultDuration() : Limits.DISCOVERY_MAXIMUM_STALENESS.require(value); return this;
		}

		/**
		 * Validates configuration and builds without I/O or thread creation.
		 *
		 * @return the client
		 * @since 1.0.0
		 */
		public @NonNull OAuthClient build() {
			if (this.requireDpop && this.redirectUri != null && this.dpopKeySealer == null)
				throw new IllegalStateException("Browser DPoP requires a pending key sealer.");
			return build(Runtime.version());
		}

		@NonNull OAuthClient build(Runtime.@NonNull Version runtimeVersion) {
			RuntimeFloor.require(requireNonNull(runtimeVersion), this.acknowledgeUnpatchedRuntime);
			if (this.clientId == null || this.clientAuthentication == null)
				throw new IllegalStateException("A client ID and client authentication strategy are required.");
			if (this.googleDeviceAuthorizationCompatibility && !this.clientAuthentication.isClientSecretPost())
				throw new IllegalStateException("Google device authorization requires client-secret POST authentication.");
			Limits.requireRequestTimeoutWithinTotalDeadline(this.requestTimeout, this.totalDeadline);
			Limits.requireDiscoveryTimeToLiveOrder(this.minimumTimeToLive, this.defaultTimeToLive,
					this.maximumTimeToLive, this.discoveryCooldown);
			URI issuerUri;
			try { issuerUri = URI.create(this.issuer); }
			catch (IllegalArgumentException malformed) { throw new IllegalArgumentException("The issuer URI is invalid."); }
			if (issuerUri.getRawQuery() != null || issuerUri.getRawFragment() != null)
				throw new IllegalArgumentException("An issuer URI must not have a query or fragment.");
			UriChecks.requirePermitted(issuerUri, this.outboundUriPolicy, this.allowInsecureLoopback);
			if (this.redirectUri != null) requireCallbackUri(this.redirectUri, this.allowInsecureLoopback);
			if (this.staticMetadata != null)
				for (URI endpoint : AuthorizationServerCache.allEndpoints(this.staticMetadata))
					UriChecks.requirePermitted(endpoint, this.outboundUriPolicy, this.allowInsecureLoopback);
			HttpExchange exchange = HttpExchange.fromHttpClient(this.httpClient, this.outboundUriPolicy,
					this.allowInsecureLoopback);
			OAuthClient client = new OAuthClient(this, exchange);
			if (this.googleDeviceAuthorizationCompatibility)
				ObserverDispatch.dispatch(this.observer, OAuthObserver::didEnableGoogleDeviceAuthorizationCompatibility);
			if (this.clientAuthentication.isPrivateKeyJwt() && this.clientAuthentication.assertionAudience() == ClientAssertionAudience.TOKEN_ENDPOINT)
				ObserverDispatch.dispatch(this.observer, observer -> observer.didEnableClientAssertionAudience(ClientAssertionAudience.TOKEN_ENDPOINT));
			if (this.clientAuthentication.isUnencodedBasic())
				ObserverDispatch.dispatch(this.observer, OAuthObserver::didUseUnencodedBasic);
			if (RuntimeFloor.isBelowFloor(runtimeVersion) && this.acknowledgeUnpatchedRuntime)
				ObserverDispatch.dispatch(this.observer,
						observer -> observer.didUseUnpatchedRuntime(runtimeVersion.toString()));
			return client;
		}

		private static void requireCallbackUri(@NonNull URI uri, boolean allowLoopback) {
			String scheme = uri.getScheme();
			String host = uri.getHost();
			int port = uri.getPort();
			if (scheme == null || uri.isOpaque() || host == null || uri.getRawUserInfo() != null
					|| uri.getRawFragment() != null || port == 0 || port > 65_535
					|| !(scheme.equalsIgnoreCase("https") || (scheme.equalsIgnoreCase("http") && allowLoopback
					&& HostClassifier.isPlainHttpLoopbackHost(host))))
				throw new IllegalArgumentException("A redirect URI must be an absolute HTTPS URI with a host, no userinfo "
						+ "or fragment, or an allowed test loopback HTTP URI.");
		}
	}
}
