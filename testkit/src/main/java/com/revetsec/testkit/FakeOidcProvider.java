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

package com.revetsec.testkit;

import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.JwtType;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oauth.PendingAuthorizationStore;
import com.revetsec.oauth.VerifiedAccessToken;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.testkit.InMemoryHttpClient.Reply;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.math.RoundingMode;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;

/**
 * An OpenID provider and authorization server that runs inside a test. Give {@link #getHttpClient()} to your own
 * {@link OidcClient}, OAuth client or access-token validator and keep everything else as in production: the same
 * issuer, the same {@code https} addresses and the same settings. The provider then publishes discovery metadata and a
 * key set, issues codes and signed tokens, and answers UserInfo, introspection, revocation and pushed authorization
 * requests. Nothing is skipped: your client checks each message and creates the proof.
 * <pre>{@code // One provider and one client per test keep tests independent.
 * FakeOidcProvider provider = FakeOidcProvider.fromIssuer("https://login.example.com");
 * App app = new App(provider.getHttpClient());
 *
 * URI login = app.get("/login").redirectLocation();
 * FakeOidcCallback callback = provider.approve(login, JwtClaimsSet.builder().subject("alice").build());
 * assertEquals(200, app.get(callback.getUri()).status());}</pre>
 * <p>
 * <strong>Claims.</strong> Wherever a method takes a {@link JwtClaimsSet}, the same rule applies. The provider fills in
 * the claims that a token of that kind needs, each claim you set replaces the provider's value, and
 * {@link JwtClaimsSet.Builder#claimNull(String)} removes a claim such as {@code nonce} or {@code client_id}. So
 * {@code expiresAt(past)} gives an expired token and {@code audiences(List.of("other"))} one for another audience.
 * A registered claim ({@code iss}, {@code aud}, {@code exp}, {@code iat} or {@code jti}) can be replaced, but not
 * removed.
 * <p>
 * <strong>Passing a token on.</strong> Token exchange (RFC 8693) and the JWT bearer grant (RFC 7523), which Microsoft
 * Entra ID uses for its on-behalf-of flow, accept a currently valid access token of this provider that has a {@code sub},
 * for example one from {@link #issueAccessToken(JwtClaimsSet)}. The answer is an access token with the same {@code sub},
 * for the requested resources and scope, without a refresh token. Token exchange also reads {@code audience}; every other
 * grant ignores that parameter. Any other token is refused, also one of another provider, so a token that your application
 * sends to the wrong server does not pass.
 * <p>
 * <strong>For tests only.</strong> A passing test does not prove that your production registration works. This provider
 * accepts any client ID, any client secret or assertion, any redirect URI and any scope, and lets every client exchange
 * every token. It does not check parameters that only some providers require, such as Entra's
 * {@code requested_token_use=on_behalf_of}. It shows no login or consent page, uses no TLS and is not a browser. Keep one
 * sign-in against your real provider. Never select this class through an application setting; pass the {@code HttpClient}
 * through a constructor instead.
 * <p>
 * <strong>Limits.</strong> At most {@link #MAXIMUM_GRANTS 10,000} unused codes, unexpired access tokens, refresh tokens and
 * unused pushed requests are kept, counted separately. Tokens from the token endpoint live for 300 seconds. A pushed
 * request advertises 60 seconds and stays usable until it is used. Everything is in memory and ends with the instance.
 * Each instance generates its own key, so a second provider with the same issuer issues tokens that your client refuses.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public final class FakeOidcProvider {
	/**
	 * The most codes, access tokens, refresh tokens and pushed requests that one provider keeps, counted separately.
	 *
	 * @since 1.2.0
	 */
	public static final @NonNull Integer MAXIMUM_GRANTS = 10_000;

	private static final @NonNull Duration TOKEN_LIFETIME = Duration.ofSeconds(300);
	private static final long PUSHED_REQUEST_SECONDS = 60;
	private static final @NonNull String REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
	private static final @NonNull String DEFAULT_CLIENT_ID = "test-client";
	private static final @NonNull String IDENTITY_ASSERTION_TYPE = "oauth-id-jag+jwt";
	private static final @NonNull String BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
	private static final @NonNull String TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
	private static final @NonNull String JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
	private static final @NonNull String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
	private static final @NonNull String JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt";
	private static final @NonNull String FORM_MEDIA_TYPE = "application/x-www-form-urlencoded";
	/**
	 * Claims about the ID token or the sign-in, which are not part of the user's profile.
	 */
	private static final @NonNull Set<@NonNull String> PROTOCOL_CLAIMS = Set.of("iss", "aud", "exp", "iat", "nbf",
			"jti", "nonce", "auth_time", "acr", "amr", "azp", "sid", "at_hash", "c_hash", "s_hash");
	/**
	 * Claims that belong to one ID token, so a refreshed ID token gets its own.
	 */
	private static final @NonNull Set<@NonNull String> SINGLE_TOKEN_CLAIMS = Set.of("exp", "iat", "nbf", "jti", "nonce");
	private static final @NonNull Map<@NonNull String, @NonNull Route> ENDPOINT_MEMBERS = Map.of(
			"jwks_uri", Route.KEYS,
			"token_endpoint", Route.TOKEN,
			"userinfo_endpoint", Route.USER_INFO,
			"introspection_endpoint", Route.INTROSPECTION,
			"revocation_endpoint", Route.REVOCATION,
			"pushed_authorization_request_endpoint", Route.PUSHED_AUTHORIZATION);

	private final @NonNull String issuer;
	private final @NonNull Clock clock;
	private final @NonNull ProviderKeys keys;
	private final @NonNull String discoveryJson;
	private final @NonNull String jwksJson;
	private final @NonNull String authorizationEndpoint;
	private final boolean issuerParameterSupported;
	private final @NonNull Map<@NonNull String, @NonNull Route> routes;
	private final @NonNull HttpClient httpClient;
	private final @Nullable TestProofs proofs;
	private final @NonNull SecureRandom random = new SecureRandom();

	private final @NonNull ReentrantLock lock = new ReentrantLock();
	// The collections below are guarded by lock.
	private final @NonNull Map<@NonNull String, @NonNull CodeGrant> codes = new HashMap<>();
	private final @NonNull Map<@NonNull String, @NonNull IssuedAccessToken> accessTokens = new HashMap<>();
	private final @NonNull Map<@NonNull String, @NonNull Grant> refreshTokens = new HashMap<>();
	private final @NonNull Map<@NonNull String, @NonNull RequestParameters> pushedRequests = new HashMap<>();
	private final @NonNull Map<@NonNull OAuthEndpoint, @NonNull Outage> outages = new EnumMap<>(OAuthEndpoint.class);

	/**
	 * Starts a provider for the issuer that your application configures.
	 *
	 * @param issuer the exact issuer, an {@code https} URL without a query, fragment or user information
	 * @return a new builder
	 * @throws NullPointerException     if {@code issuer} is {@code null}
	 * @throws IllegalArgumentException if {@code issuer} is not such a URL
	 * @since 1.2.0
	 */
	public static @NonNull Builder withIssuer(@NonNull String issuer) {
		return new Builder(issuer);
	}

	/**
	 * Returns a provider with every default: the system clock, RS256 and complete discovery metadata.
	 *
	 * @param issuer the exact issuer, an {@code https} URL without a query, fragment or user information
	 * @return a provider with a fresh key
	 * @throws NullPointerException     if {@code issuer} is {@code null}
	 * @throws IllegalArgumentException if {@code issuer} is not such a URL
	 * @since 1.2.0
	 */
	public static @NonNull FakeOidcProvider fromIssuer(@NonNull String issuer) {
		return withIssuer(issuer).build();
	}

	private FakeOidcProvider(@NonNull Builder builder) {
		this.issuer = builder.issuer;
		if (builder.nonceRequired && !builder.dpopRequired) throw new IllegalStateException("Require DPoP to require nonces.");
		this.proofs = builder.dpopRequired ? new TestProofs(builder.nonceRequired) : null;
		this.clock = builder.clock;
		this.keys = ProviderKeys.fromAlgorithm(builder.signingAlgorithm, "testkit-" + randomValue());
		JsonObject metadata = merge(defaultMetadata(this.issuer, builder.signingAlgorithm), builder.metadata);
		if (this.proofs != null) metadata = merge(metadata, JsonObject.builder().put("dpop_signing_alg_values_supported", strings("ES256")).build());
		this.discoveryJson = metadata.toJson();
		this.authorizationEndpoint = text(metadata, "authorization_endpoint").orElse("");
		this.issuerParameterSupported = JsonBoolean.trueInstance().equals(
				metadata.getMembers().get("authorization_response_iss_parameter_supported"));
		this.jwksJson = this.keys.toJwksJson(text(metadata, "issuer").filter(value -> value.contains("{tenantid}"))
				.orElse(null));
		this.routes = routes(this.issuer, metadata);
		this.httpClient = new InMemoryHttpClient(this::handle);
	}

	/**
	 * Returns the issuer that this provider was built with.
	 *
	 * @return the exact issuer
	 * @since 1.2.0
	 */
	public @NonNull String getIssuer() {
		return this.issuer;
	}

	/**
	 * Returns the client that answers this provider's addresses in memory, on the calling thread. It answers the
	 * discovery addresses of the issuer and the key set, token, UserInfo, introspection, revocation and pushed
	 * authorization endpoints that the metadata advertises. Any other address fails with an {@link IOException}, so a
	 * test cannot reach a real provider. The login and logout pages are for browsers: pass the login address to
	 * {@link #approve} or {@link #reject} instead.
	 *
	 * @return the thread-safe client, the same one for every call; it opens no socket
	 * @since 1.2.0
	 */
	public @NonNull HttpClient getHttpClient() {
		return this.httpClient;
	}

	/**
	 * Signs a user in at the login page and returns the callback that the browser brings back.
	 * <p>
	 * The claims describe the user. They go into the ID token and, except for protocol claims such as {@code iss} and
	 * {@code nonce}, into UserInfo. The ID token's defaults are {@code iss}, {@code aud}, {@code iat}, {@code exp},
	 * {@code auth_time} and the request's {@code nonce}. Always set {@code sub}; without it, your client refuses the
	 * token. When a refresh token is redeemed, the new ID token has the same claims, with fresh times and no nonce.
	 *
	 * @param authorizationUri the address your application redirected the browser to
	 * @param claims           the user's claims
	 * @return the browser's callback
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the address is not this provider's login page, its pushed request is unknown or
	 *                                  already used, or it lacks a parameter of an authorization code request with S256
	 *                                  PKCE; the message names the parameter
	 * @throws IllegalStateException    if {@link #MAXIMUM_GRANTS 10,000} codes are unused
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull FakeOidcCallback approve(@NonNull URI authorizationUri, @NonNull JwtClaimsSet claims) {
		requireNonNull(authorizationUri);
		requireNonNull(claims);
		AuthorizationRequest request = authorizationRequest(authorizationUri);
		String code = randomValue();
		CodeGrant grant = new CodeGrant(request, new Grant(request.clientId, request.scope, request.resources,
				claims.toJsonObject(), now()));
		this.lock.lock();
		try {
			requireCapacity(this.codes, "unused codes");
			this.codes.put(code, grant);
		} finally {
			this.lock.unlock();
		}
		return callback(request, "code", code);
	}

	/**
	 * Ends the visit to the login page with an error and returns the callback that the browser brings back. For example,
	 * {@code access_denied} means that the user cancelled, and {@code login_required} that silent sign-in failed.
	 *
	 * @param authorizationUri the address your application redirected the browser to
	 * @param error            the OAuth error code
	 * @return the browser's callback
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if {@code error} is not an OAuth error code, or the address is refused as in
	 *                                  {@link #approve}
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull FakeOidcCallback reject(@NonNull URI authorizationUri, @NonNull String error) {
		requireNonNull(authorizationUri);
		requireErrorCode(error);
		return callback(authorizationRequest(authorizationUri), "error", error);
	}

	/**
	 * Signs a user in through your client, from the redirect to the checked ID token, and returns the proof your client
	 * created. Use it where a test needs an {@link OidcAuthentication} and not the login itself.
	 *
	 * @param client a client for this provider's issuer, built with {@link #getHttpClient()}
	 * @param claims the user's claims, as in {@link #approve}
	 * @return the proof created by {@code client}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the client's login address is refused as in {@link #approve}
	 * @throws IllegalStateException    if the client did not accept the sign-in; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull OidcAuthentication signIn(@NonNull OidcClient client, @NonNull JwtClaimsSet claims) {
		return signIn(client, OidcAuthenticationOptions.builder().build(), claims);
	}

	/**
	 * Signs a user in as {@link #signIn(OidcClient, JwtClaimsSet)} does, with options for the sign-in. This provider does
	 * not act on the options. For example, if they require an {@code acr} value, set that claim.
	 *
	 * @param client  a client for this provider's issuer, built with {@link #getHttpClient()}
	 * @param options the options your application would use
	 * @param claims  the user's claims, as in {@link #approve}
	 * @return the proof created by {@code client}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the client's login address is refused as in {@link #approve}
	 * @throws IllegalStateException    if the client did not accept the sign-in; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull OidcAuthentication signIn(@NonNull OidcClient client, @NonNull OidcAuthenticationOptions options,
			@NonNull JwtClaimsSet claims) {
		requireNonNull(client);
		requireNonNull(options);
		requireNonNull(claims);
		AuthorizationRedirect redirect = client.beginAuthentication(options);
		BrowserBinding browserBinding = BrowserBinding.fresh();
		OneLoginStore store = new OneLoginStore();
		PendingAuthorizationSaveResult saved = redirect.getPendingAuthorization().saveToResult(store, browserBinding);
		if (saved != PendingAuthorizationSaveResult.SAVED)
			throw new IllegalStateException("The pending sign-in was not saved: " + saved + ".");
		FakeOidcCallback callback = approve(redirect.getAuthorizationUri(), claims);
		String query = callback.getUri().getRawQuery();
		AuthorizationResponseParseResult parsed = callback.getFormBody()
				.map(body -> AuthorizationResponse.fromFormBodyResult(body.getBytes(StandardCharsets.US_ASCII),
						List.of(FORM_MEDIA_TYPE), query))
				.orElseGet(() -> AuthorizationResponse.fromQueryStringResult(query));
		if (!(parsed instanceof AuthorizationResponseParseResult.Succeeded accepted))
			throw refused("sign-in", parsed, null);
		OidcAuthenticationResult result = client.completeAuthenticationResult(accepted.getResponse(),
				PendingAuthorizationSource.fromStore(store, browserBinding),
				redirect.getPendingAuthorization().getRedirectUri());
		if (result instanceof OidcAuthenticationResult.Succeeded success)
			return success.getAuthentication();
		throw refused("sign-in", result, reason(result));
	}

	/**
	 * Issues an access token as {@link #issueAccessToken(JwtClaimsSet)} does and has your validator check it. Use it where
	 * a test needs a {@link VerifiedAccessToken} and not the request itself.
	 *
	 * @param validator a validator for this provider's issuer, built with {@link #getHttpClient()}
	 * @param claims    the token's claims; set {@code sub} and the audiences that your API accepts
	 * @return the proof created by {@code validator}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the claims are too large to sign
	 * @throws IllegalStateException    if the validator did not accept the token, in which case the message names its
	 *                                  result and reason, or if {@link #MAXIMUM_GRANTS 10,000} access tokens are unexpired
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull VerifiedAccessToken verifyAccessToken(@NonNull AccessTokenValidator validator,
			@NonNull JwtClaimsSet claims) {
		requireNonNull(validator);
		BearerTokenResult parsed = BearerToken.fromAuthorizationHeaderValuesResult(
				List.of("Bearer " + issueAccessToken(claims)));
		if (!(parsed instanceof BearerTokenResult.Present present))
			throw refused("access token", parsed, null);
		AccessTokenValidationResult result = validator.validateResult(present.getToken());
		if (result instanceof AccessTokenValidationResult.Succeeded success)
			return success.getAccessToken();
		String reason = null;
		if (result instanceof AccessTokenValidationResult.Rejected rejected)
			reason = rejected.getReason() + rejected.getJoseReason().map(detail -> ", " + detail).orElse("");
		else if (result instanceof AccessTokenValidationResult.RejectedEndpoint rejected)
			reason = rejected.getError() + ", " + rejected.getStatus();
		throw refused("access token", result, reason);
	}

	/**
	 * Issues a signed access token with the header type {@code at+jwt} (RFC 9068), for a request to your API. The
	 * defaults are {@code iss}, {@code client_id} ({@code test-client}), {@code iat}, {@code exp} and {@code jti}. Set
	 * {@code sub}, the audiences that your API accepts and, if it needs them, {@code scope} and your own claims.
	 * Introspection reports the token as active until it expires or is revoked, but not before an {@code nbf} time.
	 *
	 * @param claims the token's claims
	 * @return the token, to send as {@code Authorization: Bearer}
	 * @throws NullPointerException     if {@code claims} is {@code null}
	 * @throws IllegalArgumentException if the claims are too large to sign
	 * @throws IllegalStateException    if {@link #MAXIMUM_GRANTS 10,000} access tokens are unexpired
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String issueAccessToken(@NonNull JwtClaimsSet claims) {
		return issueAccessToken(JwtType.ACCESS_TOKEN, claims);
	}

	/**
	 * Issues a signed access token as {@link #issueAccessToken(JwtClaimsSet)} does, with a chosen header type. Some
	 * providers, such as Microsoft Entra ID, send {@link JwtType#JWT}.
	 *
	 * @param type   {@link JwtType#ACCESS_TOKEN} or {@link JwtType#JWT}
	 * @param claims the token's claims
	 * @return the token, to send as {@code Authorization: Bearer}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if {@code type} is another type, or the claims are too large to sign
	 * @throws IllegalStateException    if {@link #MAXIMUM_GRANTS 10,000} access tokens are unexpired
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String issueAccessToken(@NonNull JwtType type, @NonNull JwtClaimsSet claims) {
		requireNonNull(type);
		requireNonNull(claims);
		if (type != JwtType.ACCESS_TOKEN && type != JwtType.JWT)
			throw new IllegalArgumentException("An access token has the type ACCESS_TOKEN or JWT.");
		JsonObject defaults = accessTokenDefaults(DEFAULT_CLIENT_ID).build();
		return issueAccessToken(type, merge(defaults, claims.toJsonObject()), null);
	}

	/**
	 * Issues a signed logout token, the value of the {@code logout_token} field that a provider posts to your back-channel
	 * logout route. The defaults are {@code iss}, {@code iat}, {@code exp}, {@code jti} and {@code events}. Set your client
	 * ID as the audience, and {@code sub}, {@code sid} or both.
	 *
	 * @param claims the token's claims
	 * @return the token
	 * @throws NullPointerException     if {@code claims} is {@code null}
	 * @throws IllegalArgumentException if the claims are too large to sign
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String issueLogoutToken(@NonNull JwtClaimsSet claims) {
		requireNonNull(claims);
		JsonObject defaults = timedDefaults().put("jti", randomValue())
				.put("events", JsonObject.builder().put(BACK_CHANNEL_LOGOUT_EVENT, JsonObject.emptyInstance()).build())
				.build();
		return this.keys.sign(JwtType.JWT.getWireValue(), merge(defaults, claims.toJsonObject()));
	}

	/**
	 * Issues a signed identity assertion (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant-06), for a test of your
	 * own {@code OAuthAuthorizationServer} that accepts them. This provider then plays the identity provider of one of
	 * your customers. The defaults are {@code iss}, {@code iat}, {@code exp} and {@code jti}. Set the user as the subject
	 * and your issuer identifier as the only audience, and the claims {@code client_id}, {@code resource} and
	 * {@code scope}.
	 * <p>
	 * Your server does not fetch keys through {@link #getHttpClient()}. Give the connection this provider's keys with
	 * {@code OAuthIdentityAssertionIssuer.Builder.jwksSource(...)} and a {@code RemoteJwksSource} that has this
	 * {@code HttpClient} and the address {@code getIssuer() + "/jwks"}.
	 * <p>
	 * The token endpoint of this provider neither issues nor accepts such assertions.
	 *
	 * @param claims the assertion's claims
	 * @return the assertion, to send to your token endpoint as {@code assertion}
	 * @throws NullPointerException  if {@code claims} is {@code null}
	 * @throws IllegalStateException if this provider signs with ML-DSA, which such a server refuses
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String issueIdentityAssertion(@NonNull JwtClaimsSet claims) {
		requireNonNull(claims);
		return this.keys.signForeign(IDENTITY_ASSERTION_TYPE, merge(timedDefaults().put("jti", randomValue()).build(), claims.toJsonObject()));
	}

	/**
	 * Makes requests to an endpoint fail as they do when the provider cannot be reached, until {@link #restore()}.
	 * {@link OAuthEndpoint#METADATA} covers discovery and the key set. A client that already holds metadata or keys keeps
	 * using them, so build a new client to test an outage at startup.
	 *
	 * @param endpoint the endpoint: {@code METADATA}, {@code TOKEN}, {@code USERINFO}, {@code INTROSPECTION},
	 *                 {@code REVOCATION} or {@code PUSHED_AUTHORIZATION}
	 * @throws NullPointerException     if {@code endpoint} is {@code null}
	 * @throws IllegalArgumentException if this provider answers no requests at {@code endpoint}
	 * @since 1.2.0
	 */
	public void disconnect(@NonNull OAuthEndpoint endpoint) {
		setOutage(endpoint, Outage.DISCONNECTED);
	}

	/**
	 * Makes an endpoint answer every request with an error, until {@link #restore()}. For example, status 400 with
	 * {@code invalid_grant} refuses a code, and status 503 with {@code temporarily_unavailable} is an outage.
	 *
	 * @param endpoint the endpoint, as in {@link #disconnect}
	 * @param status   the HTTP status, 400 through 599
	 * @param error    the OAuth error code for the JSON body
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if this provider answers no requests at {@code endpoint}, or {@code status} or
	 *                                  {@code error} is not valid
	 * @since 1.2.0
	 */
	public void failRequests(@NonNull OAuthEndpoint endpoint, @NonNull Integer status, @NonNull String error) {
		failRequests(endpoint, status, error, JsonObject.emptyInstance());
	}

	/**
	 * Makes an endpoint fail as {@link #failRequests(OAuthEndpoint, Integer, String)} does, with more members in the JSON
	 * body. For example, Microsoft Entra ID asks an API for a further sign-in with {@code interaction_required} and a
	 * {@code claims} member, a string that itself holds a JSON object.
	 *
	 * @param endpoint the endpoint, as in {@link #disconnect}
	 * @param status   the HTTP status, 400 through 599
	 * @param error    the OAuth error code for the JSON body
	 * @param members  the other members of the body; {@code error} always has the value above
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if this provider answers no requests at {@code endpoint}, or {@code status} or
	 *                                  {@code error} is not valid
	 * @since 1.2.0
	 */
	public void failRequests(@NonNull OAuthEndpoint endpoint, @NonNull Integer status, @NonNull String error,
			@NonNull JsonObject members) {
		requireNonNull(endpoint);
		requireNonNull(members);
		if (requireNonNull(status) < 400 || status > 599)
			throw new IllegalArgumentException("The status must be 400 through 599.");
		setOutage(endpoint, new Outage(status, requireErrorCode(error), members));
	}

	/**
	 * Ends every failure that {@link #disconnect} and {@code failRequests} started.
	 *
	 * @since 1.2.0
	 */
	public void restore() {
		this.lock.lock();
		try {
			this.outages.clear();
		} finally {
			this.lock.unlock();
		}
	}

	/**
	 * Describes this provider without its key, codes, tokens or users.
	 *
	 * @return the redacted description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() {
		return "FakeOidcProvider{issuer=" + this.issuer + ", state=<redacted>}";
	}

	// The login page.

	private @NonNull AuthorizationRequest authorizationRequest(@NonNull URI authorizationUri) {
		String address = withoutQuery(authorizationUri.toString());
		if (this.authorizationEndpoint.isEmpty() || !address.equals(withoutQuery(this.authorizationEndpoint)))
			throw new IllegalArgumentException("The address is not this provider's login page, "
					+ withoutQuery(this.authorizationEndpoint) + ".");
		String query = authorizationUri.getRawQuery();
		RequestParameters parameters = RequestParameters.fromEncodedForm(query == null ? "" : query);
		Optional<String> requestUri = parameters.find("request_uri");
		if (requestUri.isPresent()) {
			RequestParameters pushed;
			this.lock.lock();
			try {
				pushed = this.pushedRequests.remove(requestUri.orElseThrow());
			} finally {
				this.lock.unlock();
			}
			if (pushed == null)
				throw new IllegalArgumentException("The request_uri parameter is unknown or already used.");
			if (!parameters.require("client_id").equals(pushed.require("client_id")))
				throw new IllegalArgumentException("The client_id parameter differs from the pushed request.");
			parameters = pushed;
		}
		return AuthorizationRequest.fromParameters(parameters);
	}

	private @NonNull FakeOidcCallback callback(@NonNull AuthorizationRequest request, @NonNull String name,
			@NonNull String value) {
		Map<String, String> parameters = new LinkedHashMap<>();
		parameters.put(name, value);
		parameters.put("state", request.state);
		if (this.issuerParameterSupported)
			parameters.put("iss", this.issuer);
		String encoded = RequestParameters.toEncodedForm(parameters);
		return request.formPost ? FakeOidcCallback.fromFormPost(request.redirectUri, encoded)
				: FakeOidcCallback.fromQuery(request.redirectUri, encoded);
	}

	// The endpoints.

	private @NonNull Reply handle(@NonNull HttpRequest request, byte @NonNull [] body) throws IOException {
		URI uri = request.uri();
		Route route = this.routes.get(uri.toString());
		if (route == null)
			throw new IOException("This fake provider does not answer " + withoutQuery(uri.toString())
					+ ", and nothing was sent.");
		Outage outage;
		this.lock.lock();
		try {
			outage = this.outages.get(route.endpoint);
		} finally {
			this.lock.unlock();
		}
		if (outage != null && outage.status == null)
			throw new ConnectException("The test disconnected the " + route.endpoint + " endpoint.");
		try {
			if (outage != null)
				return error(route, outage.status, outage.error, outage.members);
			if (!route.methods.contains(request.method()))
				throw new EndpointException(405, "invalid_request");
			return switch (route) {
				case DISCOVERY -> json(200, this.discoveryJson);
				case KEYS -> json(200, this.jwksJson);
				case TOKEN -> token(request, form(request, body));
				case USER_INFO -> userInfo(request);
				case INTROSPECTION -> introspect(form(request, body));
				case REVOCATION -> revoke(form(request, body));
				case PUSHED_AUTHORIZATION -> push(request, form(request, body));
			};
		} catch (TestProofs.Challenge challenge) {
			Map<String, String> headers = new HashMap<>();
			headers.put("cache-control", "no-store");
			headers.put("content-type", "application/json");
			headers.put("dpop-nonce", challenge.nonce);
			if (route == Route.USER_INFO) headers.put("www-authenticate", "DPoP error=\"use_dpop_nonce\"");
			return new Reply(route == Route.USER_INFO ? 401 : 400, headers, "{\"error\":\"use_dpop_nonce\"}");
		} catch (EndpointException failure) {
			if (this.proofs != null && route == Route.USER_INFO && failure.status == 401)
				return new Reply(401, Map.of("www-authenticate", "DPoP error=\"" + failure.error + "\"", "cache-control", "no-store"), "");
			return error(route, failure.status, failure.error, JsonObject.emptyInstance());
		} catch (IllegalStateException | IllegalArgumentException failure) {
			// The test asked for something that this provider cannot do, such as signing a huge claims set. Its
			// transport can only report a failed request.
			throw new IOException(failure.getMessage(), failure);
		}
	}

	private @Nullable String proof(@NonNull HttpRequest request, @Nullable String token) throws TestProofs.Challenge, EndpointException {
		if (this.proofs == null) return null;
		try { return this.proofs.check(request, token, now()); }
		catch (IllegalArgumentException invalid) { throw new EndpointException(token == null ? 400 : 401, "invalid_dpop_proof"); }
	}

	private @NonNull Reply token(@NonNull HttpRequest request, @NonNull RequestParameters form) throws EndpointException, TestProofs.Challenge {
		String key = proof(request, null);
		String clientId = clientId(request, form);
		return switch (required(form, "grant_type")) {
			case "authorization_code" -> redeemCode(form, clientId, key);
			case "refresh_token" -> refresh(form, clientId, key);
			case "client_credentials" -> grantToClient(form, clientId, key);
			case TOKEN_EXCHANGE_GRANT -> exchange(form, clientId, key);
			case JWT_BEARER_GRANT -> redeemAssertion(form, clientId, key);
			default -> throw new EndpointException(400, "unsupported_grant_type");
		};
	}

	private @NonNull Reply redeemCode(@NonNull RequestParameters form, @NonNull String clientId, @Nullable String key) throws EndpointException {
		String code = required(form, "code");
		CodeGrant grant;
		this.lock.lock();
		try {
			grant = this.codes.get(code);
			if (key != null && grant != null && grant.request.binding != null && !key.equals(grant.request.binding))
				throw new EndpointException(400, "invalid_grant");
			this.codes.remove(code);
		} finally {
			this.lock.unlock();
		}
		if (grant == null || !grant.request.clientId.equals(clientId)
				|| !required(form, "redirect_uri").equals(grant.request.redirectUri.toString())
				|| !challenge(required(form, "code_verifier")).equals(grant.request.codeChallenge))
			throw new EndpointException(400, "invalid_grant");
		JsonObject.Builder defaults = idTokenDefaults(grant.grant);
		if (grant.request.nonce != null)
			defaults.put("nonce", grant.request.nonce);
		return tokens(grant.grant.bound(key), form, merge(defaults.build(), grant.grant.claims));
	}

	private @NonNull Reply refresh(@NonNull RequestParameters form, @NonNull String clientId, @Nullable String key) throws EndpointException {
		String refreshToken = required(form, "refresh_token");
		Grant grant;
		this.lock.lock();
		try {
			grant = this.refreshTokens.get(refreshToken);
			if (grant != null && !java.util.Objects.equals(key, grant.binding)) throw new EndpointException(400, "invalid_grant");
			this.refreshTokens.remove(refreshToken);
		} finally {
			this.lock.unlock();
		}
		if (grant == null || !grant.clientId.equals(clientId))
			throw new EndpointException(400, "invalid_grant");
		return tokens(grant, form, merge(idTokenDefaults(grant).build(), without(grant.claims, SINGLE_TOKEN_CLAIMS)));
	}

	private @NonNull Reply grantToClient(@NonNull RequestParameters form, @NonNull String clientId, @Nullable String key)
			throws EndpointException {
		JsonObject subject = JsonObject.builder().put("sub", clientId).build();
		Grant grant = new Grant(clientId, optional(form, "scope"), form.findAll("resource"), subject, now());
		return json(200, tokenResponse(grant.bound(key), form).build().toJson());
	}

	/**
	 * RFC 8693. Section 2.2.2 requires {@code invalid_request} for a token that is not accepted.
	 */
	private @NonNull Reply exchange(@NonNull RequestParameters form, @NonNull String clientId, @Nullable String key) throws EndpointException {
		JsonObject.Builder claims = JsonObject.builder().put("sub", exchangedSubject(form, "subject_token"));
		if (!form.findAll("actor_token").isEmpty())
			claims.put("act", JsonObject.builder().put("sub", exchangedSubject(form, "actor_token")).build());
		String requestedType = optional(form, "requested_token_type");
		if (requestedType != null && !requestedType.equals(ACCESS_TOKEN_TYPE))
			throw new EndpointException(400, "invalid_request");
		return json(200, tokenResponse(presentedGrant(form, clientId, claims).bound(key), form)
				.put("issued_token_type", ACCESS_TOKEN_TYPE).build().toJson());
	}

	private @NonNull JsonValue exchangedSubject(@NonNull RequestParameters form, @NonNull String name)
			throws EndpointException {
		JsonValue subject = presentedSubject(required(form, name));
		if (subject == null || !List.of(ACCESS_TOKEN_TYPE, JWT_TYPE).contains(required(form, name + "_type")))
			throw new EndpointException(400, "invalid_request");
		return subject;
	}

	/**
	 * RFC 7523. Section 3.1 requires {@code invalid_grant} for an assertion that is not accepted.
	 */
	private @NonNull Reply redeemAssertion(@NonNull RequestParameters form, @NonNull String clientId, @Nullable String key)
			throws EndpointException {
		JsonValue subject = presentedSubject(required(form, "assertion"));
		if (subject == null)
			throw new EndpointException(400, "invalid_grant");
		return json(200, tokenResponse(presentedGrant(form, clientId, JsonObject.builder().put("sub", subject)).bound(key), form)
				.build().toJson());
	}

	/**
	 * The subject of a token that a client presents for another one, or {@code null} if the token is not valid now or
	 * names nobody.
	 */
	private @Nullable JsonValue presentedSubject(@NonNull String token) {
		IssuedAccessToken issued = findActive(token);
		return issued == null || issued.claims.find("cnf").isPresent() ? null : issued.claims.find("sub").orElse(null);
	}

	private @NonNull Grant presentedGrant(@NonNull RequestParameters form, @NonNull String clientId,
			JsonObject.@NonNull Builder claims) throws EndpointException {
		return new Grant(clientId, optional(form, "scope"), form.findAll("resource"), claims.build(), now());
	}

	private @NonNull Reply tokens(@NonNull Grant grant, @NonNull RequestParameters form, @NonNull JsonObject idToken)
			throws EndpointException {
		JsonObject.Builder response = tokenResponse(grant, form);
		if (grant.isOpenId())
			response.put("id_token", this.keys.sign(JwtType.JWT.getWireValue(), idToken));
		String refreshToken = randomValue();
		this.lock.lock();
		try {
			requireCapacity(this.refreshTokens, "refresh tokens");
			this.refreshTokens.put(refreshToken, grant);
		} finally {
			this.lock.unlock();
		}
		return json(200, response.put("refresh_token", refreshToken).build().toJson());
	}

	private JsonObject.@NonNull Builder tokenResponse(@NonNull Grant grant, @NonNull RequestParameters form)
			throws EndpointException {
		// Only token exchange defines audience (RFC 8693 section 2.1). With another grant, a provider may ignore it.
		Stream<String> targets = TOKEN_EXCHANGE_GRANT.equals(optional(form, "grant_type"))
				? Stream.of("audience", "resource") : Stream.of("resource");
		List<String> requested = targets.flatMap(name -> form.findAll(name).stream()).toList();
		List<String> audiences = !requested.isEmpty() ? requested
				: !grant.resources.isEmpty() ? grant.resources : List.of(this.issuer);
		String requestedScope = optional(form, "scope");
		String scope = requestedScope == null ? grant.scope : requestedScope;
		JsonObject.Builder claims = accessTokenDefaults(grant.clientId)
				.put("aud", JsonArray.fromElements(audiences.stream().map(JsonString::fromValue).toList()));
		for (String name : List.of("sub", "act"))
			grant.claims.find(name).ifPresent(value -> claims.put(name, value));
		JsonObject.Builder response = JsonObject.builder().put("token_type", grant.binding == null ? "Bearer" : "DPoP")
				.put("expires_in", TOKEN_LIFETIME.toSeconds());
		if (scope != null) {
			claims.put("scope", scope);
			response.put("scope", scope);
		}
		if (grant.binding != null) claims.put("cnf", JsonObject.builder().put("jkt", grant.binding).build());
		return response.put("access_token", issueAccessToken(JwtType.ACCESS_TOKEN, claims.build(), grant));
	}

	private @NonNull String issueAccessToken(@NonNull JwtType type, @NonNull JsonObject claims, @Nullable Grant grant) {
		String token = this.keys.sign(type.getWireValue(), claims);
		this.lock.lock();
		try {
			if (this.accessTokens.size() >= MAXIMUM_GRANTS) {
				Instant now = this.clock.instant();
				this.accessTokens.values().removeIf(issued -> issued.isExpired(now));
			}
			requireCapacity(this.accessTokens, "unexpired access tokens");
			this.accessTokens.put(token, new IssuedAccessToken(claims, grant));
		} finally {
			this.lock.unlock();
		}
		return token;
	}

	private @NonNull Reply userInfo(@NonNull HttpRequest request) throws EndpointException, TestProofs.Challenge {
		String prefix = this.proofs == null ? "Bearer " : "DPoP ";
		var fields = request.headers().allValues("Authorization");
		if (fields.size() != 1 || !fields.get(0).regionMatches(true, 0, prefix, 0, prefix.length()))
			throw new EndpointException(401, "invalid_token");
		String value = fields.get(0).substring(prefix.length()).trim();
		IssuedAccessToken token = findActive(value);
		if (token == null || token.grant == null || !java.util.Objects.equals(token.grant.binding, proof(request, value)))
			throw new EndpointException(401, "invalid_token");
		if (!token.grant.isOpenId())
			throw new EndpointException(403, "insufficient_scope");
		return json(200, merge(JsonObject.emptyInstance(), without(token.grant.claims, PROTOCOL_CLAIMS)).toJson());
	}

	private @NonNull Reply introspect(@NonNull RequestParameters form) throws EndpointException {
		IssuedAccessToken token = findActive(required(form, "token"));
		if (token == null)
			return json(200, JsonObject.builder().put("active", false).build().toJson());
		Map<String, JsonValue> members = new LinkedHashMap<>(token.claims.getMembers());
		for (String name : List.of("exp", "iat", "nbf"))
			// RFC 7662 section 2.2 defines these as whole seconds; a JWT may carry fractions.
			members.computeIfPresent(name, (ignored, value) -> value instanceof JsonNumber number
					? JsonNumber.fromValue(number.getValue().setScale(0, RoundingMode.FLOOR).longValueExact()) : value);
		members.putIfAbsent("token_type", JsonString.fromValue(token.claims.find("cnf").isPresent() ? "DPoP" : "Bearer"));
		members.put("active", JsonBoolean.trueInstance());
		return json(200, JsonObject.fromMembers(members).toJson());
	}

	private @NonNull Reply revoke(@NonNull RequestParameters form) throws EndpointException {
		String token = required(form, "token");
		this.lock.lock();
		try {
			this.accessTokens.remove(token);
			Grant grant = this.refreshTokens.remove(token);
			// RFC 7009 section 2.1: revoking a refresh token also ends the access tokens of its grant.
			if (grant != null)
				this.accessTokens.values().removeIf(issued -> issued.grant == grant);
		} finally {
			this.lock.unlock();
		}
		return new Reply(200, Map.of("cache-control", "no-store"), "");
	}

	private @NonNull Reply push(@NonNull HttpRequest request, @NonNull RequestParameters form) throws EndpointException, TestProofs.Challenge {
		String key = proof(request, null);
		if (key != null && !key.equals(optional(form, "dpop_jkt"))) throw new EndpointException(400, "invalid_dpop_proof");
		if (!form.findAll("request_uri").isEmpty())
			throw new EndpointException(400, "invalid_request");
		String requestUri = REQUEST_URI_PREFIX + randomValue();
		RequestParameters parameters = form.withParameter("client_id", clientId(request, form));
		this.lock.lock();
		try {
			requireCapacity(this.pushedRequests, "unused pushed requests");
			this.pushedRequests.put(requestUri, parameters);
		} finally {
			this.lock.unlock();
		}
		return json(201, JsonObject.builder().put("request_uri", requestUri).put("expires_in", PUSHED_REQUEST_SECONDS)
				.build().toJson());
	}

	private @Nullable IssuedAccessToken findActive(@NonNull String token) {
		Instant now = this.clock.instant();
		this.lock.lock();
		try {
			IssuedAccessToken issued = this.accessTokens.get(token);
			return issued != null && issued.isActive(now) ? issued : null;
		} finally {
			this.lock.unlock();
		}
	}

	private static @NonNull RequestParameters form(@NonNull HttpRequest request, byte @NonNull [] body)
			throws EndpointException {
		String contentType = request.headers().firstValue("Content-Type").orElse("");
		int parameters = contentType.indexOf(';');
		if (!(parameters < 0 ? contentType : contentType.substring(0, parameters)).trim().equalsIgnoreCase(FORM_MEDIA_TYPE))
			throw new EndpointException(400, "invalid_request");
		try {
			return RequestParameters.fromEncodedForm(new String(body, StandardCharsets.UTF_8));
		} catch (IllegalArgumentException malformed) {
			throw new EndpointException(400, "invalid_request");
		}
	}

	/**
	 * The client ID from the form or from HTTP Basic authentication (RFC 6749 section 2.3.1). The secret is not checked.
	 */
	private static @NonNull String clientId(@NonNull HttpRequest request, @NonNull RequestParameters form)
			throws EndpointException {
		String formClientId = optional(form, "client_id");
		if (formClientId != null)
			return formClientId;
		String authorization = request.headers().firstValue("Authorization").orElse("");
		try {
			if (authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
				String pair = new String(Base64.getDecoder().decode(authorization.substring(6).trim()),
						StandardCharsets.UTF_8);
				int colon = pair.indexOf(':');
				if (colon > 0)
					return RequestParameters.decode(pair.substring(0, colon));
			}
		} catch (IllegalArgumentException malformed) {
			throw new EndpointException(401, "invalid_client");
		}
		throw new EndpointException(401, "invalid_client");
	}

	private static @NonNull String required(@NonNull RequestParameters form, @NonNull String name)
			throws EndpointException {
		String value = optional(form, name);
		if (value == null)
			throw new EndpointException(400, "invalid_request");
		return value;
	}

	private static @Nullable String optional(@NonNull RequestParameters form, @NonNull String name)
			throws EndpointException {
		try {
			return form.find(name).orElse(null);
		} catch (IllegalArgumentException repeated) {
			throw new EndpointException(400, "invalid_request");
		}
	}

	private static @NonNull Reply json(@NonNull Integer status, @NonNull String body) {
		return new Reply(status, Map.of("content-type", "application/json", "cache-control", "no-store"), body);
	}

	private static @NonNull Reply error(@NonNull Route route, int status, @NonNull String error,
			@NonNull JsonObject members) {
		Map<String, String> headers = new LinkedHashMap<>();
		headers.put("content-type", "application/json");
		headers.put("cache-control", "no-store");
		if (status == 405)
			headers.put("allow", String.join(", ", route.methods));
		if (status == 401)
			headers.put("www-authenticate", route == Route.USER_INFO ? "Bearer error=\"" + error + "\"" : "Basic");
		return new Reply(status, headers,
				merge(members, JsonObject.builder().put("error", error).build()).toJson());
	}

	// Claims and metadata.

	private JsonObject.@NonNull Builder timedDefaults() {
		Instant now = now();
		return JsonObject.builder().put("iss", this.issuer).put("iat", now.getEpochSecond())
				.put("exp", now.plus(TOKEN_LIFETIME).getEpochSecond());
	}

	private JsonObject.@NonNull Builder accessTokenDefaults(@NonNull String clientId) {
		return timedDefaults().put("client_id", clientId).put("jti", randomValue());
	}

	private JsonObject.@NonNull Builder idTokenDefaults(@NonNull Grant grant) {
		return timedDefaults().put("aud", grant.clientId).put("auth_time", grant.authenticatedAt.getEpochSecond());
	}

	/**
	 * The rule for every claims set and for the metadata: a given member replaces a default, and JSON null removes it.
	 */
	private static @NonNull JsonObject merge(@NonNull JsonObject defaults, @NonNull JsonObject given) {
		Map<String, JsonValue> merged = new LinkedHashMap<>(defaults.getMembers());
		given.getMembers().forEach((name, value) -> {
			if (value instanceof JsonNull)
				merged.remove(name);
			else
				merged.put(name, value);
		});
		return JsonObject.fromMembers(merged);
	}

	private static @NonNull JsonObject without(@NonNull JsonObject claims, @NonNull Set<@NonNull String> names) {
		Map<String, JsonValue> kept = new LinkedHashMap<>(claims.getMembers());
		kept.keySet().removeAll(names);
		return JsonObject.fromMembers(kept);
	}

	private static @NonNull JsonObject defaultMetadata(@NonNull String issuer, @NonNull JwsAlgorithm signingAlgorithm) {
		String base = withoutTrailingSlash(issuer);
		JsonArray clientAuthentication = strings("client_secret_basic", "client_secret_post", "private_key_jwt", "none");
		JsonArray assertionAlgorithms = JsonArray.fromElements(Arrays.stream(JwsAlgorithm.values())
				.map(JwsAlgorithm::getWireValue).filter(name -> !name.startsWith("HS")).map(JsonString::fromValue).toList());
		return JsonObject.builder().put("issuer", issuer)
				.put("authorization_endpoint", base + "/authorize")
				.put("jwks_uri", base + "/jwks")
				.put("token_endpoint", base + "/token")
				.put("token_endpoint_auth_methods_supported", clientAuthentication)
				.put("token_endpoint_auth_signing_alg_values_supported", assertionAlgorithms)
				.put("userinfo_endpoint", base + "/userinfo")
				.put("introspection_endpoint", base + "/introspect")
				.put("introspection_endpoint_auth_methods_supported", clientAuthentication)
				.put("introspection_endpoint_auth_signing_alg_values_supported", assertionAlgorithms)
				.put("revocation_endpoint", base + "/revoke")
				.put("revocation_endpoint_auth_methods_supported", clientAuthentication)
				.put("revocation_endpoint_auth_signing_alg_values_supported", assertionAlgorithms)
				.put("pushed_authorization_request_endpoint", base + "/par")
				.put("end_session_endpoint", base + "/logout")
				.put("response_types_supported", strings("code"))
				.put("response_modes_supported", strings("query", "form_post"))
				.put("grant_types_supported", strings("authorization_code", "refresh_token", "client_credentials",
						TOKEN_EXCHANGE_GRANT, JWT_BEARER_GRANT))
				.put("code_challenge_methods_supported", strings("S256"))
				.put("subject_types_supported", strings("public"))
				.put("id_token_signing_alg_values_supported", strings(signingAlgorithm.getWireValue()))
				.put("prompt_values_supported", strings("none", "login", "consent", "select_account", "create"))
				.put("authorization_response_iss_parameter_supported", true)
				.put("backchannel_logout_supported", true)
				.put("backchannel_logout_session_supported", true)
				.build();
	}

	private static @NonNull Map<@NonNull String, @NonNull Route> routes(@NonNull String issuer,
			@NonNull JsonObject metadata) {
		Map<String, Route> routes = new HashMap<>();
		ENDPOINT_MEMBERS.forEach((member, route) -> text(metadata, member).ifPresent(uri -> routes.put(uri, route)));
		URI uri = URI.create(issuer);
		String origin = uri.getScheme() + "://" + uri.getRawAuthority();
		String path = withoutTrailingSlash(uri.getRawPath());
		// OpenID Connect Discovery 1.0 section 4 appends the name to the issuer; RFC 8414 section 3.1 inserts it
		// before the issuer's path.
		routes.put(withoutTrailingSlash(issuer) + "/.well-known/openid-configuration", Route.DISCOVERY);
		routes.put(origin + "/.well-known/openid-configuration" + path, Route.DISCOVERY);
		routes.put(origin + "/.well-known/oauth-authorization-server" + path, Route.DISCOVERY);
		return Map.copyOf(routes);
	}

	private static @NonNull JsonArray strings(@NonNull String @NonNull ... values) {
		return JsonArray.fromElements(Arrays.stream(values).map(JsonString::fromValue).toList());
	}

	private static @NonNull Optional<@NonNull String> text(@NonNull JsonObject object, @NonNull String name) {
		return object.getMembers().get(name) instanceof JsonString value ? Optional.of(value.getValue()) : Optional.empty();
	}

	private static @NonNull String withoutTrailingSlash(@NonNull String value) {
		return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
	}

	private static @NonNull String withoutQuery(@NonNull String uri) {
		int end = uri.length();
		for (char delimiter : new char[]{'?', '#'}) {
			int index = uri.indexOf(delimiter);
			if (index >= 0)
				end = Math.min(end, index);
		}
		return uri.substring(0, end);
	}

	// Shared helpers.

	private @NonNull Instant now() {
		return Instant.ofEpochSecond(this.clock.instant().getEpochSecond());
	}

	private @NonNull String randomValue() {
		byte[] bytes = new byte[24];
		this.random.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static @NonNull String challenge(@NonNull String verifier) {
		try {
			return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
					.digest(verifier.getBytes(StandardCharsets.US_ASCII)));
		} catch (NoSuchAlgorithmException unavailable) {
			throw new IllegalStateException("This Java runtime has no SHA-256.", unavailable);
		}
	}

	private void setOutage(@NonNull OAuthEndpoint endpoint, @NonNull Outage outage) {
		requireNonNull(endpoint);
		if (Arrays.stream(Route.values()).noneMatch(route -> route.endpoint == endpoint))
			throw new IllegalArgumentException("This provider answers no requests at " + endpoint + ".");
		this.lock.lock();
		try {
			this.outages.put(endpoint, outage);
		} finally {
			this.lock.unlock();
		}
	}

	private static void requireCapacity(@NonNull Map<?, ?> entries, @NonNull String name) {
		if (entries.size() >= MAXIMUM_GRANTS)
			throw new IllegalStateException("This fake provider already holds " + MAXIMUM_GRANTS + " " + name
					+ ". Use one provider per test.");
	}

	/**
	 * Requires the characters that RFC 6749 section 4.1.2.1 allows.
	 */
	private static @NonNull String requireErrorCode(@NonNull String error) {
		requireNonNull(error);
		if (error.isEmpty() || !error.chars().allMatch(c -> c >= 0x20 && c <= 0x7E && c != '"' && c != '\\'))
			throw new IllegalArgumentException("The error must be an OAuth error code, such as access_denied.");
		return error;
	}

	private static @Nullable String reason(@NonNull OidcAuthenticationResult result) {
		if (result instanceof OidcAuthenticationResult.RejectedIdToken rejected)
			return rejected.getReason() + rejected.getJoseReason().map(detail -> ", " + detail).orElse("");
		if (result instanceof OidcAuthenticationResult.RejectedAuthorization rejected)
			return rejected.getReason().toString();
		if (result instanceof OidcAuthenticationResult.RejectedAuthorizationError rejected)
			return rejected.getError().toString();
		if (result instanceof OidcAuthenticationResult.RejectedEndpoint rejected)
			return rejected.getError() + ", " + rejected.getStatus();
		if (result instanceof OidcAuthenticationResult.Failed failed)
			return failed.getReason().toString();
		return null;
	}

	private static @NonNull IllegalStateException refused(@NonNull String message, @NonNull Object result,
			@Nullable String reason) {
		return new IllegalStateException("The application did not accept the " + message + ": "
				+ result.getClass().getSimpleName() + (reason == null ? "" : " (" + reason + ")") + ".");
	}

	private enum Route {
		DISCOVERY(OAuthEndpoint.METADATA, List.of("GET")),
		KEYS(OAuthEndpoint.METADATA, List.of("GET")),
		TOKEN(OAuthEndpoint.TOKEN, List.of("POST")),
		USER_INFO(OAuthEndpoint.USERINFO, List.of("GET", "POST")),
		INTROSPECTION(OAuthEndpoint.INTROSPECTION, List.of("POST")),
		REVOCATION(OAuthEndpoint.REVOCATION, List.of("POST")),
		PUSHED_AUTHORIZATION(OAuthEndpoint.PUSHED_AUTHORIZATION, List.of("POST"));

		private final @NonNull OAuthEndpoint endpoint;
		private final @NonNull List<@NonNull String> methods;

		Route(@NonNull OAuthEndpoint endpoint, @NonNull List<@NonNull String> methods) {
			this.endpoint = endpoint;
			this.methods = methods;
		}
	}

	/**
	 * An endpoint's error reply. It is not a failure of the test.
	 */
	private static final class EndpointException extends Exception {
		private static final long serialVersionUID = 1L;

		private final int status;
		private final @NonNull String error;

		private EndpointException(int status, @NonNull String error) {
			super(error, null, false, false);
			this.status = status;
			this.error = error;
		}
	}

	@Immutable
	private static final class Outage {
		private static final @NonNull Outage DISCONNECTED = new Outage(null, "", JsonObject.emptyInstance());

		private final @Nullable Integer status;
		private final @NonNull String error;
		private final @NonNull JsonObject members;

		private Outage(@Nullable Integer status, @NonNull String error, @NonNull JsonObject members) {
			this.status = status;
			this.error = error;
			this.members = members;
		}
	}

	/**
	 * A checked request to the login page.
	 */
	@Immutable
	private static final class AuthorizationRequest {
		private final @NonNull String clientId;
		private final @NonNull URI redirectUri;
		private final @NonNull String state;
		private final @NonNull String codeChallenge;
		private final @Nullable String binding;
		private final @Nullable String nonce;
		private final @Nullable String scope;
		private final @NonNull List<@NonNull String> resources;
		private final boolean formPost;

		private AuthorizationRequest(@NonNull RequestParameters parameters) {
			requireValue(parameters, "response_type", "code");
			requireValue(parameters, "code_challenge_method", "S256");
			this.clientId = parameters.require("client_id");
			this.redirectUri = redirectUri(parameters.require("redirect_uri"));
			this.state = parameters.require("state");
			this.codeChallenge = parameters.require("code_challenge");
			this.binding = parameters.find("dpop_jkt").orElse(null);
			this.nonce = parameters.find("nonce").orElse(null);
			this.scope = parameters.find("scope").orElse(null);
			this.resources = parameters.findAll("resource");
			String responseMode = parameters.find("response_mode").orElse("query");
			if (!responseMode.equals("query") && !responseMode.equals("form_post"))
				throw new IllegalArgumentException("The response_mode parameter must be query or form_post.");
			this.formPost = responseMode.equals("form_post");
		}

		static @NonNull AuthorizationRequest fromParameters(@NonNull RequestParameters parameters) {
			return new AuthorizationRequest(parameters);
		}

		private static void requireValue(@NonNull RequestParameters parameters, @NonNull String name,
				@NonNull String expected) {
			if (!parameters.require(name).equals(expected))
				throw new IllegalArgumentException("The " + name + " parameter must be " + expected + ".");
		}

		private static @NonNull URI redirectUri(@NonNull String value) {
			try {
				URI uri = URI.create(value);
				if (uri.isAbsolute() && uri.getRawFragment() == null)
					return uri;
			} catch (IllegalArgumentException malformed) {
				// The JDK's message repeats the input.
				throw new IllegalArgumentException("The redirect_uri parameter is not a URI.");
			}
			throw new IllegalArgumentException("The redirect_uri parameter must be an absolute URI without a fragment.");
		}
	}

	/**
	 * What a user, or a client itself, granted. Compared by identity, so tokens can name the grant they came from.
	 */
	@Immutable
	private static final class Grant {
		private final @NonNull String clientId;
		private final @Nullable String scope;
		private final @NonNull List<@NonNull String> resources;
		private final @NonNull JsonObject claims;
		private final @NonNull Instant authenticatedAt;
		private final @Nullable String binding;

		private @NonNull Grant bound(@Nullable String key) {
			return key == null ? this : new Grant(this.clientId, this.scope, this.resources, this.claims, this.authenticatedAt, key);
		}

		private Grant(@NonNull String clientId, @Nullable String scope, @NonNull List<@NonNull String> resources,
				@NonNull JsonObject claims, @NonNull Instant authenticatedAt) {
			this(clientId, scope, resources, claims, authenticatedAt, null);
		}

		private Grant(@NonNull String clientId, @Nullable String scope, @NonNull List<@NonNull String> resources,
				@NonNull JsonObject claims, @NonNull Instant authenticatedAt, @Nullable String binding) {
			this.binding = binding;
			this.clientId = clientId;
			this.scope = scope;
			this.resources = resources;
			this.claims = claims;
			this.authenticatedAt = authenticatedAt;
		}

		private boolean isOpenId() {
			return this.scope != null && List.of(this.scope.split(" ")).contains("openid");
		}
	}

	@Immutable
	private static final class CodeGrant {
		private final @NonNull AuthorizationRequest request;
		private final @NonNull Grant grant;

		private CodeGrant(@NonNull AuthorizationRequest request, @NonNull Grant grant) {
			this.request = request;
			this.grant = grant;
		}
	}

	@Immutable
	private static final class IssuedAccessToken {
		private final @NonNull JsonObject claims;
		private final @Nullable Grant grant;

		private IssuedAccessToken(@NonNull JsonObject claims, @Nullable Grant grant) {
			this.claims = claims;
			this.grant = grant;
		}

		private boolean isExpired(@NonNull Instant now) {
			return !(this.claims.getMembers().get("exp") instanceof JsonNumber expiresAt)
					|| now.getEpochSecond() >= expiresAt.getValue().setScale(0, RoundingMode.FLOOR).longValueExact();
		}

		/**
		 * RFC 7662 section 4 and RFC 7523 section 3: a token is active neither before its time nor after it.
		 */
		private boolean isActive(@NonNull Instant now) {
			return !isExpired(now) && !(this.claims.getMembers().get("nbf") instanceof JsonNumber notBefore
					&& now.getEpochSecond() < notBefore.getValue().setScale(0, RoundingMode.CEILING).longValueExact());
		}
	}

	/**
	 * Holds the one pending sign-in of {@link #signIn(OidcClient, OidcAuthenticationOptions, JwtClaimsSet)}. The client
	 * checks the expiry itself.
	 */
	@ThreadSafe
	private static final class OneLoginStore implements PendingAuthorizationStore {
		private final @NonNull AtomicReference<@Nullable List<@NonNull String>> entry = new AtomicReference<>();

		@Override
		public @NonNull PendingAuthorizationSaveResult save(@NonNull String browserBinding, @NonNull String state,
				@NonNull String opaqueRecord, @NonNull Instant expiresAt, @NonNull Duration remaining) {
			return this.entry.compareAndSet(null, List.of(browserBinding, state, opaqueRecord))
					? PendingAuthorizationSaveResult.SAVED : PendingAuthorizationSaveResult.CAPACITY_REFUSED;
		}

		@Override
		public @NonNull Optional<@NonNull String> consume(@NonNull String browserBinding, @NonNull String state,
				@NonNull Duration remaining) {
			List<String> saved = this.entry.get();
			if (saved == null || !saved.subList(0, 2).equals(List.of(browserBinding, state))
					|| !this.entry.compareAndSet(saved, null))
				return Optional.empty();
			return Optional.of(saved.get(2));
		}
	}

	/**
	 * Configures a {@link FakeOidcProvider}.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull String issuer;
		private @NonNull Clock clock = Clock.systemUTC();
		private boolean dpopRequired;
		private boolean nonceRequired;

		/** Requires checked ES256 proofs for PAR, token requests and UserInfo. Use a fresh fixture per test.
		 * @param value true to require proofs, false or null to disable
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder requireDpop(@Nullable Boolean value) { this.dpopRequired = Boolean.TRUE.equals(value); return this; }

		/** Challenges missing or stale proof nonces. Enable DPoP before building.
		 * @param value true to require a nonce, false or null to disable
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder requireDpopNonce(@Nullable Boolean value) { this.nonceRequired = Boolean.TRUE.equals(value); return this; }
		private @NonNull JwsAlgorithm signingAlgorithm = JwsAlgorithm.RS256;
		private @NonNull JsonObject metadata = JsonObject.emptyInstance();

		private Builder(@NonNull String issuer) {
			this.issuer = requireIssuer(issuer);
		}

		/**
		 * Sets the clock for token times. Give the same clock to your clients, and move it to test expiry. Moving it also
		 * expires the discovery documents and key sets that clients cache. A client fetches a discovery document at most
		 * twice in 30 seconds of real time, so build a new client if a test moves the clock by several hours more than once.
		 *
		 * @param value the clock, or {@code null} for the system clock
		 * @return this builder
		 * @since 1.2.0
		 */
		@CanIgnoreReturnValue
		public @NonNull Builder clock(@Nullable Clock value) {
			this.clock = value == null ? Clock.systemUTC() : value;
			return this;
		}

		/**
		 * Sets the algorithm that signs every token and that the metadata advertises for ID tokens.
		 *
		 * @param value an algorithm that {@link com.revetsec.jose.JwsSigner} supports, or {@code null} for RS256
		 * @return this builder
		 * @throws IllegalArgumentException if this provider cannot sign with the algorithm
		 * @since 1.2.0
		 */
		@CanIgnoreReturnValue
		public @NonNull Builder signingAlgorithm(@Nullable JwsAlgorithm value) {
			this.signingAlgorithm = value == null ? JwsAlgorithm.RS256 : ProviderKeys.requireSupported(value);
			return this;
		}

		/**
		 * Replaces discovery metadata members, so that the provider looks like yours. A member given here replaces the
		 * default, and JSON {@code null} removes it. The provider answers at the endpoint addresses given here. For
		 * Microsoft Entra ID's shared issuers, set {@code issuer} to the template that Entra publishes; the provider then
		 * adds it to the published key too, as Entra does.
		 *
		 * @param value the members to replace, or {@code null} for none
		 * @return this builder
		 * @since 1.2.0
		 */
		@CanIgnoreReturnValue
		public @NonNull Builder metadata(@Nullable JsonObject value) {
			this.metadata = value == null ? JsonObject.emptyInstance() : value;
			return this;
		}

		/**
		 * Returns a provider with a fresh key pair and no users, codes or tokens.
		 *
		 * @return the thread-safe provider
		 * @throws IllegalStateException if this Java runtime cannot generate a key for the signing algorithm
		 * @since 1.2.0
		 */
		@CheckReturnValue
		public @NonNull FakeOidcProvider build() {
			return new FakeOidcProvider(this);
		}

		private static @NonNull String requireIssuer(@NonNull String issuer) {
			requireNonNull(issuer);
			URI uri;
			try {
				uri = URI.create(issuer);
			} catch (IllegalArgumentException malformed) {
				throw invalidIssuer();
			}
			if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
					|| uri.getRawQuery() != null || uri.getRawFragment() != null)
				throw invalidIssuer();
			return issuer;
		}

		private static @NonNull IllegalArgumentException invalidIssuer() {
			return new IllegalArgumentException(
					"The issuer must be an https URL without a query, fragment or user information.");
		}
	}
}
