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

import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.time.Instant;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Parsed token-endpoint fields held inside the OAuth package. OIDC validates the ID token before this object
 * constructs any public token carrier. The raw ID token never enters TokenResponse's safe parameter view.
 */
@Immutable
final class TokenEndpointPayload {
	private final @NonNull String accessToken;
	private final @NonNull String tokenType;
	private final @Nullable Instant expiresAt;
	private final @Nullable String refreshToken;
	private final @Nullable String idToken;
	private final boolean idTokenPresent;
	private final @Nullable String clientSecret;
	private final @Nullable DpopKey key;
	private final @Nullable String scope;
	private final @Nullable Set<@NonNull String> grantedScopes;
	private final @NonNull Instant requestStartedAt;
	private final long requestStartNanos;
	private final @NonNull JsonObject safeParameters;

	TokenEndpointPayload(@NonNull String accessToken, @NonNull String tokenType,
			@Nullable Instant expiresAt, @Nullable String refreshToken, @Nullable String idToken, boolean idTokenPresent,
			@Nullable String scope, @Nullable Set<@NonNull String> grantedScopes,
			@NonNull Instant requestStartedAt, long requestStartNanos, @NonNull JsonObject safeParameters) {
		this(accessToken, tokenType, expiresAt, refreshToken, idToken, idTokenPresent, scope, grantedScopes,
				requestStartedAt, requestStartNanos, safeParameters, null, null);
	}
	private TokenEndpointPayload(@NonNull String accessToken, @NonNull String tokenType, @Nullable Instant expiresAt,
			@Nullable String refreshToken, @Nullable String idToken, boolean idTokenPresent, @Nullable String scope,
			@Nullable Set<@NonNull String> grantedScopes, @NonNull Instant requestStartedAt, long requestStartNanos, @NonNull JsonObject safeParameters, @Nullable String clientSecret, @Nullable DpopKey key) {
		this.key = key;
		this.clientSecret = clientSecret;
		this.accessToken = requireNonNull(accessToken);
		this.tokenType = requireNonNull(tokenType);
		this.expiresAt = expiresAt;
		this.refreshToken = refreshToken;
		this.idToken = idToken; this.idTokenPresent = idTokenPresent;
		this.scope = scope;
		this.grantedScopes = grantedScopes == null ? null : Set.copyOf(grantedScopes);
		this.requestStartedAt = requireNonNull(requestStartedAt);
		this.requestStartNanos = requestStartNanos;
		this.safeParameters = requireNonNull(safeParameters);
	}

	@NonNull TokenEndpointPayload withClientSecret(@Nullable String secret) {
		return secret == null ? this : new TokenEndpointPayload(this.accessToken, this.tokenType, this.expiresAt,
				this.refreshToken, this.idToken, this.idTokenPresent, this.scope, this.grantedScopes, this.requestStartedAt, this.requestStartNanos,
				this.safeParameters, secret, this.key);
	}
	@Nullable String clientSecret() { return this.clientSecret; }
	@Nullable String idToken() { return this.idToken; }
	boolean idTokenPresent() { return this.idTokenPresent; }
	@NonNull String accessToken() { return this.accessToken; }
	@NonNull String tokenType() { return this.tokenType; }
	@Nullable Instant expiresAt() { return this.expiresAt; }
	@Nullable Set<@NonNull String> grantedScopes() { return this.grantedScopes; }

	/**
	 * Refuses the response of a token exchange unless it names exactly the type of token that was asked for. The
	 * {@code token_type} member does not say what was issued: some servers send {@code Bearer} for every kind.
	 */
	void requireIssuedTokenType(@NonNull SecurityTokenType expected) {
		if (!(this.safeParameters.find("issued_token_type").orElse(null) instanceof JsonString issued))
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		if (!issued.getValue().equals(expected.getUri()))
			throw OAuthValidationException.fromReason(OAuthException.Reason.ISSUED_TOKEN_TYPE_MISMATCH);
		// RFC 8693 section 2.2.1: N_A means that the issued token is not an access token.
		if (expected.equals(SecurityTokenType.accessTokenInstance()) && "N_A".equalsIgnoreCase(this.tokenType))
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
	}

	com.revetsec.internal.oauth.OidcTransactionAccess.@NonNull RefreshCompletion oidcCompletion() {
		return new com.revetsec.internal.oauth.OidcTransactionAccess.RefreshCompletion(idToken(), idTokenPresent(), accessToken(),
				tokenType(), this::oidcTokens, clientSecret());
	}

	@NonNull TokenResponse toTokenResponse() {
		if (this.key != null && !this.tokenType.equalsIgnoreCase("DPoP"))
			throw OAuthValidationException.fromReason(OAuthException.Reason.DPOP_TOKEN_REQUIRED);
		return oidcTokens();
	}

	@NonNull TokenEndpointPayload withKey(@Nullable DpopKey effectiveKey) {
		return effectiveKey == null ? this : new TokenEndpointPayload(this.accessToken, this.tokenType, this.expiresAt,
				this.refreshToken, this.idToken, this.idTokenPresent, this.scope, this.grantedScopes, this.requestStartedAt,
				this.requestStartNanos, this.safeParameters, this.clientSecret, effectiveKey);
	}

	// OIDC must retain the latest refresh credential even when the response has the wrong token type.
	@NonNull TokenResponse oidcTokens() {
		return new TokenResponse(new AccessToken(this.accessToken, this.tokenType, this.expiresAt, this.key),
				this.refreshToken == null ? null : this.key == null ? RefreshToken.fromValue(this.refreshToken)
						: RefreshToken.fromValue(this.refreshToken, this.key),
				this.scope, this.grantedScopes, this.requestStartedAt, this.requestStartNanos, this.safeParameters);
	}

	@Override
	public @NonNull String toString() { return "TokenEndpointPayload{credentials=<redacted>}"; }
}
