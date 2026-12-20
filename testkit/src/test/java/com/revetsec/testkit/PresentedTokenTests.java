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

import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.JwtType;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.OAuthTokenExchangeResult;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.SecurityToken;
import com.revetsec.oauth.SecurityTokenType;
import com.revetsec.oauth.TokenExchangeRequest;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.TokenResponse;
import com.revetsec.oauth.TokenTypeHint;
import com.revetsec.oauth.VerifiedAccessToken;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.revetsec.testkit.TestApplication.ISSUER;
import static com.revetsec.testkit.TestApplication.START;

/**
 * An API that passes its caller's token on to a second API, through a real OAuth client, with either grant.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class PresentedTokenTests {
	private static final String API = "https://api.example.com";
	private static final String SECOND_API = "https://billing.example.com";
	private static final String CLAIMS_CHALLENGE = "{\"access_token\":{\"acrs\":{\"essential\":true,\"value\":\"c1\"}}}";

	private final TestApplication app = new TestApplication();
	private final FakeOidcProvider provider = this.app.provider();
	private final OAuthClient client = client(ClientAuthentication.fromClientSecretPost("any"));
	private final AccessTokenValidator secondApi = JwtAccessTokenValidator.withIssuer(ISSUER)
			.expectedAudiences(Set.of(SECOND_API)).clock(this.app.clock()).httpClient(this.provider.getHttpClient()).build();

	private @NonNull OAuthClient client(@NonNull ClientAuthentication authentication) {
		return OAuthClient.withIssuer(ISSUER).clientId("api").clientAuthentication(authentication)
				.scopes(Set.of("unrelated")).httpClient(this.provider.getHttpClient()).clock(this.app.clock()).build();
	}

	private static @NonNull JwtClaimsSet caller() {
		return JwtClaimsSet.builder().subject("alice").audiences(List.of(API)).claim("scope", "orders:read").build();
	}

	private static @NonNull SecurityToken token(@NonNull String value) {
		return SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), value);
	}

	private static @NonNull TokenRequestOptions secondApiOptions() {
		return TokenRequestOptions.builder().scopes(Set.of("invoices:read")).resources(List.of(URI.create(SECOND_API))).build();
	}

	private @NonNull VerifiedAccessToken accepted(@NonNull TokenResponse tokens) {
		Assertions.assertTrue(tokens.getRefreshToken().isEmpty());
		BearerToken bearer = Assertions.assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(
				List.of("Bearer " + tokens.getAccessToken().getValue()))).getToken();
		return Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class,
				this.secondApi.validateResult(bearer)).getAccessToken();
	}

	@Test
	void theJwtBearerGrantGivesATokenForTheSecondApi() {
		TokenRequestOptions onBehalfOf = TokenRequestOptions.builder().scopes(Set.of("invoices:read"))
				.resources(List.of(URI.create(SECOND_API)))
				.additionalParameters(Map.of("requested_token_use", "on_behalf_of")).build();
		VerifiedAccessToken token = accepted(Assertions.assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
				this.client.requestJwtBearerResult(token(this.provider.issueAccessToken(caller())), onBehalfOf)).getTokens());

		Assertions.assertEquals("alice", token.getSubject().orElseThrow());
		Assertions.assertEquals("api", token.getClientId().orElseThrow());
		Assertions.assertEquals(Set.of("invoices:read"), token.getScopes());
	}

	@Test
	void tokenExchangeNamesTheUserTheActorAndEveryTarget() {
		TokenExchangeRequest request = TokenExchangeRequest
				.withSubjectToken(token(this.provider.issueAccessToken(caller())))
				.actorToken(SecurityToken.fromValue(SecurityTokenType.fromUri("urn:ietf:params:oauth:token-type:jwt"),
						this.provider.issueAccessToken(JwtClaimsSet.builder().subject("api-workload").build())))
				.requestedTokenType(SecurityTokenType.accessTokenInstance()).audiences(List.of("billing")).build();
		VerifiedAccessToken token = accepted(Assertions.assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class,
				this.client.requestTokenExchangeResult(request, secondApiOptions())).getTokens());

		Assertions.assertEquals("alice", token.getSubject().orElseThrow());
		Assertions.assertEquals("api", token.getClientId().orElseThrow());
		Assertions.assertEquals(List.of("billing", SECOND_API), token.getAudiences());
		Assertions.assertEquals(Set.of("invoices:read"), token.getScopes());
		Assertions.assertEquals(JsonObject.builder().put("sub", "api-workload").build(),
				token.getClaims().getMembers().get("act"));
	}

	@Test
	void aTokenThatTheProviderWouldNotAcceptIsRefused() {
		String revoked = this.provider.issueAccessToken(caller());
		this.client.revokeResult(revoked, TokenTypeHint.ACCESS_TOKEN);
		for (String refused : List.of(revoked, this.app.provider().issueAccessToken(caller()), "not-a-token",
				this.provider.issueAccessToken(JwtClaimsSet.builder().subject("alice").expiresAt(START).build()),
				this.provider.issueAccessToken(JwtClaimsSet.builder().subject("alice").notBefore(START.plusSeconds(1)).build()),
				this.provider.issueAccessToken(JwtClaimsSet.builder().audiences(List.of(API)).build()))) {
			Assertions.assertEquals(OAuthEndpointError.INVALID_GRANT, Assertions.assertInstanceOf(
					OAuthTokenRequestResult.Rejected.class,
					this.client.requestJwtBearerResult(token(refused), secondApiOptions())).getError());
			Assertions.assertEquals(OAuthEndpointError.INVALID_REQUEST, exchangeError(
					TokenExchangeRequest.withSubjectToken(token(refused)).build()));
			Assertions.assertEquals(OAuthEndpointError.INVALID_REQUEST, exchangeError(TokenExchangeRequest
					.withSubjectToken(token(this.provider.issueAccessToken(caller()))).actorToken(token(refused)).build()));
		}
	}

	@Test
	void aTokenIsAcceptedFromItsNotBeforeTime() {
		String token = this.provider.issueAccessToken(JwtClaimsSet.builder().subject("alice")
				.notBefore(START.plusSeconds(1)).build());
		this.app.advance(Duration.ofSeconds(1));
		Assertions.assertEquals("alice", accepted(Assertions.assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
				this.client.requestJwtBearerResult(token(token), secondApiOptions())).getTokens()).getSubject().orElseThrow());
		Assertions.assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class, this.client.requestTokenExchangeResult(
				TokenExchangeRequest.withSubjectToken(token(token)).build(), secondApiOptions()));
	}

	@Test
	void onlyTokenExchangeReadsTheAudienceParameter() {
		TokenRequestOptions named = TokenRequestOptions.builder().additionalParameters(Map.of("audience", SECOND_API)).build();
		for (OAuthTokenRequestResult result : List.of(this.client.requestClientCredentialsResult(named),
				this.client.requestJwtBearerResult(token(this.provider.issueAccessToken(caller())), named))) {
			String issued = Assertions.assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, result).getTokens()
					.getAccessToken().getValue();
			String payload = new String(Base64.getUrlDecoder().decode(issued.split("\\.")[1]), StandardCharsets.UTF_8);
			Assertions.assertEquals("[\"" + ISSUER + "\"]",
					JsonReader.readObject(payload).find("aud").orElseThrow().toJson());
		}
	}

	@Test
	void onlyAccessTokensAreExchanged() {
		String valid = this.provider.issueAccessToken(caller());
		Assertions.assertEquals(OAuthEndpointError.INVALID_REQUEST, exchangeError(TokenExchangeRequest
				.withSubjectToken(SecurityToken.fromValue(SecurityTokenType.idTokenInstance(), valid)).build()));
		Assertions.assertEquals(OAuthEndpointError.INVALID_REQUEST, exchangeError(TokenExchangeRequest
				.withSubjectToken(token(valid)).requestedTokenType(SecurityTokenType.idTokenInstance()).build()));
	}

	private @NonNull OAuthEndpointError exchangeError(@NonNull TokenExchangeRequest request) {
		return Assertions.assertInstanceOf(OAuthTokenExchangeResult.Rejected.class,
				this.client.requestTokenExchangeResult(request, secondApiOptions())).getError();
	}

	@Test
	void aClaimsChallengeReachesTheApplication() {
		this.provider.failRequests(OAuthEndpoint.TOKEN, 400, "interaction_required", JsonObject.builder()
				.put("claims", CLAIMS_CHALLENGE).put("error", "ignored").build());
		OAuthTokenRequestResult.Rejected rejected = Assertions.assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
				this.client.requestJwtBearerResult(token(this.provider.issueAccessToken(caller())), secondApiOptions()));
		Assertions.assertEquals(OAuthEndpointError.INTERACTION_REQUIRED, rejected.getError());
		Assertions.assertEquals(CLAIMS_CHALLENGE, rejected.getClaimsChallenge().orElseThrow());

		this.provider.failRequests(OAuthEndpoint.TOKEN, 400, "interaction_required");
		Assertions.assertTrue(Assertions.assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
				this.client.requestJwtBearerResult(token("any"), secondApiOptions())).getClaimsChallenge().isEmpty());
	}

	@Test
	void aSecondProviderPlaysThePlatformThatIdentifiesTheClient() {
		String audience = "api://AzureADTokenExchange";
		FakeOidcProvider platform = FakeOidcProvider.withIssuer("https://platform.example.net").clock(this.app.clock()).build();
		JwtClaimsSet workload = JwtClaimsSet.builder().subject("system:serviceaccount:shop:api").audiences(List.of(audience)).build();
		OAuthClient identified = client(ClientAuthentication.fromClientAssertion(
				remaining -> platform.issueAccessToken(JwtType.JWT, workload), audience));
		VerifiedAccessToken token = accepted(Assertions.assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, identified
				.requestJwtBearerResult(token(this.provider.issueAccessToken(caller())), secondApiOptions())).getTokens());
		Assertions.assertEquals("api", token.getClientId().orElseThrow());
		Assertions.assertEquals(JsonString.fromValue("alice"), token.getClaims().getMembers().get("sub"));

		OAuthClient wrongAudience = client(ClientAuthentication.fromClientAssertion(
				remaining -> platform.issueAccessToken(JwtType.JWT, caller()), audience));
		Assertions.assertThrows(OAuthException.class, () -> wrongAudience.requestJwtBearerResult(
				token(this.provider.issueAccessToken(caller())), secondApiOptions()));
	}
}
