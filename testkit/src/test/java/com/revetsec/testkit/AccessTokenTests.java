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
import com.revetsec.json.JsonString;
import com.revetsec.oauth.AccessTokenCompatibilityMode;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.OAuthRevocationResult;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.TokenIntrospectionClient;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.TokenResponse;
import com.revetsec.oauth.TokenTypeHint;
import com.revetsec.oauth.VerifiedAccessToken;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static com.revetsec.testkit.TestApplication.ISSUER;
import static com.revetsec.testkit.TestApplication.START;

/**
 * Sends the provider's access tokens to a real JWT validator and a real introspection client, and requests tokens
 * with a real OAuth client.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class AccessTokenTests {
	private static final String API = "https://api.example.com";

	private final TestApplication app = new TestApplication();
	private final FakeOidcProvider provider = this.app.provider();
	private final OAuthClient client = OAuthClient.withIssuer(ISSUER).clientId("service")
			.clientAuthentication(ClientAuthentication.fromClientSecretPost("any")).scopes(Set.of("orders:read"))
			.resources(List.of(URI.create(API))).httpClient(this.provider.getHttpClient()).clock(this.app.clock()).build();
	private final AccessTokenValidator jwt = jwtBuilder(this.provider).build();
	private final AccessTokenValidator introspection = TokenIntrospectionClient.withOAuthClient(this.client)
			.expectedAudiences(Set.of(API)).build();

	private JwtAccessTokenValidator.@NonNull Builder jwtBuilder(@NonNull FakeOidcProvider source) {
		return JwtAccessTokenValidator.withIssuer(ISSUER).expectedAudiences(Set.of(API)).clock(this.app.clock())
				.httpClient(source.getHttpClient());
	}

	private static JwtClaimsSet.@NonNull Builder claims() {
		return JwtClaimsSet.builder().subject("alice").audiences(List.of(API)).claim("scope", "orders:read");
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> bothValidatorsAcceptAndRefuseTheSameTokens() {
		return Map.of("JWT", this.jwt, "introspection", this.introspection).entrySet().stream().map(entry ->
				DynamicTest.dynamicTest(entry.getKey(), () -> {
					AccessTokenValidator validator = entry.getValue();
					VerifiedAccessToken token = this.provider.verifyAccessToken(validator, claims().claim("team", "blue").build());
					Assertions.assertEquals("alice", token.getSubject().orElseThrow());
					Assertions.assertEquals("test-client", token.getClientId().orElseThrow());
					Assertions.assertEquals(Set.of("orders:read"), token.getScopes());
					Assertions.assertEquals(JsonString.fromValue("blue"), token.getClaims().getMembers().get("team"));

					for (JwtClaimsSet wrong : List.of(claims().audiences(List.of("other")).build(),
							claims().issuer("https://other.example.com").build(),
							claims().expiresAt(START.minusSeconds(600)).build(),
							JwtClaimsSet.builder().subject("alice").build()))
						Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class,
								validator.validateResult(bearer(this.provider.issueAccessToken(wrong))));
				}));
	}

	@Test
	void aTokenExpiresWhenTheClockMoves() {
		BearerToken token = bearer(this.provider.issueAccessToken(claims().build()));
		for (AccessTokenValidator validator : List.of(this.jwt, this.introspection))
			Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(token));

		this.app.advance(Duration.ofHours(1));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, this.jwt.validateResult(token));
		Assertions.assertEquals(AccessTokenValidationException.Reason.INACTIVE, Assertions.assertInstanceOf(
				AccessTokenValidationResult.Rejected.class, this.introspection.validateResult(token)).getReason());
	}

	@Test
	void introspectionReportsATokenThatIsNotYetValidAsInactive() {
		BearerToken token = bearer(this.provider.issueAccessToken(claims().notBefore(START.plusSeconds(1)).build()));
		Assertions.assertEquals(AccessTokenValidationException.Reason.INACTIVE, Assertions.assertInstanceOf(
				AccessTokenValidationResult.Rejected.class, this.introspection.validateResult(token)).getReason());

		this.app.advance(Duration.ofSeconds(1));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, this.introspection.validateResult(token));
	}

	@Test
	void introspectionReportsWholeSeconds() {
		VerifiedAccessToken token = this.provider.verifyAccessToken(this.introspection,
				claims().expiresAt(START.plusSeconds(60).plusNanos(5)).issuedAt(START.plusNanos(5))
						.notBefore(START.minusNanos(5)).build());

		Assertions.assertEquals(START.plusSeconds(60), token.getExpiresAt().orElseThrow());
	}

	@Test
	void anotherProviderForTheSameIssuerIsRefused() {
		FakeOidcProvider second = this.app.provider();
		BearerToken token = bearer(second.issueAccessToken(claims().build()));

		Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class,
				jwtBuilder(second).build().validateResult(token));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, this.jwt.validateResult(token));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, this.introspection.validateResult(token));
	}

	@Test
	void aTokenWithTheHeaderTypeJwtNeedsAValidatorThatAllowsIt() {
		BearerToken token = bearer(this.provider.issueAccessToken(JwtType.JWT, JwtClaimsSet.builder().subject("alice")
				.audiences(List.of(API)).claim("scp", "orders:read").claimNull("client_id").build()));

		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, this.jwt.validateResult(token));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwtBuilder(this.provider)
				.compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("scp"))
				.scopeClaimName("scp").build().validateResult(token));
		Assertions.assertThrows(IllegalArgumentException.class,
				() -> this.provider.issueAccessToken(JwtType.CLIENT_AUTHENTICATION, claims().build()));
	}

	@Test
	void verifyAccessTokenNamesTheResultAndReasonWhenTheValidatorRefuses() {
		JwtClaimsSet wrong = claims().audiences(List.of("other")).build();

		Assertions.assertEquals("The application did not accept the access token: Rejected (AUDIENCE_MISMATCH).",
				Assertions.assertThrows(IllegalStateException.class,
						() -> this.provider.verifyAccessToken(this.introspection, wrong)).getMessage());
		Assertions.assertTrue(Assertions.assertThrows(IllegalStateException.class,
				() -> this.provider.verifyAccessToken(this.jwt, wrong)).getMessage()
				.startsWith("The application did not accept the access token: Rejected ("));

		this.provider.failRequests(OAuthEndpoint.INTROSPECTION, 401, "invalid_client");
		Assertions.assertEquals("The application did not accept the access token: RejectedEndpoint (INVALID_CLIENT, 401).",
				Assertions.assertThrows(IllegalStateException.class,
						() -> this.provider.verifyAccessToken(this.introspection, claims().build())).getMessage());
	}

	@Test
	void anUnreachableProviderIsAnOutageAndNotARefusal() {
		this.provider.disconnect(OAuthEndpoint.METADATA);
		this.provider.disconnect(OAuthEndpoint.INTROSPECTION);

		for (AccessTokenValidator validator : List.of(this.jwt, this.introspection))
			Assertions.assertThrows(OAuthException.class, () -> this.provider.verifyAccessToken(validator, claims().build()));
	}

	@Test
	void aClientReceivesAndRevokesItsOwnToken() {
		TokenResponse tokens = requestToken();
		Assertions.assertTrue(tokens.getRefreshToken().isEmpty());
		BearerToken token = bearer(tokens.getAccessToken().getValue());

		for (AccessTokenValidator validator : List.of(this.jwt, this.introspection)) {
			VerifiedAccessToken accepted = Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class,
					validator.validateResult(token)).getAccessToken();
			Assertions.assertEquals("service", accepted.getSubject().orElseThrow());
			Assertions.assertEquals("service", accepted.getClientId().orElseThrow());
			Assertions.assertEquals(Set.of("orders:read"), accepted.getScopes());
		}

		Assertions.assertInstanceOf(OAuthRevocationResult.Succeeded.class,
				this.client.revokeResult(tokens.getAccessToken().getValue(), TokenTypeHint.ACCESS_TOKEN));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, this.introspection.validateResult(token));
		Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, this.jwt.validateResult(token),
				"a signed token stays valid until it expires");
	}

	private @NonNull TokenResponse requestToken() {
		return Assertions.assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
				this.client.requestClientCredentialsResult(TokenRequestOptions.builder().build())).getTokens();
	}

	private static @NonNull BearerToken bearer(@NonNull String token) {
		return Assertions.assertInstanceOf(BearerTokenResult.Present.class,
				BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken();
	}
}
