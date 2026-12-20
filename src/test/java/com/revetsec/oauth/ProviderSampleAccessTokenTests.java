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

import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestJws.Algorithm;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The access-token samples of {@link ProviderSamples}: the header and the claims are signed with a test key, and a
 * {@link JwtAccessTokenValidator} with the settings in the sample validates the result.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleAccessTokenTests {
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> accessTokens() {
		StaticJwksSource keys = StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class,
				Jwks.fromJsonResult(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson())).getJwks());
		return ProviderSamples.tests("access-tokens", sample -> {
			JwtAccessTokenValidator.Builder builder = JwtAccessTokenValidator.withIssuer(sample.getText("issuer"))
					.jwksSource(keys).expectedAudiences(Set.of(sample.getText("audience"))).clock(ProviderSamples.CLOCK)
					.requiredClaims(Set.copyOf(sample.getTexts("requiredClaims")))
					.requiredClaimValues(sample.getTextMap("requiredClaimValues"));
			if (sample.isSet("untypedAccessTokens"))
				builder = builder.compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS);
			if (sample.has("scopeClaimName"))
				builder = builder.scopeClaimName(sample.getText("scopeClaimName"));
			String token = TestJws.withAlgorithm(Algorithm.RS256).header(sample.getJson("header").toJson())
					.payload(sample.getJson("claims").toJson()).sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());

			AccessTokenValidationResult result = builder.build().validateResult(assertInstanceOf(BearerTokenResult.Present.class,
					BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken());
			if (result instanceof AccessTokenValidationResult.Rejected rejected)
				return ProviderSamples.REFUSED + rejected.getReason()
						+ rejected.getJoseReason().map(reason -> " (" + reason + ")").orElse("");
			assertEquals(Set.copyOf(sample.getTexts("scopes")),
					assertInstanceOf(AccessTokenValidationResult.Succeeded.class, result).getAccessToken().getScopes());
			return ProviderSamples.ACCEPTED;
		});
	}
}
