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
package com.revetsec.jose;

import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestJws.Algorithm;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The key-set samples of {@link ProviderSamples}, loaded by {@link RemoteJwksSource} with its default settings and used
 * to validate tokens that the matching private keys signed.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleKeySetTests {
	private static final String ISSUER = "https://idp.example";
	private static final URI JWKS_URI = URI.create("https://idp.example/keys");

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> keySets() {
		return ProviderSamples.tests("key-sets", sample -> {
			CannedHttpClient http = new CannedHttpClient();
			sample.getObject("response").respond(http, JWKS_URI);
			List<String> skipped = new ArrayList<>();
			JwksSource source = source(http, skipped);

			String outcome = ProviderSamples.ACCEPTED;
			for (SampleObject token : sample.getObjects("tokens")) {
				JwtValidationResult result = validate(source, token.getText("kid"), Algorithm.valueOf(token.getText("alg")),
						Fixture.valueOf(token.getText("key")));
				if (result instanceof JwtValidationResult.Rejected rejected)
					outcome = ProviderSamples.REFUSED + rejected.getReason();
			}
			assertEquals(sample.getTexts("skipped"), skipped, outcome);
			return outcome;
		});
	}

	/**
	 * The Azure Bot Framework key set at {@code https://login.botframework.com/v1/.well-known/keys} had 222 RSA keys in
	 * 782,664 bytes on 2026-12-16. This one has the same size. It is generated because a file would be larger than all
	 * other samples together.
	 */
	@Test
	void aKeySetAsLargeAsTheOneOfAzureBotFrameworkLoadsWithTheDefaultLimits() {
		int size = 782_664;
		String modulus = TestJwk.base64UrlUInt(((RSAPublicKey) Fixture.IDP_SIGNING_RSA_2048.getPublicKey()).getModulus());
		List<String> keys = new ArrayList<>();
		for (int i = 0; i < 222; i++)
			keys.add("{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"key-" + i + "\",\"n\":\"" + modulus
					+ "\",\"e\":\"AQAB\",\"padding\":\"" + "A".repeat(3_100) + "\"}");
		String body = TestJwk.keySet(keys);
		body += " ".repeat(size - body.length());

		CannedHttpClient http = new CannedHttpClient();
		http.respond(JWKS_URI, 200, Map.of("Content-Type", "application/json; charset=utf-8"), body);
		JwksSource source = source(http, new ArrayList<>());
		for (String kid : List.of("key-0", "key-221"))
			assertInstanceOf(JwtValidationResult.Succeeded.class,
					validate(source, kid, Algorithm.RS256, Fixture.IDP_SIGNING_RSA_2048));
	}

	private static @NonNull JwksSource source(@NonNull CannedHttpClient http, @NonNull List<@NonNull String> skipped) {
		return RemoteJwksSource.withUri(JWKS_URI).httpClient(http).clock(ProviderSamples.CLOCK).observer(new JoseObserver() {
			@Override
			public void didSkipJwk(@NonNull URI jwksUri, @NonNull Integer keyIndex, @NonNull JwkSkipReason reason) {
				skipped.add(reason.name());
			}
		}).build();
	}

	private static @NonNull JwtValidationResult validate(@NonNull JwksSource source, @NonNull String kid,
			@NonNull Algorithm algorithm, @NonNull Fixture key) {
		long now = ProviderSamples.CLOCK.instant().getEpochSecond();
		String token = TestJws.withAlgorithm(algorithm).kid(kid).payload("{\"iss\":\"" + ISSUER + "\",\"aud\":\"api\",\"iat\":"
				+ now + ",\"exp\":" + (now + 300) + "}").sign(key.getPrivateKey());
		return JwtValidator.withIssuer(ISSUER).jwksSource(source).expectedAudiences(Set.of("api"))
				.allowedAlgorithms(Set.of(JwsAlgorithm.valueOf(algorithm.name()))).clock(ProviderSamples.CLOCK).build()
				.validateResult(token);
	}
}
