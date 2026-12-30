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

import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static com.revetsec.oauth.ResourceProviderFixturesIT.*;
import static org.junit.jupiter.api.Assertions.*;

/** A real authorization server signs the synthetic login event. No assumption that the API JWT includes it. */
final class InteractiveEvidenceIT {
	private static final String ACR = "urn:example:interactive";

	private static @NonNull OidcAuthentication login(@NonNull ResourceProviderFixturesIT server, @NonNull HttpClient browser,
			boolean prompt) throws Exception {
		var client = OidcClient.withIssuer(server.issuer()).clientId(NODE_CLIENT)
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic(NODE_SECRET))
				.redirectUri(CALLBACK).httpClient(server.httpClient()).allowInsecureLoopback(true).build();
		var options = OidcAuthenticationOptions.builder().resources(List.of(URI.create(RESOURCE))).scopes(Set.of("openid", "read"));
		options.maxAge(Duration.ofSeconds(60));
		if (prompt) options = options.prompt("login").requiredAcrValues(Set.of(ACR)).acrPreferences(List.of(ACR));
		var sealer = TestSealers.fromFixedKey();
		var begin = client.beginAuthentication(options.build());
		String pending = begin.getPendingAuthorization().toSealedForm(sealer, "browser");
		var response = answer(server, browser, begin.getAuthorizationUri());
		var result = client.completeAuthenticationResult(response,
				PendingAuthorizationSource.fromSealedForm(pending, sealer, "browser"), CALLBACK);
		return assertInstanceOf(OidcAuthenticationResult.Succeeded.class, result).getAuthentication();
	}

	private static @NonNull AuthorizationResponse answer(@NonNull ResourceProviderFixturesIT server,
			@NonNull HttpClient browser, @NonNull URI next) throws Exception {
		boolean answered = false;
		for (int step = 0; step < 12; step++) {
			assertEquals(server.issuer(), next.getScheme() + "://" + next.getAuthority());
			var reply = browser.send(HttpRequest.newBuilder(next).timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.ofString());
			if (reply.statusCode() == 200) {
				assertTrue(next.getPath().startsWith("/interaction/") && reply.body().contains("Continue as the test user"));
				assertFalse(answered);
				answered = true;
				reply = browser.send(HttpRequest.newBuilder(next).timeout(Duration.ofSeconds(10)).header("Origin", server.issuer())
						.header("Content-Type", "application/x-www-form-urlencoded")
						.POST(HttpRequest.BodyPublishers.ofString("confirm=test")).build(), HttpResponse.BodyHandlers.ofString());
			}
			assertTrue(Set.of(302, 303).contains(reply.statusCode()), "Interaction HTTP " + reply.statusCode());
			next = next.resolve(reply.headers().firstValue("Location").orElseThrow());
			if (!next.getAuthority().equals(CALLBACK.getAuthority())) continue;
			assertTrue(answered);
			assertEquals(CALLBACK.getScheme(), next.getScheme());
			assertEquals(CALLBACK.getRawPath(), next.getRawPath());
			var parsed = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
					AuthorizationResponse.fromQueryStringResult(next.getRawQuery()));
			return parsed.getResponse();
		}
		throw new AssertionError("Too many interaction redirects");
	}

	private static @NonNull HttpClient browser(@NonNull ResourceProviderFixturesIT server) {
		return server.httpClientBuilder().cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
	}

	@Test void onlyTheNewLoginCredentialCanConfirmOnce() throws Exception {
		try (var server = ResourceProviderFixturesIT.interactive()) {
			var browser = browser(server);
			var old = login(server, browser, false);
			var second = login(server, browser(server), false);
			// Provider events have whole-second resolution.
			Thread.sleep(1100);
			var fresh = login(server, browser, true);
			assertEquals(ACR, fresh.getAuthenticationContextClassReference().orElseThrow());
			var event = fresh.getAuthenticationTime().orElseThrow();
			assertTrue(event.isAfter(old.getAuthenticationTime().orElseThrow()));
			assertTrue(event.isAfter(second.getAuthenticationTime().orElseThrow()));
			assertFalse(event.isAfter(Instant.now()));
			assertTrue(event.plusSeconds(60).isAfter(Instant.now()));
			assertEquals(old.getSubject(), fresh.getSubject());
			assertEquals(second.getSubject(), fresh.getSubject());
			var validator = server.validator();
			var client = OidcClient.withIssuer(server.issuer()).clientId(NODE_CLIENT)
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic(NODE_SECRET))
					.redirectUri(CALLBACK).httpClient(server.httpClient()).allowInsecureLoopback(true).build();
			example.assurance.ActionEvidence.check(client, validator, server.issuer(), NODE_CLIENT, CALLBACK, URI.create(RESOURCE),
					old.getSubject(), old.getTokens().getAccessToken(), second.getTokens().getAccessToken(), redirect -> {
						Thread.sleep(1100);
						return answer(server, browser, redirect);
					});
		}
	}
}
