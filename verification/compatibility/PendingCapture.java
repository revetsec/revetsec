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

import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcProviderMetadata;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import static org.junit.jupiter.api.Assertions.*;

final class PendingCapture {
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	public static void main(String[] args) throws Exception {
		AuthorizationServerMetadata metadata = AuthorizationServerMetadata.withIssuer("https://op.example")
				.authorizationEndpoint(URI.create("https://op.example/authorize")).tokenEndpoint(URI.create("https://op.example/token")).build();
		PendingAuthorization oauth = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
				.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK).clock(CLOCK).build().beginAuthorization().getPendingAuthorization();
		String v1 = PendingAuthorizationCodec.encode(oauth, null);
		assertTrue(v1.contains("\"v\":1"));
		assertEquals("oauth", PendingAuthorizationCodec.decode(v1).pending().kind());
		PendingAuthorization oidc = oidcClient().beginAuthentication(OidcAuthenticationOptions.builder().maxAge(Duration.ZERO)
				.requiredAcrValues(Set.of("urn:mfa")).prompt("login").applicationData(Map.of("app", "sentinel")).build()).getPendingAuthorization();
		String v2 = PendingAuthorizationCodec.encode(oidc, "digest");
		assertTrue(v2.contains("\"v\":2"));
		Files.writeString(Path.of("fixtures/oauth.json"), v1);
		Files.writeString(Path.of("fixtures/oidc.json"), v2);
		var decoded = PendingAuthorizationCodec.decode(v2);
		assertEquals("digest", decoded.bindingDigest());
		assertEquals("oidc", decoded.pending().kind());
		assertEquals(oidc.nonce(), decoded.pending().nonce());
		assertEquals(Duration.ZERO, decoded.pending().maxAge());
		assertEquals(Set.of("urn:mfa"), decoded.pending().acrValues());
		assertEquals("login", decoded.pending().prompt());
		assertEquals(Map.of("app", "sentinel"), decoded.pending().getApplicationData());
	}
	private static @NonNull OidcClient oidcClient() {
		return OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer("https://op.example")
				.authorizationEndpoint(URI.create("https://op.example/authorize")).tokenEndpoint(URI.create("https://op.example/token"))
				.jwksUri(URI.create("https://op.example/jwks")).build()).clientId("client").redirectUri(CALLBACK).clock(CLOCK).build();
	}
}
