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
package com.revetsec.oauth.server;

import com.revetsec.StateSealer;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** The example of {@code docs/scim-client-credentials.md}, compiled and run. The guide shows this code without its annotations. */
final class ScimClientCredentialsGuideTests {
	static final @NonNull String SCIM = "https://api.example.com/scim/v2";
	private static final @NonNull Instant NOW = Instant.now();
	private final @NonNull Connections connections = new Connections();
	private final @NonNull OAuthAuthorizationServer issuer = issuer(this.connections, store(), OAuthIssuerKeyProvider.fromSnapshot(OAuthMachineClientFixture.keys().build()), OAuthIssuerEngineFixture.sealer());
	ScimClientCredentialsGuideTests() { }
	/** The guide leaves the clock at its default, the system clock, so the store of this test follows that. */
	private static @NonNull OAuthAtomicStoreFixture store() {
		var store = new OAuthAtomicStoreFixture(Instant.now());
		store.beforeReadKey = key -> { Instant now = Instant.now(); if (now.isAfter(store.authorityNow)) store.authorityNow = now; };
		return store;
	}

	private static @NonNull OAuthAuthorizationServer issuer(@NonNull Connections connections, @NonNull OAuthAuthorizationServerStore store, @NonNull OAuthIssuerKeyProvider signingKeys, @NonNull StateSealer stateSealer) {
		// Build one issuer at startup and share it between all requests.
		OAuthAuthorizationServer issuer = OAuthAuthorizationServer.withIssuer("https://api.example.com")
				.tokenEndpoint(URI.create("https://api.example.com/oauth/token"))
				.jwksEndpoint(URI.create("https://api.example.com/oauth/jwks"))
				.clientRepository(connections::registrationFor)
				.clientCredentialsResources(Map.of(SCIM, Set.of("scim")))
				.store(store)
				.signingKeys(signingKeys)
				.stateSealer(stateSealer)
				.build();
		return issuer;
	}

	private record StoredSecret(byte @NonNull [] sha256, @NonNull Instant expiresAt) { }
	private record Connection(@NonNull String clientId, @NonNull String tenant, @NonNull String version, @NonNull List<@NonNull StoredSecret> secrets) { }
	/** What the application keeps about each customer. */
	private static final class Connections {
		private final @NonNull Map<@NonNull String, @NonNull Connection> rows = new HashMap<>();
		private @NonNull Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
		private Connections() { }
		private @NonNull Optional<@NonNull Connection> findEnabled(@NonNull String clientId) { return Optional.ofNullable(this.rows.get(clientId)); }
		private @NonNull List<@NonNull StoredSecret> secrets(@NonNull String clientId) { return requireNonNull(this.rows.get(clientId)).secrets(); }
		private @NonNull String tenantOf(@NonNull String clientId) { return requireNonNull(this.rows.get(clientId)).tenant(); }
		private void connect(@NonNull String clientId, @NonNull String tenant, @NonNull String version, @NonNull String @NonNull ... secrets) {
			this.rows.put(clientId, new Connection(clientId, tenant, version, List.of(secrets).stream().map(secret -> new StoredSecret(sha256(secret.getBytes(StandardCharsets.UTF_8)), NOW.plus(Duration.ofDays(365)))).toList()));
		}

		@NonNull Optional<@NonNull OAuthServerClientRegistration> registrationFor(@NonNull String clientId, @NonNull Duration remainingTime) {
			// Returning no registration refuses the client and every token that it already has.
			return findEnabled(clientId).map(connection -> OAuthServerClientRegistration.withClientId(connection.clientId())
					.authentication(OAuthServerClientAuthentication.fromClientSecretVerifier(this::secretMatches))
					.authorizationCodePermitted(false)
					.clientCredentialsPermitted(true)
					.allowedScopesByResource(Map.of(SCIM, Set.of("scim")))
					.configurationVersion(connection.version())
					.build());
		}

		@NonNull Boolean secretMatches(@NonNull String clientId, byte @NonNull [] presentedSecret, @NonNull Duration remainingTime) {
			byte[] digest = sha256(presentedSecret);
			boolean matches = false; // Check every secret. Do not stop at the first match.
			for (StoredSecret secret : secrets(clientId))
				matches |= MessageDigest.isEqual(secret.sha256(), digest) & clock.instant().isBefore(secret.expiresAt());
			return matches;
		}
	}
	private static byte @NonNull [] sha256(byte @NonNull [] value) {
		try { return MessageDigest.getInstance("SHA-256").digest(value); } catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
	}

	int authorize(@NonNull List<@NonNull String> authorizationHeaders, @NonNull String tenantInPath) {
		if (!(BearerToken.fromAuthorizationHeaderValuesResult(authorizationHeaders) instanceof BearerTokenResult.Present bearer))
			return 401;
		if (!(issuer.validateClientAccessTokenResult(bearer.getToken(), SCIM) instanceof OAuthIssuerClientAccessTokenResult.Succeeded caller))
			return 401;
		if (!caller.getScopes().contains("scim"))
			return 403;
		// The client ID is the only source of the tenant. A tenant in the URL is something to compare with it.
		return connections.tenantOf(caller.getClientId()).equals(tenantInPath) ? 200 : 403;
	}

	private @NonNull OAuthTokenResult token(@NonNull String clientId, @NonNull String secret) {
		return this.issuer.tokenResult("POST", null, "grant_type=client_credentials".getBytes(StandardCharsets.UTF_8), Map.of("Content-Type", List.of("application/x-www-form-urlencoded"),
				"Authorization", List.of("Basic " + Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8)))));
	}
	private @NonNull List<@NonNull String> bearer(@NonNull String clientId, @NonNull String secret) {
		return List.of("Bearer " + text(OAuthMachineClientFixture.json(assertInstanceOf(OAuthTokenResult.Succeeded.class, token(clientId, secret)).getResponse()), "access_token"));
	}
	@Test void twoCustomersRotationAndCutOff() {
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.issuer.initializeFreshIssuer().getStatus());
		this.connections.connect("first", "alpha", "v1", "one"); this.connections.connect("second", "beta", "v1", "two");
		List<String> first = bearer("first", "one"), second = bearer("second", "two");
		assertEquals(200, authorize(first, "alpha")); assertEquals(403, authorize(first, "beta")); assertEquals(200, authorize(second, "beta"));
		assertEquals(401, authorize(List.of(), "alpha")); assertEquals(401, authorize(List.of("Bearer x"), "alpha"));
		assertInstanceOf(OAuthTokenResult.Rejected.class, token("first", "two"));
		// A rotation: both secrets work, then only the new one, and the token works all the time.
		this.connections.connect("first", "alpha", "v1", "one", "new"); bearer("first", "one"); bearer("first", "new");
		this.connections.connect("first", "alpha", "v1", "new"); assertInstanceOf(OAuthTokenResult.Rejected.class, token("first", "one")); assertEquals(200, authorize(first, "alpha"));
		// A leak: the new version ends the tokens as well.
		this.connections.connect("first", "alpha", "v2", "other"); assertEquals(401, authorize(first, "alpha")); assertEquals(200, authorize(bearer("first", "other"), "alpha"));
		// A customer leaves, and only that one.
		this.connections.rows.remove("second"); assertEquals(401, authorize(second, "beta")); assertInstanceOf(OAuthTokenResult.Rejected.class, token("second", "two"));
		this.connections.clock = Clock.fixed(NOW.plus(Duration.ofDays(365)), ZoneOffset.UTC); assertInstanceOf(OAuthTokenResult.Rejected.class, token("first", "other"));
	}

	/** The guide and its table of reasons say that a new store has to be initialized first. */
	@Test void newStoreMustBeInitializedOnce() throws IOException {
		this.connections.connect("first", "alpha", "v1", "one");
		assertEquals(OAuthServerException.Reason.STORE_CORRUPT, assertThrows(OAuthServerStoreException.class, () -> token("first", "one")).getReason());
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.issuer.initializeFreshIssuer().getStatus()); bearer("first", "one");
		String guide = Files.readString(Path.of("docs/scim-client-credentials.md"));
		assertTrue(guide.contains("`issuer.initializeFreshIssuer()`") && guide.contains("| `TOKEN`, `STORE_CORRUPT` |"));
	}

	private static @NonNull String plain(@NonNull String code) { return code.replaceAll("@(NonNull|Nullable) ?", "").replaceAll("\\s+", ""); }
	/** Compares the text of each Java block of the guide with this file, apart from spaces and annotations, so that the two do not drift apart. */
	@Test void guideShowsExactlyThisCode() throws IOException {
		String here = plain(Files.readString(Path.of("src/test/java/com/revetsec/oauth/server/ScimClientCredentialsGuideTests.java"))), guide = Files.readString(Path.of("docs/scim-client-credentials.md"));
		Matcher blocks = Pattern.compile("```java\\n(.*?)```", Pattern.DOTALL).matcher(guide); int count = 0;
		while (blocks.find()) for (String part : blocks.group(1).split("\\n\\n", -1)) { count++; assertTrue(here.contains(plain(part)), part); }
		assertEquals(5, count);
	}
}
