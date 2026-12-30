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

import com.revetsec.StoreAdmission;
import com.revetsec.StoreTimeObservation;
import com.revetsec.StoreCommitTiming;

import com.revetsec.M6FuzzOracle;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.oauth.BearerToken;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Public-engine model with independent JCA verification and exact fixed-profile assertions. */
final class IssuerSigningFuzzModel {
	private static final @NonNull String ISSUER = "https://issuer.example/tenant";
	private static final @NonNull String REDIRECT = "https://client.example/cb?original=%2f";
	private static final @NonNull String BROWSER = "A".repeat(43);
	private static final @NonNull String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	private static final @NonNull String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
	private static final @NonNull Instant NOW = Instant.parse("2026-10-07T12:00:00Z");
	private static final @NonNull List<@NonNull String> CLIENTS = List.of("client-a", "client-\"b\\snowman-☃");
	private static final @NonNull List<@NonNull String> RESOURCES = List.of("https://resource.example/mcp?tenant=a%22b", "urn:revetsec:resource:%CE%B2");
	private static final @NonNull List<@NonNull Set<@NonNull String>> SCOPE_CHOICES = List.of(
		Set.of("read"), Set.of("write"), Set.of("read", "write"), Set.of("audit:all", "read", "write"));
	private static final @NonNull List<@NonNull String> SUBJECTS = List.of("subject", "subject\"quoted", "subject\\slash",
		"subject-ø", "subject-😀", "subject- separator", "subject <tag> &", " subject with spaces ");
	private static final @NonNull List<@NonNull Duration> LIFETIMES = List.of(Duration.ofSeconds(30), Duration.ofSeconds(60),
		Duration.ofMinutes(5), Duration.ofMinutes(15));
	private static final @NonNull List<@NonNull Duration> MACHINE_LIFETIMES = List.of(Duration.ofMinutes(5), Duration.ofMinutes(60),
		Duration.ofMinutes(90), Duration.ofHours(6));
	private static final char @NonNull [] SUBJECT_ALPHABET = "abCD09 -_\"\\<>&/ø☃".toCharArray();

	private IssuerSigningFuzzModel() { }

	static void run(byte @NonNull [] input) throws Exception {
		Fixture fixture = new Fixture(input);
		Issued initial = fixture.issue();
		fixture.assertToken(initial.access(), null);
		if (fixture.machineFlow) fixture.assertMachineBeside(initial.access());
		if (fixture.refreshFlow) {
			Issued rotated = fixture.rotate(initial.refresh());
			fixture.assertToken(rotated.access(), initial.access());
			fixture.assertToken(initial.access(), rotated.access());
		}
		fixture.assertPublishedKeys();
	}

	private record Issued(@NonNull String access, @NonNull String refresh) { }

	private static @NonNull String form(@NonNull Map<@NonNull String, @NonNull String> values) {
		return String.join("&", values.entrySet().stream().map(entry -> URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8)
			+ "=" + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8)).toList());
	}

	private static @NonNull JsonObject parseObject(byte @NonNull [] bytes) throws Exception {
		return (JsonObject) JsonCodec.parse(bytes, JsonLimits.protocolDocument(131072));
	}

	private static @NonNull String strictUtf8(byte @NonNull [] bytes) throws CharacterCodingException {
		return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
			.decode(ByteBuffer.wrap(bytes)).toString();
	}

	private static @NonNull String unsigned(@NonNull BigInteger value) {
		byte[] bytes = value.toByteArray();
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes[0] == 0 && bytes.length > 1
			? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes);
	}

	private static boolean verifies(@NonNull String compact, @NonNull PublicKey key) throws Exception {
		String[] parts = compact.split("\\.", -1); assertEquals(3, parts.length);
		Signature signature = Signature.getInstance("SHA256withRSA"); signature.initVerify(key);
		signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
		return signature.verify(Base64.getUrlDecoder().decode(parts[2]));
	}

	private static final class Fixture {
		private final @NonNull Store store = new Store();
		private final @NonNull ModelClock clock = new ModelClock();
		private final @NonNull String clientId, resource, subject, activeKeyId, retainedKeyId, machineId, machineResource;
		private final @NonNull Set<@NonNull String> scopes;
		private final @NonNull Duration lifetime, machineLifetime;
		private final @NonNull PublicKey activePublicKey, retainedPublicKey;
		private final boolean refreshFlow, machineFlow;
		private final @NonNull OAuthIssuerKeyProvider signingKeys;
		private final @NonNull StateSealer sealer;
		/** The registrations that exist at the moment. */
		private final @NonNull Map<@NonNull String, @NonNull OAuthServerClientRegistration> clients = new LinkedHashMap<>();
		private final @NonNull OAuthAuthorizationServer server;

		private Fixture(byte @NonNull [] input) throws Exception {
			int active = M6FuzzOracle.choice(input, 0, 2);
			this.clientId = CLIENTS.get(M6FuzzOracle.choice(input, 1, CLIENTS.size()));
			this.resource = RESOURCES.get(M6FuzzOracle.choice(input, 2, RESOURCES.size()));
			this.scopes = SCOPE_CHOICES.get(M6FuzzOracle.choice(input, 3, SCOPE_CHOICES.size()));
			this.refreshFlow = M6FuzzOracle.choice(input, 5, 3) == 1; this.machineFlow = M6FuzzOracle.choice(input, 5, 3) == 2;
			// The subject of the user is also the ID of the machine, or the ID of the browser client.
			boolean userNamedLikeClient = this.machineFlow && M6FuzzOracle.choice(input, 7, 2) == 1;
			this.subject = userNamedLikeClient ? this.clientId : subject(input, M6FuzzOracle.choice(input, 4, SUBJECTS.size()));
			this.machineId = userNamedLikeClient ? "machine" : this.subject;
			this.machineResource = this.machineFlow && !userNamedLikeClient && M6FuzzOracle.choice(input, 8, 2) == 1
				? this.resource : RESOURCES.get(1 - RESOURCES.indexOf(this.resource));
			this.lifetime = LIFETIMES.get(M6FuzzOracle.choice(input, 6, LIFETIMES.size()));
			this.machineLifetime = MACHINE_LIFETIMES.get(M6FuzzOracle.choice(input, 6, MACHINE_LIFETIMES.size()));
			KeyPair activePair = active == 0 ? M6FuzzOracle.KEY : M6FuzzOracle.OTHER;
			KeyPair retainedPair = active == 0 ? M6FuzzOracle.OTHER : M6FuzzOracle.KEY;
			this.activeKeyId = active == 0 ? "active-key-a" : "active-key-b";
			this.retainedKeyId = active == 0 ? "retained-key-b" : "retained-key-a";
			this.activePublicKey = activePair.getPublic(); this.retainedPublicKey = retainedPair.getPublic();
			OAuthIssuerSigningKey signing = OAuthIssuerSigningKey.fromRsaKeyPair(this.activeKeyId, activePair.getPrivate(), activePair.getPublic());
			OAuthIssuerKeySnapshot snapshot = OAuthIssuerKeySnapshot.withActiveKey(signing)
				.verificationKeys(Map.of(this.retainedKeyId, this.retainedPublicKey)).generation("signing-generation")
				.publishedAt(NOW.minusSeconds(120)).build();
			byte[] material = new byte[32]; for (int index = 0; index < material.length; index++) material[index] = (byte) (index + 1);
			this.sealer = StateSealer.withActiveKey(SealingKey.fromBase64("test", Base64.getEncoder().encodeToString(material))).build();
			this.signingKeys = OAuthIssuerKeyProvider.fromSnapshot(snapshot);
			this.clients.put(this.clientId, client());
			if (this.machineFlow) {
				this.clients.put(this.machineId, machine(this.machineId, this.machineResource));
				this.clients.put("checker", OAuthServerClientRegistration.withClientId("checker").configurationVersion("v1").authentication(secret())
					.authorizationCodePermitted(false).introspectionResources(Set.copyOf(RESOURCES)).build());
			}
			this.server = server(this.resource, this.machineResource);
			assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus());
			this.server.establishNewSubject(this.subject);
		}

		/** @param users the resource for users @param machines the resource for machine clients */
		private @NonNull OAuthAuthorizationServer server(@NonNull String users, @NonNull String machines) {
			return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER + "/authorize"))
				.tokenEndpoint(URI.create(ISSUER + "/token")).jwksEndpoint(URI.create(ISSUER + "/jwks"))
				.revocationEndpoint(URI.create(ISSUER + "/revoke")).introspectionEndpoint(URI.create(ISSUER + "/introspect"))
				.clientRepository((id, budget) -> Optional.ofNullable(this.clients.get(id)))
				.store(this.store).stateSealer(this.sealer).signingKeys(this.signingKeys)
				.resources(Map.of(users, Set.of("audit:all", "read", "write"))).clock(this.clock)
				.sharedResources(users.equals(machines) ? Set.of(users) : Set.of())
				.clientCredentialsResources(Map.of(machines, Set.of("audit:all", "read", "write"))).clientAccessTokenLifetime(this.machineLifetime)
				.accessTokenLifetime(this.lifetime).clockSkew(Duration.ofSeconds(5)).refreshTokenIdleLifetime(Duration.ofMinutes(15))
				.refreshTokenAbsoluteLifetime(Duration.ofHours(1)).refreshTokensEnabled(true)
				.grantPolicy((context, budget) -> decision(context.getAuthorizedScopesByResource().get(this.resource))).build();
		}

		private static @NonNull String subject(byte @NonNull [] input, int mode) {
			StringBuilder value = new StringBuilder(SUBJECTS.get(mode));
			for (int index = 7; index < Math.min(input.length, 39); index++)
				value.append(SUBJECT_ALPHABET[Byte.toUnsignedInt(input[index]) % SUBJECT_ALPHABET.length]);
			return value.toString();
		}

		private @NonNull OAuthServerClientRegistration client() {
			return OAuthServerClientRegistration.withClientId(this.clientId).configurationVersion("v1")
				.redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(Map.of(this.resource, Set.of("audit:all", "read", "write")))
				.refreshTokenPermitted(true).build();
		}

		private static @NonNull OAuthServerClientAuthentication secret() {
			return OAuthServerClientAuthentication.fromClientSecretVerifier((id, presented, budget) -> Arrays.equals(presented, "secret".getBytes(StandardCharsets.US_ASCII)));
		}

		private static @NonNull OAuthServerClientRegistration machine(@NonNull String id, @NonNull String resource) {
			return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").authentication(secret()).authorizationCodePermitted(false)
				.clientCredentialsPermitted(true).allowedScopesByResource(Map.of(resource, Set.of("audit:all", "read", "write"))).build();
		}

		private @NonNull OAuthAuthorizationDecision decision(@NonNull Set<@NonNull String> selected) {
			return OAuthAuthorizationDecision.withSubject(this.subject).authorizedScopesByResource(Map.of(this.resource, selected))
				.refreshTokenPermitted(true).build();
		}

		private @NonNull Issued issue() throws Exception {
			String query = form(Map.of("client_id", this.clientId, "response_type", "code", "redirect_uri", REDIRECT,
				"resource", this.resource, "scope", String.join(" ", this.scopes), "code_challenge", CHALLENGE,
				"code_challenge_method", "S256", "state", "state"));
			OAuthServerInteraction interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
				this.server.beginAuthorizationResult("GET", query, new byte[0], Map.of(), BROWSER)).getInteraction();
			OAuthServerResponse authorization = assertInstanceOf(OAuthAuthorizationResult.Completed.class,
				this.server.completeAuthorizationResult(interaction.getInteractionValue(), BROWSER, decision(this.scopes))).getResponse();
			String location = authorization.getLocationWithCredentials().orElseThrow().toString();
			String code = location.substring(location.indexOf("code=") + 5, location.indexOf("&state="));
			Map<String, String> fields = Map.of("grant_type", "authorization_code", "client_id", this.clientId,
				"resource", this.resource, "code", code, "code_verifier", VERIFIER, "redirect_uri", REDIRECT);
			long operationStarted = System.nanoTime();
			OAuthTokenResult result = this.server.tokenResult("POST", null, form(fields).getBytes(StandardCharsets.UTF_8), headers());
			return issued(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse(),
					Math.max(0L, System.nanoTime() - operationStarted));
		}

		private @NonNull Issued rotate(@NonNull String refresh) throws Exception {
			Map<String, String> fields = Map.of("grant_type", "refresh_token", "client_id", this.clientId,
				"resource", this.resource, "refresh_token", refresh);
			long operationStarted = System.nanoTime();
			OAuthTokenResult result = this.server.tokenResult("POST", null, form(fields).getBytes(StandardCharsets.UTF_8), headers());
			return issued(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse(),
					Math.max(0L, System.nanoTime() - operationStarted));
		}

		/** @param proof how the client authenticates: the form fields beside its ID */
		private @NonNull OAuthTokenResult requestForItself(@NonNull OAuthAuthorizationServer server, @NonNull String id, @NonNull Map<@NonNull String, @NonNull String> proof) {
			Map<String, String> fields = new LinkedHashMap<>(proof);
			fields.put("grant_type", "client_credentials"); fields.put("client_id", id); fields.put("scope", String.join(" ", this.scopes));
			return server.tokenResult("POST", null, form(fields).getBytes(StandardCharsets.UTF_8), headers());
		}

		/** One resource and one validation method for each kind of token, whatever the names of the user and the clients are. */
		private void assertMachineBeside(@NonNull String user) throws Exception {
			long operationStarted = System.nanoTime();
			OAuthServerResponse response = assertInstanceOf(OAuthTokenResult.Succeeded.class, requestForItself(this.server, this.machineId, Map.of("client_secret", "secret"))).getResponse();
			String machine = accessToken(response, this.machineLifetime, false, Math.max(0L, System.nanoTime() - operationStarted));
			assertProfile(machine, this.machineId, this.machineId, this.machineResource, this.machineLifetime);
			OAuthIssuerClientAccessTokenResult.Succeeded caller = assertInstanceOf(OAuthIssuerClientAccessTokenResult.Succeeded.class,
				this.server.validateClientAccessTokenResult(bearer(machine), this.machineResource));
			assertEquals(this.machineId, caller.getClientId()); assertEquals(this.machineResource, caller.getResource()); assertEquals(this.scopes, caller.getScopes());
			assertFalse(acceptsUser(this.server, machine, this.resource)); assertFalse(acceptsMachine(this.server, user, this.machineResource));
			assertTrue(active(machine, this.machineResource)); assertTrue(active(user, this.resource));
			assertEquals(this.resource.equals(this.machineResource), active(machine, this.resource));
			assertEquals(this.resource.equals(this.machineResource), active(user, this.machineResource));
			assertInstanceOf(OAuthIssuerCallerResult.User.class, this.server.validateCallerResult(bearer(user), this.resource));
			assertInstanceOf(OAuthIssuerCallerResult.Client.class, this.server.validateCallerResult(bearer(machine), this.machineResource));
			// The same resources with exchanged roles: the audience now fits, so only the stored records tell the two kinds apart.
			OAuthAuthorizationServer exchanged = server(this.machineResource, this.resource);
			assertInstanceOf(OAuthTokenResult.Rejected.class, requestForItself(exchanged, this.clientId, Map.of()), "an application for users gets nothing for itself");
			this.clients.put(this.clientId, machine(this.clientId, this.resource));
			assertFalse(acceptsUser(exchanged, machine, this.machineResource)); assertFalse(acceptsMachine(exchanged, user, this.resource));
			this.clients.put(this.clientId, client());
			// A machine is cut off by its registration and never by the revocation of a user who has the same name.
			OAuthServerClientRegistration registration = Objects.requireNonNull(this.clients.remove(this.machineId));
			assertFalse(acceptsMachine(this.server, machine, this.machineResource)); this.clients.put(this.machineId, registration);
			this.server.revokeSubject(this.subject);
			assertFalse(acceptsUser(this.server, user, this.resource)); assertTrue(acceptsMachine(this.server, machine, this.machineResource));
			this.server.revokeAllGrants(); assertFalse(acceptsMachine(this.server, machine, this.machineResource));
		}

		private static @NonNull BearerToken bearer(@NonNull String compact) {
			return assertInstanceOf(com.revetsec.oauth.BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + compact))).getToken();
		}
		private static boolean acceptsUser(@NonNull OAuthAuthorizationServer server, @NonNull String compact, @NonNull String resource) {
			return server.validateAccessTokenResult(bearer(compact), resource) instanceof OAuthIssuerAccessTokenResult.Succeeded;
		}
		private static boolean acceptsMachine(@NonNull OAuthAuthorizationServer server, @NonNull String compact, @NonNull String resource) {
			return server.validateClientAccessTokenResult(bearer(compact), resource) instanceof OAuthIssuerClientAccessTokenResult.Succeeded;
		}
		private boolean active(@NonNull String compact, @NonNull String resource) throws Exception {
			Map<String, List<String>> headers = new LinkedHashMap<>(headers());
			headers.put("Authorization", List.of("Basic " + Base64.getEncoder().encodeToString("checker:secret".getBytes(StandardCharsets.US_ASCII))));
			JsonObject answer = parseObject(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, this.server.introspectionResult("POST", null,
				form(Map.of("token", compact, "resource", resource)).getBytes(StandardCharsets.UTF_8), headers)).getResponse().toHttpBodyWithCredentials());
			boolean active = answer.find("active").map(com.revetsec.json.JsonBoolean.class::cast).map(com.revetsec.json.JsonBoolean::getValue).orElseThrow();
			if (!active) assertEquals(Set.of("active"), answer.getMembers().keySet());
			return active;
		}

		private @NonNull Issued issued(@NonNull OAuthServerResponse response, long elapsedNanos) throws Exception {
			String access = accessToken(response, this.lifetime, true, elapsedNanos);
			return new Issued(access, parseObject(response.toHttpBodyWithCredentials()).find("refresh_token").map(JsonString.class::cast).map(JsonString::getValue).orElseThrow());
		}

		private @NonNull String accessToken(@NonNull OAuthServerResponse response, @NonNull Duration lifetime, boolean refresh, long elapsedNanos) throws Exception {
			assertEquals(200, response.getStatusCode()); JsonObject body = parseObject(response.toHttpBodyWithCredentials());
			assertEquals(refresh ? Set.of("access_token", "token_type", "expires_in", "scope", "refresh_token") : Set.of("access_token", "token_type", "expires_in", "scope"),
				body.getMembers().keySet());
			assertEquals("Bearer", body.find("token_type").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			long advertisedSeconds = body.find("expires_in").map(com.revetsec.json.JsonNumber.class::cast)
				.flatMap(com.revetsec.json.JsonNumber::getLongValueExact).orElseThrow();
			// The wire value floors continuously remaining time; startup is outside this measured operation.
			long elapsedCeilingSeconds = elapsedNanos / 1_000_000_000L
				+ (elapsedNanos % 1_000_000_000L == 0 ? 0 : 1);
			long minimumSeconds = Math.max(0L, lifetime.getSeconds() - elapsedCeilingSeconds);
			assertTrue(advertisedSeconds >= minimumSeconds && advertisedSeconds <= lifetime.getSeconds(),
				"expires_in must remain within the configured lifetime and measured operation duration");
			assertEquals(String.join(" ", this.scopes.stream().sorted().toList()), body.find("scope").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			return body.find("access_token").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow();
		}

		private void assertToken(@NonNull String compact, @org.jspecify.annotations.Nullable String different) throws Exception {
			String jti = assertProfile(compact, this.subject, this.clientId, this.resource, this.lifetime);
			if (different != null) {
				JsonObject other = parseObject(Base64.getUrlDecoder().decode(different.split("\\.", -1)[1]));
				assertNotEquals(other.find("jti").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow(), jti);
			}
			OAuthIssuerAccessTokenResult.Succeeded checked = assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,
				this.server.validateAccessTokenResult(bearer(compact), this.resource));
			assertEquals(this.scopes, checked.getAccessToken().getScopes()); assertEquals(Optional.of(this.subject), checked.getAccessToken().getSubject());
		}

		/** Checks everything that the token itself says, and who signed it. Returns its identifier. */
		private @NonNull String assertProfile(@NonNull String compact, @NonNull String subject, @NonNull String clientId, @NonNull String resource, @NonNull Duration lifetime) throws Exception {
			String[] parts = compact.split("\\.", -1); assertEquals(3, parts.length); assertTrue(compact.length() <= 65536);
			byte[] headerBytes = Base64.getUrlDecoder().decode(parts[0]), payloadBytes = Base64.getUrlDecoder().decode(parts[1]);
			strictUtf8(headerBytes); strictUtf8(payloadBytes);
			JsonObject header = parseObject(headerBytes), claims = parseObject(payloadBytes);
			assertEquals(Set.of("alg", "kid", "typ"), header.getMembers().keySet());
			assertEquals("RS256", header.find("alg").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow()); assertEquals("at+jwt", header.find("typ").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(this.activeKeyId, header.find("kid").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(Set.of("iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope"), claims.getMembers().keySet());
			assertEquals(ISSUER, claims.find("iss").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow()); assertEquals(subject, claims.find("sub").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(resource, claims.find("aud").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow()); assertEquals(clientId, claims.find("client_id").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(NOW.getEpochSecond(), claims.find("iat").map(com.revetsec.json.JsonNumber.class::cast).flatMap(com.revetsec.json.JsonNumber::getLongValueExact).orElseThrow());
			assertEquals(NOW.plus(lifetime).getEpochSecond(), claims.find("exp").map(com.revetsec.json.JsonNumber.class::cast).flatMap(com.revetsec.json.JsonNumber::getLongValueExact).orElseThrow());
			String jti = claims.find("jti").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow(); OAuthStoreFormat.nonce(jti);
			assertEquals(String.join(" ", this.scopes.stream().sorted().toList()), claims.find("scope").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertTrue(verifies(compact, this.activePublicKey)); assertFalse(verifies(compact, this.retainedPublicKey));
			return jti;
		}

		private void assertPublishedKeys() throws Exception {
			JsonObject jwks = parseObject(this.server.jwksResponse("GET").toHttpBodyWithCredentials());
			assertEquals(Set.of("keys"), jwks.getMembers().keySet()); JsonArray keys = assertInstanceOf(JsonArray.class, jwks.find("keys").orElseThrow());
			assertEquals(2, keys.getElements().size()); Map<String, JsonObject> byId = new LinkedHashMap<>();
			for (JsonValue value : keys.getElements()) {
				JsonObject key = assertInstanceOf(JsonObject.class, value);
				assertEquals(Set.of("kty", "alg", "use", "key_ops", "kid", "n", "e"), key.getMembers().keySet());
				assertEquals("RSA", key.find("kty").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow()); assertEquals("RS256", key.find("alg").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
				assertEquals("sig", key.find("use").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
				JsonArray operations = assertInstanceOf(JsonArray.class, key.find("key_ops").orElseThrow());
				assertEquals(List.of(JsonString.fromValue("verify")), operations.getElements());
				assertNull(byId.put(key.find("kid").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow(), key));
			}
			assertEquals(Set.of(this.activeKeyId, this.retainedKeyId), byId.keySet());
			assertKey(requireNonNull(byId.get(this.activeKeyId)), this.activePublicKey);
			assertKey(requireNonNull(byId.get(this.retainedKeyId)), this.retainedPublicKey);
		}

		private static void assertKey(@NonNull JsonObject key, @NonNull PublicKey expected) {
			RSAPublicKey rsa = assertInstanceOf(RSAPublicKey.class, expected);
			assertEquals(unsigned(rsa.getModulus()), key.find("n").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
			assertEquals(unsigned(rsa.getPublicExponent()), key.find("e").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).orElseThrow());
		}

		private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers() {
			return Map.of("Content-Type", List.of("application/x-www-form-urlencoded"));
		}
	}

	/** Complete atomic conditions and mutations, no eviction, no durable/shared-backend claim. */
	private static final class Store implements OAuthAuthorizationServerStore {
		private final @NonNull Map<@NonNull OAuthStoreKey, @NonNull OAuthStoreEntry> rows = new LinkedHashMap<>();
		private Store() { }
        private @NonNull Instant authorityTime=NOW;
        private StoreTimeObservation.@NonNull Healthy observation() {
            byte[] a=new byte[32],r=new byte[32],g=new byte[32];java.util.Arrays.fill(a,(byte)1);java.util.Arrays.fill(r,(byte)2);java.util.Arrays.fill(g,(byte)3);
            var b=Base64.getUrlEncoder().withoutPadding();return StoreTimeObservation.Healthy.fromObservation(StoreAdmission.fromIdentifiers(b.encodeToString(a),b.encodeToString(r)),b.encodeToString(g),this.authorityTime,Duration.ZERO);
        }

		@Override public synchronized @NonNull OAuthStoreReadResult read(@NonNull OAuthStoreKey key, @NonNull Duration budget) {
			assertFalse(budget.isNegative() || budget.isZero()); OAuthStoreEntry entry=this.rows.get(key);
			// Preserve retained rows; the engine evaluates credential/retention expiry at this observation.
			return OAuthStoreReadResult.Available.fromObservation(key,entry,observation());
		}
		@Override public synchronized @NonNull OAuthStoreCommitReceipt commit(@NonNull OAuthStoreTransaction transaction, @NonNull Duration budget) {
			assertFalse(budget.isNegative() || budget.isZero());
			for (OAuthStoreTransaction.Condition condition : transaction.getConditions()) {
				OAuthStoreEntry row = this.rows.get(condition.getKey());
				if (!condition.getExpectedVersion().equals(row == null ? Optional.empty() : Optional.of(row.getVersion()))) return OAuthStoreCommitReceipt.fromRefusal(OAuthStoreCommitStatus.CONFLICT);
			}

            if(transaction.getPurpose()==OAuthStoreTransaction.Purpose.TIMED) {
                var condition=transaction.getTemporalCondition().orElseThrow();
                if(this.authorityTime.isBefore(condition.getNotBeforeInclusive()))return OAuthStoreCommitReceipt.fromRefusal(OAuthStoreCommitStatus.TIME_BEFORE_FLOOR);
                if(condition.getValidBeforeExclusive().isPresent()&&!this.authorityTime.isBefore(condition.getValidBeforeExclusive().orElseThrow()))return OAuthStoreCommitReceipt.fromRefusal(OAuthStoreCommitStatus.TIME_EXPIRED);
            }
			assertTrue(this.rows.size() + transaction.getMutations().size() < 64, "bounded fixture capacity");
			for (OAuthStoreTransaction.Mutation mutation : transaction.getMutations()) {
				if (mutation.getKind() == OAuthStoreTransaction.Mutation.Kind.REMOVE) this.rows.remove(mutation.getKey());
				else this.rows.put(mutation.getKey(), mutation.getEntry().orElseThrow());
			}
			return transaction.getPurpose()==OAuthStoreTransaction.Purpose.FENCE_ONLY?OAuthStoreCommitReceipt.fromFenceAdmission(observation().getAdmission()):OAuthStoreCommitReceipt.fromCommittedTiming(StoreCommitTiming.fromTimes(observation(),null));
		}
	}

	private static final class ModelClock extends Clock {
		private @NonNull Instant now = NOW;
		private ModelClock() { }
		@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
		@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return Clock.fixed(this.now, zone); }
		@Override public @NonNull Instant instant() { return this.now; }
	}

	private static <T> @NonNull T requireNonNull(@org.jspecify.annotations.Nullable T value) { return java.util.Objects.requireNonNull(value); }
}
