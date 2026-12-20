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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** What the public operations accept from ordinary clients, what they refuse, and which reason the operator sees. */
final class OAuthServerClientRequestTests {
	private static final @NonNull String ISSUER = "https://issuer.example";
	private static final @NonNull String REDIRECT = "https://client.example/callback";
	private static final @NonNull String MCP = "https://mcp.example.com";
	private static final @NonNull String BROWSER = "A".repeat(43);
	private static final @NonNull String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	private static final @NonNull String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
	private static final @NonNull String INVALID_CLIENT = "{\"error\":\"invalid_client\"}";
	private static final @NonNull String INVALID_REQUEST = "{\"error\":\"invalid_request\"}";
	private static final @NonNull String INVALID_TARGET = "{\"error\":\"invalid_target\"}";
	private static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");

	/** One issuer with one public client and one resource, in the spelling that the operator configured. */
	private static final class Fixture {
		private final @NonNull String resource;
		private final @NonNull OAuthAtomicStoreFixture store;
		private final @NonNull List<@NonNull String> rejections = new ArrayList<>();
		private final @NonNull OAuthAuthorizationServer server;

		private Fixture(@NonNull String resource) { this(resource, Duration.ofMinutes(5), NOW); }
		private Fixture(@NonNull String resource, @NonNull Duration accessTokenLifetime, @NonNull Instant now) {
			this.resource = resource;
			this.store = new OAuthAtomicStoreFixture(now);
			Clock clock = new Clock() {
				@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
				@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
				@Override public @NonNull Instant instant() { return Fixture.this.store.authorityNow; }
			};
			var client = OAuthServerClientRegistration.withClientId("client").configurationVersion("v1")
					.redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(Map.of(resource, Set.of("read", "write")))
					.refreshTokenPermitted(true).build();
			var resourceServer = OAuthServerClientRegistration.withClientId("resource-server").configurationVersion("v1")
					.authorizationCodePermitted(false).introspectionResources(Set.of(resource))
					.authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, secret, budget) -> true)).build();
			var machine = OAuthServerClientRegistration.withClientId("machine").configurationVersion("v1")
					.authorizationCodePermitted(false).clientCredentialsPermitted(true).allowedScopesByResource(Map.of(resource, Set.of("read")))
					.authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, secret, budget) -> false)).build();
			var switchedOff = OAuthServerClientRegistration.withClientId("switched-off").configurationVersion("v1").authorizationCodePermitted(false).build();
			var registered = Map.of("client", client, "resource-server", resourceServer, "machine", machine, "switched-off", switchedOff);
			this.server = builder(resource, accessTokenLifetime, clock).store(this.store)
					.clientRepository((id, budget) -> Optional.ofNullable(registered.get(id)))
					.observer(new OAuthServerObserver() {
						@Override public void didRejectEndpoint(@NonNull Endpoint endpoint, OAuthServerException.@NonNull Reason reason,
								@Nullable Integer httpStatus, @NonNull Duration elapsed) {
							Fixture.this.rejections.add(endpoint + " " + reason + " " + httpStatus);
						}
					}).build();
			assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus());
			this.server.establishNewSubject("subject");
		}

		private static OAuthAuthorizationServer.@NonNull Builder builder(@NonNull String resource, @NonNull Duration accessTokenLifetime, @NonNull Clock clock) {
			byte[] material = new byte[32];
			for (int i = 0; i < 32; i++) material[i] = (byte) (i + 1);
			var key = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
			return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER + "/authorize"))
					.tokenEndpoint(URI.create(ISSUER + "/token")).jwksEndpoint(URI.create(ISSUER + "/jwks"))
					.revocationEndpoint(URI.create(ISSUER + "/revoke")).introspectionEndpoint(URI.create(ISSUER + "/introspect"))
					.stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("key", Base64.getEncoder().encodeToString(material))).build())
					.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(
							OAuthIssuerSigningKey.fromRsaKeyPair("key", key.getPrivateKey(), key.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(3600)).build()))
					.resources(Map.of(resource, Set.of("read", "write"))).clock(clock).acknowledgeUnpatchedRuntime(true)
					.grantPolicy((context, budget) -> OAuthAuthorizationDecision.withSubject(context.getSubject())
							.authorizedScopesByResource(context.getAuthorizedScopesByResource()).refreshTokenPermitted(context.isRefreshTokenPermitted()).build())
					.accessTokenLifetime(accessTokenLifetime).refreshTokensEnabled(true);
		}

		private @NonNull Map<@NonNull String, @NonNull String> authorization() {
			var fields = new LinkedHashMap<String, String>();
			fields.put("client_id", "client"); fields.put("response_type", "code"); fields.put("redirect_uri", REDIRECT);
			fields.put("resource", this.resource); fields.put("code_challenge_method", "S256"); fields.put("code_challenge", CHALLENGE);
			return fields;
		}
		private @NonNull OAuthAuthorizationResult begin(@NonNull String query) {
			return this.server.beginAuthorizationResult("GET", query, new byte[0], Map.of(), BROWSER);
		}
		private @NonNull OAuthServerInteraction interaction(@NonNull String query) {
			return assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, begin(query)).getInteraction();
		}
		private @NonNull OAuthAuthorizationResult complete(@NonNull OAuthServerInteraction interaction, @NonNull String browser) {
			return this.server.completeAuthorizationResult(interaction.getInteractionValue(), browser, OAuthAuthorizationDecision.withSubject("subject")
					.authorizedScopesByResource(interaction.getRequestedScopesByResource()).refreshTokenPermitted(true).build());
		}
		private @NonNull String code(@NonNull String query) {
			String location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, complete(interaction(query), BROWSER))
					.getResponse().getLocationWithCredentials().orElseThrow().toString();
			return location.substring(location.indexOf("code=") + 5).split("&", 2)[0];
		}
		private @NonNull Map<@NonNull String, @NonNull String> exchange(@NonNull String code) {
			var fields = new LinkedHashMap<String, String>();
			fields.put("grant_type", "authorization_code"); fields.put("client_id", "client"); fields.put("code", code);
			fields.put("redirect_uri", REDIRECT); fields.put("resource", this.resource); fields.put("code_verifier", VERIFIER);
			return fields;
		}
		private @NonNull Map<@NonNull String, @NonNull String> refresh(@NonNull String token) {
			var fields = new LinkedHashMap<String, String>();
			fields.put("grant_type", "refresh_token"); fields.put("client_id", "client");
			fields.put("refresh_token", token); fields.put("resource", this.resource);
			return fields;
		}
		private @NonNull OAuthTokenResult token(@NonNull String body) { return this.server.tokenResult("POST", null, bytes(body), formHeaders()); }
		private @NonNull JsonObject issued(@NonNull String body) {
			return json(assertInstanceOf(OAuthTokenResult.Succeeded.class, token(body)).getResponse().toHttpBodyWithCredentials());
		}
		private @NonNull JsonObject introspect(@NonNull String token) {
			var result = this.server.introspectionResult("POST", null, bytes(form(Map.of("token", token))), basicHeaders("resource-server"));
			return json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, result).getResponse().toHttpBodyWithCredentials());
		}
		private @NonNull OAuthIssuerAccessTokenResult validate(@NonNull String token, @NonNull String resource) {
			return this.server.validateAccessTokenResult(assertInstanceOf(BearerTokenResult.Present.class,
					BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken(), resource);
		}
	}

	private static @NonNull Map<@NonNull String, @NonNull String> with(@NonNull Map<@NonNull String, @NonNull String> fields, @NonNull String name, @Nullable String value) {
		var copy = new LinkedHashMap<>(fields);
		if (value == null) copy.remove(name); else copy.put(name, value);
		return copy;
	}
	private static @NonNull String form(@NonNull Map<@NonNull String, @NonNull String> fields) {
		return String.join("&", fields.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue())).toList());
	}
	private static @NonNull String encode(@NonNull String value) {
		try { return FormUrlEncoding.encode(value); } catch (EncodingException failure) { throw new AssertionError(failure); }
	}
	private static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(StandardCharsets.UTF_8); }
	private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> formHeaders() {
		return Map.of("Content-Type", List.of("application/x-www-form-urlencoded"));
	}
	private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> basicHeaders(@NonNull String clientId) {
		return Map.of("Content-Type", List.of("application/x-www-form-urlencoded"),
				"Authorization", List.of("Basic " + Base64.getEncoder().encodeToString(bytes(clientId + ":secret"))));
	}
	private static @NonNull JsonObject json(byte @NonNull [] body) {
		try { return (JsonObject) JsonCodec.parse(body, JsonLimits.protocolDocument(32_768)); } catch (JsonParseException failure) { throw new AssertionError(failure); }
	}
	private static @NonNull String text(@NonNull JsonObject object, @NonNull String name) { return ((JsonString) object.find(name).orElseThrow()).getValue(); }
	private static @NonNull JsonObject claims(@NonNull String token) { return json(Base64.getUrlDecoder().decode(token.split("\\.", -1)[1])); }

	private static void refused(int status, @NonNull String body, @Nullable String challenge, @NonNull OAuthServerResponse response) {
		assertEquals(status, response.getStatusCode());
		assertEquals(body, new String(response.toHttpBodyWithCredentials(), StandardCharsets.US_ASCII));
		assertTrue(response.getLocationWithCredentials().isEmpty());
		var headers = new LinkedHashMap<String, List<String>>();
		headers.put("Content-Type", List.of("application/json")); headers.put("Cache-Control", List.of("no-store")); headers.put("Pragma", List.of("no-cache"));
		headers.put("Referrer-Policy", List.of("no-referrer")); headers.put("Content-Length", List.of(Integer.toString(body.length())));
		if (challenge != null) headers.put("WWW-Authenticate", List.of(challenge));
		assertEquals(headers, response.getHeaders());
	}
	private static void refused(OAuthServerException.@NonNull Reason reason, @NonNull String body, @NonNull OAuthAuthorizationResult result) {
		var rejected = assertInstanceOf(OAuthAuthorizationResult.Rejected.class, result);
		assertEquals(reason, rejected.getReason());
		refused(400, body, null, rejected.getResponse());
	}
	private static void refused(OAuthServerException.@NonNull Reason reason, @NonNull String body, @NonNull OAuthTokenResult result) {
		var rejected = assertInstanceOf(OAuthTokenResult.Rejected.class, result);
		assertEquals(reason, rejected.getReason());
		refused(400, body, null, rejected.getResponse());
	}

	// Clients that cannot start a sign-in.

	/** Anyone can send this request without a secret, so the answer does not show that the ID belongs to a machine or a resource server. */
	@Test void clientWithoutTheCodePermissionLooksUnknownToTheBrowser() {
		var f = new Fixture(MCP);
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, INVALID_CLIENT, f.begin(form(with(f.authorization(), "client_id", "nobody"))));
		for (String id : List.of("resource-server", "machine", "switched-off"))
			refused(OAuthServerException.Reason.UNAUTHORIZED_CLIENT, INVALID_CLIENT, f.begin(form(with(f.authorization(), "client_id", id))));
		assertEquals(List.of("AUTHORIZATION UNKNOWN_CLIENT 400", "AUTHORIZATION UNAUTHORIZED_CLIENT 400", "AUTHORIZATION UNAUTHORIZED_CLIENT 400", "AUTHORIZATION UNAUTHORIZED_CLIENT 400"), f.rejections);
	}
	/** The token endpoint has accepted the client before it looks at its permissions, so it can name the problem. */
	@Test void tokenEndpointStillSaysThatTheClientLacksThePermission() {
		var f = new Fixture(MCP);
		var body = form(Map.of("grant_type", "authorization_code", "client_id", "switched-off", "code", "rsc1_" + "A".repeat(43), "code_verifier", VERIFIER, "resource", MCP));
		refused(OAuthServerException.Reason.UNAUTHORIZED_CLIENT, "{\"error\":\"unauthorized_client\"}", f.token(body));
	}

	// A grant that is too long for the store.

	@Test void approvalThatCannotBeStoredIsAnInvalidRequestAndCanBeRepeated() {
		var f = new Fixture(MCP + "/" + "r".repeat(1000)); String user = "\u20ac".repeat(255); f.server.establishNewSubject(user);
		var interaction = f.interaction(form(f.authorization())); var before = Map.copyOf(f.store.rows);
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.server.completeAuthorizationResult(interaction.getInteractionValue(), BROWSER,
				OAuthAuthorizationDecision.withSubject(user).authorizedScopesByResource(interaction.getRequestedScopesByResource()).refreshTokenPermitted(true).build()));
		assertEquals(before, f.store.rows); assertEquals(List.of("AUTHORIZATION MALFORMED_REQUEST 400"), f.rejections);
		assertInstanceOf(OAuthAuthorizationResult.Completed.class, f.complete(interaction, BROWSER));
	}

	// Empty scope.

	@Test void emptyScopeRequestsEveryPermittedScope() {
		var f = new Fixture(MCP);
		assertEquals(Map.of(MCP, Set.of("read", "write")), f.interaction(form(f.authorization()) + "&scope=").getRequestedScopesByResource());
		assertEquals(Map.of(MCP, Set.of("read", "write")), f.interaction(form(f.authorization())).getRequestedScopesByResource());
		var first = f.issued(form(f.exchange(f.code(form(f.authorization())))));
		assertEquals("read write", text(f.issued(form(f.refresh(text(first, "refresh_token"))) + "&scope="), "scope"));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> otherInvalidScopesAreStillRefused() {
		return Stream.of("+", "%20", "read++write", "+read", "read+", "admin", "%00", "read%22").map(scope -> DynamicTest.dynamicTest(scope, () -> {
			var f = new Fixture(MCP);
			refused(OAuthServerException.Reason.INVALID_SCOPE, "{\"error\":\"invalid_scope\"}", f.begin(form(f.authorization()) + "&scope=" + scope));
			String token = text(f.issued(form(f.exchange(f.code(form(f.authorization()))))), "refresh_token");
			refused(OAuthServerException.Reason.INVALID_SCOPE, "{\"error\":\"invalid_scope\"}", f.token(form(f.refresh(token)) + "&scope=" + scope));
			f.issued(form(f.refresh(token)));
		}));
	}
	/** The user approved one scope of two. A scope on the exchange neither narrows nor widens that. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> scopeOnACodeExchangeIsIgnored() {
		return Stream.of("", "read", "write", "read+write", "admin", "read++write").map(scope -> DynamicTest.dynamicTest("scope=" + scope, () -> {
			var f = new Fixture(MCP);
			var issued = f.issued(form(f.exchange(f.code(form(f.authorization()) + "&scope=read"))) + "&scope=" + scope);
			assertEquals("read", text(issued, "scope"));
			assertEquals("read", text(claims(text(issued, "access_token")), "scope"));
		}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> scopeOnACodeExchangeIsStillBoundedAndUnique() {
		return Stream.of("&scope=read&scope=read", "&scope=&scope=", "&scope=%ZZ", "&scope=%FF", "&scope=" + "x".repeat(70_000))
				.map(suffix -> DynamicTest.dynamicTest(suffix.substring(0, Math.min(30, suffix.length())), () -> {
					var f = new Fixture(MCP);
					String exchange = form(f.exchange(f.code(form(f.authorization()))));
					refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.token(exchange + suffix));
					f.issued(exchange);
				}));
	}

	// The two spellings of a resource without a path.

	@TestFactory @NonNull Stream<@NonNull DynamicTest> bothRootPathSpellingsNameTheConfiguredResource() {
		return Stream.of(MCP, MCP + "/", "http://localhost:8080", "http://localhost:8080/", MCP + "?tenant=a", MCP + "/?tenant=a").map(configured -> DynamicTest.dynamicTest(configured, () -> {
			var f = new Fixture(configured);
			String other = configured.matches("https?://[^/?]*/.*") ? configured.replaceFirst("(https?://[^/?]*)/", "$1") : configured.replaceFirst("(https?://[^/?]*)", "$1/");
			assertNotEquals(configured, other);
			for (String named : List.of(configured, other)) {
				assertEquals(Set.of(configured), f.interaction(form(with(f.authorization(), "resource", named))).getRequestedScopesByResource().keySet());
				var first = f.issued(form(with(f.exchange(f.code(form(with(f.authorization(), "resource", named)))), "resource", named)));
				var second = f.issued(form(with(f.refresh(text(first, "refresh_token")), "resource", named)));
				for (var issued : List.of(first, second)) {
					String token = text(issued, "access_token");
					assertEquals(configured, text(claims(token), "aud"));
					assertEquals(configured, text(f.introspect(token), "aud"));
					assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class, f.validate(token, configured));
				}
				String revocation = form(Map.of("client_id", "client", "token", text(second, "refresh_token"), "resource", named));
				assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.server.revokeResult("POST", null, bytes(revocation), formHeaders()));
				assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class, f.validate(text(second, "access_token"), configured));
			}
		}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> noOtherDifferenceIsNormalized() {
		return Stream.of(MCP + "//", MCP + "/mcp", MCP + "/.", MCP + "?", MCP + "/?", MCP + "?x=1", "https://MCP.example.com", "https://mcp.example.com:443", "https://mcp.example.com:443/",
				"HTTPS://mcp.example.com/", "http://mcp.example.com", "http://mcp.example.com/", "https://mcp.example.com./", "https://other.example.com/").map(named -> DynamicTest.dynamicTest(named, () -> {
			var f = new Fixture(MCP);
			refused(OAuthServerException.Reason.INVALID_RESOURCE, INVALID_TARGET, f.begin(form(with(f.authorization(), "resource", named))));
			String code = f.code(form(f.authorization()));
			assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(form(with(f.exchange(code), "resource", named))));
			String token = text(f.issued(form(f.exchange(code))), "refresh_token");
			assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(form(with(f.refresh(token), "resource", named))));
			f.issued(form(f.refresh(token)));
		}));
	}
	@Test void aPathKeepsItsExactSpelling() {
		var f = new Fixture(MCP + "/mcp");
		refused(OAuthServerException.Reason.INVALID_RESOURCE, INVALID_TARGET, f.begin(form(with(f.authorization(), "resource", MCP + "/mcp/"))));
		var slash = new Fixture(MCP + "/mcp/");
		refused(OAuthServerException.Reason.INVALID_RESOURCE, INVALID_TARGET, slash.begin(form(with(slash.authorization(), "resource", MCP + "/mcp"))));
		var other = new Fixture("urn:example:mcp");
		refused(OAuthServerException.Reason.INVALID_RESOURCE, INVALID_TARGET, other.begin(form(with(other.authorization(), "resource", "urn:example:mcp/"))));
	}
	/** A resource server and its metadata use the configured spelling, so a token for the other one is not accepted there. */
	@Test void resourceServersNameOnlyTheConfiguredSpelling() {
		var f = new Fixture(MCP);
		String token = text(f.issued(form(f.exchange(f.code(form(f.authorization()))))), "access_token");
		assertThrows(IllegalArgumentException.class, () -> f.validate(token, MCP + "/"));
		var rejected = assertInstanceOf(OAuthIntrospectionResult.Rejected.class, f.server.introspectionResult("POST", null,
				bytes(form(Map.of("token", token, "resource", MCP + "/"))), basicHeaders("resource-server")));
		assertEquals(OAuthServerException.Reason.INVALID_RESOURCE, rejected.getReason());
		assertFalse(new String(f.server.metadataResponse("GET").toHttpBodyWithCredentials(), StandardCharsets.UTF_8).contains(MCP));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aConfigurationWithBothSpellingsIsRefused() {
		return Stream.of(MCP, "http://localhost:8080", MCP + "?tenant=a").map(resource -> DynamicTest.dynamicTest(resource, () -> {
			String slash = resource.replaceFirst("(https?://[^/?]*)", "$1/");
			var both = Map.of(resource, Set.of("read"), slash, Set.of("read"));
			assertThrows(IllegalArgumentException.class, () -> OAuthAuthorizationServer.withIssuer(ISSUER).resources(both));
			assertThrows(IllegalArgumentException.class, () -> OAuthServerClientRegistration.withClientId("client").allowedScopesByResource(both));
			assertThrows(IllegalArgumentException.class, () -> OAuthServerClientRegistration.withClientId("client").introspectionResources(both.keySet()));
			var different = Map.of(resource, Set.of("read"), MCP + "/mcp", Set.of("read"), MCP + "/mcp/", Set.of("read"));
			assertDoesNotThrow(() -> OAuthAuthorizationServer.withIssuer(ISSUER).resources(different));
			assertDoesNotThrow(() -> OAuthServerClientRegistration.withClientId("client").allowedScopesByResource(different).introspectionResources(different.keySet()));
		}));
	}

	// An access-token lifetime with a fraction of a second.

	@TestFactory @NonNull Stream<@NonNull DynamicTest> fractionalAccessTokenLifetimeWorksAtEveryPartOfASecond() {
		return Stream.of("PT300.5S", "PT300.000000001S", "PT300.999999999S", "PT300S").flatMap(lifetime -> Stream.of(0, 499_999_999, 500_000_000, 999_999_999)
				.map(nanos -> DynamicTest.dynamicTest(lifetime + " at " + nanos, () -> {
					Instant now = NOW.plusNanos(nanos);
					var f = new Fixture(MCP, Duration.parse(lifetime), now);
					var first = f.issued(form(f.exchange(f.code(form(f.authorization())))));
					var second = f.issued(form(f.refresh(text(first, "refresh_token"))));
					for (var issued : List.of(first, second)) {
						String token = text(issued, "access_token");
						var succeeded = assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class, f.validate(token, MCP));
						Instant expiry = succeeded.getAccessToken().getExpiresAt().orElseThrow();
						assertEquals(now.plus(Duration.parse(lifetime)).getEpochSecond(), expiry.getEpochSecond());
						assertEquals("read write", text(f.introspect(token), "scope"));
					}
				})));
	}

	// Reasons for the operator. The HTTP answer does not change.

	@Test void unknownClientHasItsOwnReasonEverywhere() {
		var f = new Fixture(MCP);
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, INVALID_CLIENT, f.begin(form(with(f.authorization(), "client_id", "other"))));
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, INVALID_CLIENT, f.begin(form(with(f.authorization(), "client_id", "https://client.example/metadata.json"))));
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, INVALID_CLIENT, f.token(form(with(f.refresh("rsr1_" + BROWSER), "client_id", "other"))));
		var basic = assertInstanceOf(OAuthTokenResult.Rejected.class, f.server.tokenResult("POST", null, bytes(form(with(f.refresh("rsr1_" + BROWSER), "client_id", null))), basicHeaders("other")));
		assertEquals(OAuthServerException.Reason.UNKNOWN_CLIENT, basic.getReason());
		refused(401, INVALID_CLIENT, "Basic realm=\"oauth\"", basic.getResponse());
		var revocation = assertInstanceOf(OAuthRevocationResult.Rejected.class, f.server.revokeResult("POST", null, bytes(form(Map.of("client_id", "other", "token", "x"))), formHeaders()));
		assertEquals(OAuthServerException.Reason.UNKNOWN_CLIENT, revocation.getReason());
		refused(400, INVALID_CLIENT, null, revocation.getResponse());
		var introspection = assertInstanceOf(OAuthIntrospectionResult.Rejected.class, f.server.introspectionResult("POST", null, bytes(form(Map.of("token", "x"))), basicHeaders("other")));
		assertEquals(OAuthServerException.Reason.UNKNOWN_CLIENT, introspection.getReason());
		refused(401, INVALID_CLIENT, "Basic realm=\"oauth\"", introspection.getResponse());
		assertEquals(List.of("AUTHORIZATION UNKNOWN_CLIENT 400", "AUTHORIZATION UNKNOWN_CLIENT 400", "TOKEN UNKNOWN_CLIENT 400", "TOKEN UNKNOWN_CLIENT 401",
				"REVOCATION UNKNOWN_CLIENT 400", "INTROSPECTION UNKNOWN_CLIENT 401"), f.rejections);
		// A missing client ID and a known client that fails to authenticate are not unknown clients.
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.begin(form(with(f.authorization(), "client_id", null))));
		refused(OAuthServerException.Reason.INVALID_CLIENT, INVALID_CLIENT, f.token(form(with(f.refresh("rsr1_" + BROWSER), "client_id", null))));
		refused(OAuthServerException.Reason.INVALID_CLIENT, INVALID_CLIENT, f.token(form(with(f.refresh("rsr1_" + BROWSER), "client_id", "resource-server"))));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> anotherRedirectHasItsOwnReason() {
		return Stream.of("https://client.example/other", REDIRECT + "/", "https://CLIENT.example/callback", "http://client.example/callback", "https://evil.example/callback", "https://client.example:443/callback")
				.map(redirect -> DynamicTest.dynamicTest(redirect, () -> {
					var f = new Fixture(MCP);
					refused(OAuthServerException.Reason.REDIRECT_NOT_TRUSTED, INVALID_REQUEST, f.begin(form(with(f.authorization(), "redirect_uri", redirect))));
					assertEquals(List.of("AUTHORIZATION REDIRECT_NOT_TRUSTED 400"), f.rejections);
					// The token endpoint keeps its answer and its reason.
					refused(OAuthServerException.Reason.INVALID_GRANT, "{\"error\":\"invalid_grant\"}", f.token(form(with(f.exchange(f.code(form(f.authorization()))), "redirect_uri", redirect))));
				}));
	}
	@Test void missingPkceHasItsOwnReason() {
		var f = new Fixture(MCP);
		for (String value : new String[]{null, ""}) {
			refused(OAuthServerException.Reason.PKCE_REQUIRED, INVALID_REQUEST, f.begin(form(with(f.authorization(), "code_challenge", value))));
			refused(OAuthServerException.Reason.PKCE_REQUIRED, INVALID_REQUEST, f.begin(form(with(f.authorization(), "code_challenge_method", value))));
		}
		refused(OAuthServerException.Reason.PKCE_REQUIRED, INVALID_REQUEST, f.begin(form(with(with(f.authorization(), "code_challenge", VERIFIER), "code_challenge_method", "plain"))));
		refused(OAuthServerException.Reason.PKCE_REQUIRED, INVALID_REQUEST, f.token(form(with(f.exchange("rsc1_" + BROWSER), "code_verifier", null))));
		assertEquals(Set.of("AUTHORIZATION PKCE_REQUIRED 400", "TOKEN PKCE_REQUIRED 400"), Set.copyOf(f.rejections));
		// A challenge or a verifier that is present but malformed is a malformed request.
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.begin(form(with(f.authorization(), "code_challenge", "short"))));
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.token(form(with(f.exchange("rsc1_" + BROWSER), "code_verifier", "short"))));
	}
	@Test void completedInteractionHasItsOwnReasonForItsBrowserOnly() {
		var f = new Fixture(MCP);
		var interaction = f.interaction(form(f.authorization()));
		assertInstanceOf(OAuthAuthorizationResult.Completed.class, f.complete(interaction, BROWSER));
		refused(OAuthServerException.Reason.INTERACTION_REUSED, INVALID_REQUEST, f.complete(interaction, BROWSER));
		refused(OAuthServerException.Reason.INTERACTION_REUSED, INVALID_REQUEST, f.server.resumeAuthorizationResult(interaction.getInteractionValue(), BROWSER));
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.complete(interaction, "B".repeat(42) + "A"));
		refused(OAuthServerException.Reason.MALFORMED_REQUEST, INVALID_REQUEST, f.server.resumeAuthorizationResult("B".repeat(42) + "A", BROWSER));
		assertEquals(List.of("AUTHORIZATION INTERACTION_REUSED 400", "AUTHORIZATION INTERACTION_REUSED 400", "AUTHORIZATION MALFORMED_REQUEST 400", "AUTHORIZATION MALFORMED_REQUEST 400"), f.rejections);
		assertNotNull(requireNonNull(f.interaction(form(f.authorization()))).getInteractionValue());
	}
}
