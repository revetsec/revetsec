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

import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.AccessTokenAcquisitionResult;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.ClientCredentialsTokenSource;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.TokenIntrospectionClient;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.BROWSER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.*;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** How a registered client gets an access token for itself, in the request shapes that provisioning services send. */
final class OAuthClientCredentialsTests {
	private static final @NonNull String GRANT = "grant_type=client_credentials", BASIC = MACHINE + ":secret", BODY = "&client_id=" + MACHINE + "&client_secret=secret";
	private final @NonNull OAuthMachineClientFixture issuer = new OAuthMachineClientFixture();
	OAuthClientCredentialsTests() { }
	private static @NonNull String header(@NonNull String token) { return new String(Base64.getUrlDecoder().decode(token.split("\\.", -1)[0]), StandardCharsets.UTF_8); }
	private static @NonNull Set<@NonNull String> scopes(@NonNull JsonObject json) { return Set.of(text(json, "scope").split(" ")); }

	@TestFactory @NonNull Stream<@NonNull DynamicTest> provisioningServiceGetsATokenForItself() {
		Set<String> all = Set.of("scim", "scim.read"), one = Set.of("scim"); Map<String, Set<String>> requests = new LinkedHashMap<>();
		requests.put("", all); requests.put("&scope=", all); requests.put("&scope=scim", one); requests.put("&scope=scim+scim.read", all);
		requests.put("&resource=", all); requests.put("&resource=https%3A%2F%2Fscim.example%2Fv2", all);
		// A service may add parameters that this grant does not use.
		requests.put("&audience=x&state=y", all);
		return requests.entrySet().stream().flatMap(request -> Stream.of("header", "header and matching client_id", "body").map(method -> DynamicTest.dynamicTest(method + " " + request.getKey(), () -> {
			String body = GRANT + request.getKey() + (method.equals("body") ? BODY : method.equals("header") ? "" : "&client_id=" + MACHINE);
			var issuer = new OAuthMachineClientFixture();
			OAuthServerResponse response = assertInstanceOf(OAuthTokenResult.Succeeded.class, issuer.request(body, method.equals("body") ? null : BASIC)).getResponse();
			assertEquals(200, response.getStatusCode()); assertEquals(List.of("no-store"), response.getHeaders().get("Cache-Control"));
			JsonObject json = json(response); String token = text(json, "access_token");
			assertEquals(Set.of("access_token", "token_type", "expires_in", "scope"), json.getMembers().keySet());
			assertEquals("Bearer", text(json, "token_type")); assertEquals(request.getValue(), scopes(json));
			JsonObject claims = claims(token);
			assertEquals(Set.of("iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope"), claims.getMembers().keySet());
			assertEquals(List.of(ISSUER, MACHINE, MACHINE, SCIM), Stream.of("iss", "sub", "client_id", "aud").map(name -> text(claims, name)).toList());
			assertEquals(request.getValue(), scopes(claims)); assertTrue(header(token).contains("\"at+jwt\"") && header(token).contains("\"RS256\""));
			assertTrue(issuer.accepts(token));
			assertEquals(List.of("repository " + MACHINE, "verifier " + MACHINE, "repository " + MACHINE), issuer.calls);
			assertEquals(List.of("TOKEN 200", "CLIENT_ACCESS_TOKEN_VALIDATION null"), issuer.events);
		})));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> otherRequestsAreRefusedAndWriteNothing() {
		record Refusal(@NonNull String body, @Nullable String basic, OAuthServerException.@NonNull Reason reason, int status, @NonNull String error, @NonNull List<@NonNull String> calls) { }
		List<String> none = List.of(), known = List.of("repository " + MACHINE), checked = List.of("repository " + MACHINE, "verifier " + MACHINE);
		Map<String, Refusal> refusals = new LinkedHashMap<>();
		refusals.put("secret in header and body", new Refusal(GRANT + BODY, BASIC, MALFORMED_REQUEST, 400, "invalid_request", none));
		refusals.put("another client_id beside the header", new Refusal(GRANT + "&client_id=customer-2", BASIC, MALFORMED_REQUEST, 400, "invalid_request", none));
		for (String field : List.of("code", "redirect_uri", "code_verifier", "refresh_token", "assertion"))
			refusals.put(field, new Refusal(GRANT + "&" + field + "=x", BASIC, MALFORMED_REQUEST, 400, "invalid_request", none));
		refusals.put("no secret", new Refusal(GRANT + "&client_id=" + MACHINE, null, INVALID_CLIENT, 400, "invalid_client", known));
		refusals.put("wrong secret in the header", new Refusal(GRANT, MACHINE + ":wrong", INVALID_CLIENT, 401, "invalid_client", checked));
		refusals.put("wrong secret in the body", new Refusal(GRANT + "&client_id=" + MACHINE + "&client_secret=wrong", null, INVALID_CLIENT, 400, "invalid_client", checked));
		refusals.put("unknown client", new Refusal(GRANT, "customer-9:secret", UNKNOWN_CLIENT, 401, "invalid_client", List.of("repository customer-9")));
		refusals.put("public browser client", new Refusal(GRANT + "&client_id=browser", null, UNAUTHORIZED_CLIENT, 400, "unauthorized_client", List.of("repository browser")));
		refusals.put("resource server", new Refusal(GRANT, "gateway:secret", UNAUTHORIZED_CLIENT, 400, "unauthorized_client", List.of("repository gateway", "verifier gateway")));
		refusals.put("another resource", new Refusal(GRANT + "&resource=https%3A%2F%2Fscim.example%2Fother", BASIC, INVALID_RESOURCE, 400, "invalid_target", checked));
		refusals.put("the resource of users", new Refusal(GRANT + "&resource=https%3A%2F%2Fresource.example%2Fmcp", BASIC, INVALID_RESOURCE, 400, "invalid_target", checked));
		refusals.put("unregistered scope", new Refusal(GRANT + "&scope=scim+admin", BASIC, INVALID_SCOPE, 400, "invalid_scope", checked));
		refusals.put("scope of users", new Refusal(GRANT + "&scope=read", BASIC, INVALID_SCOPE, 400, "invalid_scope", checked));
		return refusals.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			Refusal refusal = entry.getValue(); var issuer = new OAuthMachineClientFixture(); var before = Map.copyOf(issuer.store.rows);
			var rejected = assertInstanceOf(OAuthTokenResult.Rejected.class, issuer.request(refusal.body(), refusal.basic()));
			assertEquals(refusal.reason(), rejected.getReason()); assertEquals(refusal.status(), rejected.getResponse().getStatusCode());
			assertEquals("{\"error\":\"" + refusal.error() + "\"}", json(rejected.getResponse()).toJson());
			// Only a client that used the header is told to use it.
			assertEquals(refusal.status() == 401, rejected.getResponse().getHeaders().containsKey("WWW-Authenticate"));
			assertEquals(refusal.calls(), issuer.calls); assertEquals(List.of("TOKEN " + refusal.reason() + " " + refusal.status()), issuer.events);
			assertEquals(before, issuer.store.rows); assertEquals(0, issuer.store.commits);
		}));
	}
	@Test void issuerWithoutMachineResourcesDoesNotOfferTheGrant() {
		this.issuer.server = this.issuer.build(builder -> builder.clientCredentialsResources(null));
		assertEquals(UNSUPPORTED_GRANT_TYPE, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT, BASIC)).getReason());
		assertEquals(List.of(), this.issuer.calls);
	}
	/** A client ID can be a URL. This grant never reads a document from it: the machine must be registered. */
	@Test void clientMetadataDocumentNeverServesAMachine() {
		var documents = OAuthClientMetadataPolicy.fromAddressResolverAndCache((host, budget) -> { throw new AssertionError("no lookup"); }, InMemoryOAuthClientMetadataCache.fromMaximumEntries(1));
		this.issuer.server = this.issuer.build(builder -> builder.clientMetadataPolicy(documents)); String id = "https://machine.example/client.json";
		for (String secret : List.of("", "&client_secret=secret"))
			assertEquals(UNKNOWN_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT + "&client_id=" + OAuthIssuerEngineFixture.encode(id) + secret, null)).getReason());
		this.issuer.register(this.issuer.machine(id).build());
		String token = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(GRANT + "&client_id=" + OAuthIssuerEngineFixture.encode(id) + "&client_secret=secret", null)).getResponse()), "access_token");
		assertTrue(this.issuer.accepts(token)); this.issuer.clients.remove(id); assertFalse(this.issuer.accepts(token));
	}
	/** Only what the registration and the issuer both allow is granted. */
	@Test void scopesAreLimitedByTheRegistrationAndTheIssuer() {
		this.issuer.server = this.issuer.build(builder -> builder.clientCredentialsResources(Map.of(SCIM, Set.of("scim", "other"))));
		assertEquals(Set.of("scim"), scopes(this.issuer.issued("")));
		for (String scope : List.of("scim.read", "other"))
			assertEquals(INVALID_SCOPE, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT + "&scope=" + scope, BASIC)).getReason());
		// Nothing is left to grant. The client gets a refusal, not a token without a scope.
		this.issuer.server = this.issuer.build(builder -> builder.clientCredentialsResources(Map.of(SCIM, Set.of("other"))));
		assertEquals(INVALID_SCOPE, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT, BASIC)).getReason());
		this.issuer.server = this.issuer.build(builder -> builder.clientCredentialsResources(Map.of(SCIM + "/new", Set.of("scim"))));
		assertEquals(INVALID_RESOURCE, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT, BASIC)).getReason());
	}
	/** Some services require tokens that last at least an hour, and expiry is rounded down to a whole second. */
	@Test void defaultLifetimeStaysAboveAnHour() {
		assertEquals(5399, number(this.issuer.issued(""), "expires_in"));
		for (var setting : Map.of(Duration.ofMinutes(60), 3599L, Duration.ofHours(6), 21599L, Duration.ofMinutes(5), 299L).entrySet()) {
			this.issuer.server = this.issuer.build(builder -> builder.clientAccessTokenLifetime(setting.getKey()));
			JsonObject response = this.issuer.issued(""), claims = claims(text(response, "access_token"));
			assertEquals(setting.getValue(), number(response, "expires_in")); assertEquals(setting.getKey().toSeconds(), number(claims, "exp") - number(claims, "iat"));
		}
	}
	@Test void oneRecordIsWrittenAndKeptAsLongAsTheTokenCouldBeUsed() {
		JsonObject claims = claims(this.issuer.token()); OAuthStoreTransaction commit = requireNonNull(this.issuer.store.lastTransaction);
		assertEquals(1, commit.getMutations().size()); assertEquals(2, commit.getConditions().size()); // The issuer's fence and the absent record.
		OAuthStoreEntry entry = this.issuer.entries(CLIENT_ACCESS_TOKEN).get(0); long expires = number(claims, "exp");
		assertTrue(entry.getKey().getStorageKey().endsWith(":" + text(claims, "jti")));
		// Clock skew, the deadline of a request and the age of cached keys come on top.
		assertEquals(Instant.ofEpochSecond(expires + 30 + 10 + 60), entry.getRetainUntil());
		JsonObject record = IssuerTestRecords.open(new OAuthStoreRecordCodec(ISSUER, OAuthIssuerEngineFixture.sealer(), 3800), entry, this.issuer.clock);
		assertEquals("ISSUED", text(record, "status")); assertEquals(MACHINE, text(record, "clientId")); assertEquals(SCIM, text(record, "resource")); assertEquals(expires, number(record, "expires"));
		assertEquals(0, this.issuer.entries(OAuthStoreKey.Kind.GRANT).size());
	}

	@Test void aMachineTokenMustFitValidationIntrospectionAndRevocationBeforeItIsStored() {
		String id = "c".repeat(200), basic = id + ":secret";
		this.issuer.register(this.issuer.machine(id).build());
		String token = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(GRANT, basic)).getResponse()), "access_token");
		int exact = OAuthIssuerEngineFixture.form(Map.of("token", token, "resource", SCIM)).length();
		assertTrue(token.length() > 1024);
		for (int limit : List.of(1024, exact - 1)) {
			this.issuer.server = this.issuer.build(builder -> builder.maximumRequestBodyBytes(limit));
			var before = Map.copyOf(this.issuer.store.rows);
			assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerException.class, () -> this.issuer.request(GRANT, basic)).getReason());
			assertEquals(before, this.issuer.store.rows);
		}
		this.issuer.server = this.issuer.build(builder -> builder.maximumRequestBodyBytes(exact));
		String fits = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(GRANT, basic)).getResponse()), "access_token");
		assertTrue(this.issuer.accepts(fits)); assertTrue(this.issuer.active(fits, SCIM));
		this.issuer.revoke(fits, "", basic);
		assertFalse(this.issuer.accepts(fits));
	}
	@Test void revocationCountsTheEncodedSecretWhenTheClientAuthenticatesInTheBody() {
		String id = "c".repeat(160);
		this.issuer.register(this.issuer.machine(id).build());
		String secret = "a+".repeat(30);
		this.issuer.secrets.add(secret);
		String credentials = OAuthIssuerEngineFixture.form(Map.of("client_id", id, "client_secret", secret));
		String body = GRANT + "&" + credentials;
		String token = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(body, null)).getResponse()), "access_token");
		int exact = "token=".length() + token.length() + 1 + credentials.length();
		this.issuer.server = this.issuer.build(builder -> builder.maximumRequestBodyBytes(exact - 1));
		assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerException.class, () -> this.issuer.request(body, null)).getReason());
		this.issuer.server = this.issuer.build(builder -> builder.maximumRequestBodyBytes(exact));
		String issued = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(body, null)).getResponse()), "access_token");
		this.issuer.revoke(issued, "&" + credentials, null);
		assertFalse(this.issuer.accepts(issued));
	}
	@Test void roomForAnAssertionOnRevocationIsCheckedBeforeTheProofIsConsumed() {
		var issuer = new OAuthMachineClientFixture(builder -> builder.maximumRequestBodyBytes(1024).clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)));
		issuer.register(issuer.machine().authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		String body = GRANT + "&client_assertion_type=" + ClientAssertionFixture.TYPE + "&client_assertion=" + ClientAssertionFixture.from(MACHINE, ISSUER, NOW).signed();
		assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerException.class, () -> issuer.request(body, null)).getReason());
		assertTrue(issuer.entries(CLIENT_ACCESS_TOKEN).isEmpty());
		assertTrue(issuer.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).isEmpty());
		issuer.server = issuer.build(builder -> builder.maximumRequestBodyBytes(1024).refreshTokensEnabled(false).revocationEndpoint(null).clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)));
		assertInstanceOf(OAuthTokenResult.Succeeded.class, issuer.request(body, null));
	}
	@Test void theClientAssertionMustStillBeCurrentAtCommit() {
		var issuer = new OAuthMachineClientFixture(builder -> builder.clockSkew(Duration.ZERO).clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)));
		issuer.register(issuer.machine().authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		String assertion = ClientAssertionFixture.from(MACHINE, ISSUER, NOW).expires(NOW.plusSeconds(1)).signed();
		issuer.store.beforeCommit = () -> issuer.store.authorityNow = NOW.plusSeconds(1);
		var result = issuer.request(GRANT + "&client_assertion_type=" + ClientAssertionFixture.TYPE + "&client_assertion=" + assertion, null);
		assertEquals(INVALID_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, result).getReason());
		assertTrue(issuer.entries(CLIENT_ACCESS_TOKEN).isEmpty());
		assertTrue(issuer.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).isEmpty());
	}
	/** A machine can hold a key instead of a secret. Its assertion works once, and is stored as used together with the token. */
	@Test void machineCanProveItselfWithAKey() {
		var issuer = new OAuthMachineClientFixture(builder -> builder.clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)));
		issuer.register(issuer.machine().authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		String assertion = ClientAssertionFixture.from(MACHINE, ISSUER, NOW).signed(), body = GRANT + "&client_assertion_type=" + ClientAssertionFixture.TYPE + "&client_assertion=";
		String token = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, issuer.request(body + assertion, null)).getResponse()), "access_token");
		assertEquals(2, requireNonNull(issuer.store.lastTransaction).getMutations().size()); assertEquals(1, issuer.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		assertTrue(issuer.accepts(token)); assertTrue(issuer.active(token, SCIM));
		for (String wrong : List.of(body + assertion, GRANT + BODY, body + ClientAssertionFixture.from(MACHINE, ISSUER, NOW).jti("2").key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).signed()))
			assertEquals(INVALID_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, issuer.request(wrong, null)).getReason());
		assertEquals(1, issuer.entries(CLIENT_ACCESS_TOKEN).size()); assertTrue(issuer.accepts(token));
		issuer.revoke(token, "&client_assertion_type=" + ClientAssertionFixture.TYPE + "&client_assertion=" + ClientAssertionFixture.from(MACHINE, ISSUER, NOW).jti("3").signed(), null);
		assertFalse(issuer.accepts(token));
	}
	/** After a conflict everything is read again, so a client that was cut off in between gets nothing. */
	@Test void conflictStartsOverAtTheRegistration() {
		this.issuer.store.conflicts = 1; assertTrue(this.issuer.accepts(this.issuer.token()));
		assertEquals(1, this.issuer.entries(CLIENT_ACCESS_TOKEN).size()); this.issuer.calls.clear();
		this.issuer.store.conflicts = 1; this.issuer.store.beforeCommit = () -> this.issuer.clients.remove(MACHINE);
		assertEquals(UNKNOWN_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT, BASIC)).getReason());
		assertEquals(List.of("repository " + MACHINE, "verifier " + MACHINE, "repository " + MACHINE), this.issuer.calls);
		assertEquals(1, this.issuer.entries(CLIENT_ACCESS_TOKEN).size());
	}
	/** If everything is revoked while the secret of a request is checked, the secret has to be right afterwards as well. */
	@Test void revocationOfAllTokensDuringTheSecretCheckCountsForThisRequest() {
		for (boolean leaked : new boolean[] {true, false}) {
			var issuer = new OAuthMachineClientFixture(); String before = issuer.token(); var revocations = new AtomicInteger();
			issuer.register(issuer.machine().authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, presented, budget) -> {
				issuer.calls.add("verifier " + id); boolean known = issuer.secrets.contains(new String(presented, StandardCharsets.UTF_8));
				if (revocations.getAndIncrement() == 0) { if (leaked) issuer.secrets.clear(); issuer.server.revokeAllGrants(); }
				return known;
			})).build());
			issuer.calls.clear(); OAuthTokenResult result = issuer.request(GRANT, BASIC);
			assertEquals(List.of("repository " + MACHINE, "verifier " + MACHINE, "repository " + MACHINE, "verifier " + MACHINE), issuer.calls);
			if (leaked) assertEquals(INVALID_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, result).getReason());
			else assertTrue(issuer.accepts(text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse()), "access_token")));
			assertEquals(leaked ? 1 : 2, issuer.entries(CLIENT_ACCESS_TOKEN).size()); assertFalse(issuer.accepts(before));
		}
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> storeAndRepositoryFaultsReleaseNoToken() {
		record Fault(OAuthServerException.@NonNull Reason expected, @NonNull Consumer<@NonNull OAuthMachineClientFixture> cause) { }
		Map<String, Fault> faults = new LinkedHashMap<>();
		faults.put("endless conflicts", new Fault(STORE_UNAVAILABLE, issuer -> issuer.store.conflicts = 100));
		faults.put("unknown outcome, not written", new Fault(COMMIT_OUTCOME_UNKNOWN, issuer -> issuer.store.unknownBefore = true));
		faults.put("unknown outcome, written", new Fault(COMMIT_OUTCOME_UNKNOWN, issuer -> issuer.store.unknownAfter = true));
		faults.put("store fault", new Fault(STORE_UNAVAILABLE, issuer -> issuer.store.fault = new IllegalStateException("private")));
		faults.put("repository fault", new Fault(SERVICE_UNAVAILABLE, issuer -> issuer.beforeLookup = () -> { throw new IllegalStateException("private"); }));
		return faults.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			var issuer = new OAuthMachineClientFixture(); entry.getValue().cause().accept(issuer);
			var failure = assertThrows(OAuthServerException.class, () -> issuer.request(GRANT, BASIC));
			assertEquals(entry.getValue().expected(), failure.getReason()); assertNull(failure.getCause()); assertEquals(List.of("TOKEN " + failure.getReason()), issuer.events);
		}));
	}
	/** If the store's time passes the expiry before the commit, nothing is written and the client does not get a token that has already ended. */
	@Test void tokenThatEndsBeforeItIsWrittenIsNotIssued() {
		this.issuer.store.beforeCommit = () -> this.issuer.store.authorityNow = NOW.plus(Duration.ofMinutes(90));
		assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(GRANT, BASIC)); assertEquals(List.of(), this.issuer.entries(CLIENT_ACCESS_TOKEN));
	}
	/** A registration that is too long is the application's mistake. It shows before a token exists that could not be revoked any more. */
	@Test void recordThatCouldNotBeRevokedIsNeverIssued() {
		String id = "c".repeat(200); this.issuer.register(this.issuer.machine(id).build()); Set<Boolean> seen = new LinkedHashSet<>();
		for (int limit = 1100; limit <= 1700; limit++) {
			int maximum = limit; this.issuer.server = this.issuer.build(builder -> builder.maximumStoreRecordBytes(maximum)); int rows = this.issuer.store.rows.size();
			try {
				String token = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request(GRANT, id + ":secret")).getResponse()), "access_token");
				this.issuer.revoke(token, "", id + ":secret"); assertFalse(this.issuer.accepts(token), "limit " + limit); seen.add(true);
			} catch (OAuthServerException refused) { assertEquals(CONFIGURATION_INVALID, refused.getReason()); assertEquals(rows, this.issuer.store.rows.size()); seen.add(false); }
		}
		assertEquals(Set.of(false, true), seen);
	}
	/** A key must stay published until the last token it signed has ended, so the longer lifetime needs a later retirement. */
	@Test void signingKeyMustOutliveTheToken() {
		Duration margin = Duration.ofSeconds(30 + 10 + 60);
		for (Duration left : List.of(Duration.ofMinutes(90).plus(margin), Duration.ofMinutes(90).plus(margin).minusSeconds(1))) {
			Instant retiresAt = NOW.plus(left);
			this.issuer.server = this.issuer.build(builder -> builder.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys().retirementNotBefore(Map.of("key", retiresAt)).build())));
			if (left.equals(Duration.ofMinutes(90).plus(margin))) assertTrue(this.issuer.accepts(this.issuer.token()));
			else assertEquals(SERVICE_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> this.issuer.request(GRANT, BASIC)).getReason());
		}
	}

	private static void invalid(@NonNull UnaryOperator<OAuthAuthorizationServer.@NonNull Builder> settings, @NonNull Class<? extends @NonNull RuntimeException> type, @NonNull ConfigurationDiagnostic @NonNull ... expected) {
		new OAuthMachineClientFixture().build(valid -> {
			var builder = settings.apply(valid); assertEquals(Set.of(expected), Set.copyOf(builder.configurationDiagnostics())); assertThrows(type, builder::build);
			return builder.authorizationEndpoint(at("/authorize")).resources(OAuthIssuerEngineFixture.resources()).clientCredentialsResources(null).clientAccessTokenLifetime(null).maximumResources(null)
					.grantPolicy((context, budget) -> { throw new AssertionError("no grant"); });
		});
	}
	private static OAuthAuthorizationServer.@NonNull Builder machineOnly(OAuthAuthorizationServer.@NonNull Builder builder) {
		return builder.authorizationEndpoint(null).grantPolicy(null).resources(null).refreshTokensEnabled(false);
	}
	@Test void settingsThatContradictEachOtherAreRefused() {
		// An identity provider's administrator types a resource by hand, so spellings of one address cannot be two resources.
		for (String same : List.of("https://scim.example", "https://scim.example/", "https://SCIM.example", "https://scim.example:443")) invalid(builder -> builder.resources(Map.of("https://scim.example", Set.of("read"))).clientCredentialsResources(Map.of(same, Set.of("scim"))),
				IllegalArgumentException.class, ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INCOMPATIBLE);
		invalid(builder -> builder.maximumResources(1), IllegalArgumentException.class, ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INVALID);
		invalid(builder -> builder.clientAccessTokenLifetime(Duration.ofMinutes(5).minusNanos(1)), IllegalArgumentException.class, ConfigurationDiagnostic.OAUTH_CLIENT_ACCESS_TOKEN_LIFETIME_INVALID);
		invalid(builder -> builder.clientAccessTokenLifetime(Duration.ofHours(6).plusNanos(1)), IllegalArgumentException.class, ConfigurationDiagnostic.OAUTH_CLIENT_ACCESS_TOKEN_LIFETIME_INVALID);
		var builder = OAuthAuthorizationServer.withIssuer(ISSUER);
		assertThrows(IllegalArgumentException.class, () -> builder.clientCredentialsResources(Map.of(SCIM, Set.of())));
		assertThrows(IllegalArgumentException.class, () -> builder.clientCredentialsResources(Map.of("relative", Set.of("scim"))));
	}
	/** An issuer for machines alone has no browser settings. Any one of them means that users sign in, which needs them all. */
	@Test void machineOnlyIssuerNeedsNoBrowserSettings() {
		var endpoint = ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED; var policy = ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED; var resources = ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED;
		Map<UnaryOperator<OAuthAuthorizationServer.Builder>, List<ConfigurationDiagnostic>> added = new HashMap<>();
		added.put(builder -> builder.authorizationEndpoint(at("/authorize")), List.of(policy, resources));
		added.put(builder -> builder.grantPolicy((context, budget) -> { throw new AssertionError("no grant"); }), List.of(endpoint, resources));
		added.put(builder -> builder.resources(OAuthIssuerEngineFixture.resources()), List.of(endpoint, policy));
		added.put(builder -> builder.refreshTokensEnabled(true), List.of(endpoint, policy, resources));
		added.put(builder -> builder.allowNativeLoopbackRedirects(true), List.of(endpoint, policy, resources));
		added.put(builder -> builder.allowLocalhostRedirects(true), List.of(endpoint, policy, resources));
		added.put(builder -> builder.clientMetadataPolicy(OAuthClientMetadataPolicy.fromAddressResolverAndCache((host, budget) -> List.of(), InMemoryOAuthClientMetadataCache.fromMaximumEntries(1))), List.of(endpoint, policy, resources));
		added.forEach((setting, missing) -> invalid(builder -> setting.apply(machineOnly(builder)), IllegalStateException.class, missing.toArray(ConfigurationDiagnostic[]::new)));

		var issuer = new OAuthMachineClientFixture(OAuthClientCredentialsTests::machineOnly); String token = issuer.token();
		assertTrue(issuer.accepts(token)); assertTrue(issuer.server.getAuthorizationEndpoint().isEmpty());
		// This caller may check two resources, but the issuer has only one of them. So the request need not name it.
		assertTrue(json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, issuer.introspect(token, null)).getResponse()).toJson().contains("\"active\":true"));
		assertEquals(UNSUPPORTED_GRANT_TYPE, assertInstanceOf(OAuthTokenResult.Rejected.class, issuer.request("grant_type=authorization_code&code=x", BASIC)).getReason());
		int reads = issuer.store.reads;
		assertThrows(IllegalStateException.class, () -> issuer.server.beginAuthorizationResult("GET", null, new byte[0], Map.of(), BROWSER));
		assertThrows(IllegalStateException.class, () -> issuer.server.completeAuthorizationResult("x", BROWSER, OAuthAuthorizationDecision.deniedInstance()));
		assertThrows(IllegalArgumentException.class, () -> issuer.server.validateAccessTokenResult(bearer(token), SCIM)); assertEquals(reads, issuer.store.reads);
	}

	/** An issuer behind HTTPS, with the system clock. */
	private static @NonNull OAuthMachineClientFixture served(@NonNull TestHttpsServer https, @NonNull UnaryOperator<OAuthAuthorizationServer.@NonNull Builder> settings) {
		var issuer = new OAuthMachineClientFixture(); issuer.store.authorityNow = Instant.now(); issuer.store.resetClosedFixture();
		OAuthAuthorizationServer.Builder builder = OAuthAuthorizationServer.withIssuer(https.getBaseUri().toString()).tokenEndpoint(https.uri("/token")).jwksEndpoint(https.uri("/jwks"))
				.store(issuer.store).clock(issuer.clock).stateSealer(OAuthIssuerEngineFixture.sealer()).clientRepository((id, budget) -> java.util.Optional.ofNullable(issuer.clients.get(id)))
				.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys().build())).clientCredentialsResources(Map.of(SCIM, Set.of("scim", "scim.read")));
		issuer.server = settings.apply(builder).build(); assertEquals(OAuthStoreCommitStatus.COMMITTED, issuer.server.initializeFreshIssuer().getStatus());
		https.script("/.well-known/oauth-authorization-server", exchange -> exchange.send(sent(issuer.server.metadataResponse("GET"))));
		https.script("/jwks", exchange -> exchange.send(sent(issuer.server.jwksResponse("GET"))));
		https.script("/token", exchange -> exchange.send(sent(assertInstanceOf(OAuthTokenResult.Succeeded.class,
				issuer.server.tokenResult("POST", null, exchange.getRequest().getBody(), exchange.getRequest().getHeaders())).getResponse())));
		https.script("/introspect", exchange -> exchange.send(sent(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,
				issuer.server.introspectionResult("POST", null, exchange.getRequest().getBody(), exchange.getRequest().getHeaders())).getResponse())));
		return issuer;
	}
	/** Revetsec's own client finds this issuer by discovery, also when it has no authorization endpoint, and gets a token with either method. */
	@Test void revetsecsOwnClientGetsATokenFromThisIssuer() throws Exception {
		try (var https = TestHttpsServer.start()) {
			String base = https.getBaseUri().toString(); var issuer = served(https, UnaryOperator.identity());
			for (var method : List.of(ClientAuthentication.fromClientSecretBasic("secret"), ClientAuthentication.fromClientSecretPost("secret"))) {
				var client = OAuthClient.withIssuer(base).clientId(MACHINE).clientAuthentication(method).httpClient(TestTls.httpClient()).build();
				var token = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, ClientCredentialsTokenSource.withClient(client).scopes(Set.of("scim")).build().getAccessTokenResult()).getAccessToken();
				assertEquals(MACHINE, assertInstanceOf(OAuthIssuerClientAccessTokenResult.Succeeded.class, issuer.validate(token.getValue())).getClientId());
			}
		}
	}
	/**
	 * A SCIM service in another process can use either of Revetsec's validators, which find this issuer by discovery. The one
	 * that introspects sends no resource parameter, which must also work when the issuer has a resource for users.
	 */
	@Test void revetsecsOwnValidatorsAcceptTheTokensOfThisIssuer() throws Exception {
		try (var https = TestHttpsServer.start()) {
			String base = https.getBaseUri().toString(); var issuer = served(https, builder -> builder.authorizationEndpoint(https.uri("/authorize")).introspectionEndpoint(https.uri("/introspect"))
					.resources(OAuthIssuerEngineFixture.resources()).grantPolicy((context, budget) -> { throw new AssertionError("no grant"); }));
			for (String id : List.of("scim-service", "user-service")) issuer.register(OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").authorizationCodePermitted(false)
					.authentication(issuer.secret()).introspectionResources(Set.of(id.equals("scim-service") ? SCIM : RESOURCE)).build());
			String machine = issuer.token();
			var offline = JwtAccessTokenValidator.withIssuer(base).expectedAudiences(Set.of(SCIM)).httpClient(TestTls.httpClient()).build();
			assertEquals(MACHINE, assertInstanceOf(AccessTokenValidationResult.Succeeded.class, offline.validateResult(bearer(machine))).getAccessToken().getSubject().orElseThrow());
			for (String id : List.of("scim-service", "user-service")) {
				var caller = OAuthClient.withIssuer(base).clientId(id).clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient()).build();
				var online = TokenIntrospectionClient.withOAuthClient(caller).expectedAudiences(Set.of(SCIM, RESOURCE)).build();
				assertEquals(id.equals("scim-service"), online.validateResult(bearer(machine)) instanceof AccessTokenValidationResult.Succeeded);
			}
			issuer.clients.remove(MACHINE); var caller = OAuthClient.withIssuer(base).clientId("scim-service").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient()).build();
			assertInstanceOf(AccessTokenValidationResult.Rejected.class, TokenIntrospectionClient.withOAuthClient(caller).expectedAudiences(Set.of(SCIM)).build().validateResult(bearer(machine)));
		}
	}
	private static TestHttpsServer.@NonNull Response sent(@NonNull OAuthServerResponse response) {
		var copy = TestHttpsServer.Response.withStatus(response.getStatusCode()).body(response.toHttpBodyWithCredentials());
		response.getHeaders().forEach((name, values) -> { if (!name.equalsIgnoreCase("Content-Length")) values.forEach(value -> copy.header(name, value)); }); return copy.build();
	}
}
