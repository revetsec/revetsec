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

import com.revetsec.jose.JoseException;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.BearerError;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.VerifiedAccessToken;
import com.revetsec.testing.TestJwk;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.*;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN;
import static org.junit.jupiter.api.Assertions.*;

/** What a resource accepts from a client that acts for itself: its own current token, and never the token of a user. */
final class OAuthClientAccessTokenTests {
	private static final @NonNull String BASIC = MACHINE + ":secret";
	private final @NonNull OAuthMachineClientFixture issuer = new OAuthMachineClientFixture();
	OAuthClientAccessTokenTests() { }
	private static void refused(@NonNull OAuthIssuerClientAccessTokenResult result) {
		var rejected = assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, result);
		assertEquals(TOKEN_REVOKED, rejected.getReason()); assertEquals(BearerError.INVALID_TOKEN, rejected.getBearerError());
	}
	private boolean acceptsUser(@NonNull String token) { return this.issuer.server.validateAccessTokenResult(bearer(token), RESOURCE) instanceof OAuthIssuerAccessTokenResult.Succeeded; }

	@Test void successNamesTheClientAndNoUser() {
		String token = this.issuer.token(); JsonObject claims = claims(token);
		var result = assertInstanceOf(OAuthIssuerClientAccessTokenResult.Succeeded.class, this.issuer.validate(token));
		assertEquals(MACHINE, result.getClientId()); assertEquals(SCIM, result.getResource()); assertEquals(Set.of("scim", "scim.read"), result.getScopes());
		assertEquals(Instant.ofEpochSecond(number(claims, "iat")), result.getIssuedAt()); assertEquals(Instant.ofEpochSecond(number(claims, "exp")), result.getExpiresAt());
		assertEquals("OAuthIssuerClientAccessTokenResult{<redacted>}", result.toString());
		assertTrue(Stream.of(OAuthIssuerClientAccessTokenResult.Succeeded.class.getMethods()).noneMatch(method -> method.getName().contains("Subject") || method.getReturnType() == VerifiedAccessToken.class));
	}
	@Test void tokenThatIsTooLongOrForgedNeedsNoStore() {
		String token = this.issuer.token(); int reads = this.issuer.store.reads; this.issuer.calls.clear();
		var tooLong = assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, this.issuer.validate(token + "A".repeat(32768)));
		assertEquals(MALFORMED_REQUEST, tooLong.getReason()); assertEquals(BearerError.INVALID_REQUEST, tooLong.getBearerError()); assertEquals(Optional.empty(), tooLong.getJoseReason());
		String signature = token.substring(token.lastIndexOf('.') + 1), forged = token.substring(0, token.length() - signature.length()) + (signature.charAt(0) == 'A' ? 'B' : 'A') + signature.substring(1);
		for (String bad : List.of(forged, "x.y.z", "opaque")) refused(this.issuer.validate(bad));
		assertEquals(Optional.of(JoseException.Reason.SIGNATURE_MISMATCH), assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, this.issuer.validate(forged)).getJoseReason());
		assertEquals(reads, this.issuer.store.reads); assertEquals(List.of(), this.issuer.calls);
	}

	/** Each kind of token works only where its kind is expected: in both methods, at introspection and for a plain JWT validator. */
	@Test void userAndMachineTokensNeverPassForEachOther() {
		String user = text(this.issuer.signIn(), "access_token"), machine = this.issuer.token();
		assertTrue(acceptsUser(user)); assertTrue(this.issuer.accepts(machine)); int reads = this.issuer.store.reads;
		refused(this.issuer.validate(user)); assertFalse(acceptsUser(machine)); assertEquals(reads, this.issuer.store.reads);
		assertThrows(IllegalArgumentException.class, () -> this.issuer.server.validateClientAccessTokenResult(bearer(user), RESOURCE));
		assertThrows(IllegalArgumentException.class, () -> this.issuer.server.validateAccessTokenResult(bearer(machine), SCIM));
		assertTrue(this.issuer.active(machine, SCIM)); assertTrue(this.issuer.active(user, RESOURCE));
		assertFalse(this.issuer.active(machine, RESOURCE)); assertFalse(this.issuer.active(user, SCIM));
		assertEquals(INVALID_RESOURCE, assertInstanceOf(OAuthIntrospectionResult.Rejected.class, this.issuer.introspect(machine, null)).getReason());
		assertEquals(INVALID_RESOURCE, assertInstanceOf(OAuthIntrospectionResult.Rejected.class, this.issuer.introspect(machine, SCIM + "/other")).getReason());
		for (String audience : List.of(RESOURCE, SCIM)) {
			var offline = JwtAccessTokenValidator.withIssuer(ISSUER).expectedAudiences(Set.of(audience)).jwksSource(OAuthIssuerEngineFixture.keys()).clock(this.issuer.clock).build();
			assertEquals(audience.equals(SCIM), offline.validateResult(bearer(machine)) instanceof AccessTokenValidationResult.Succeeded);
			assertEquals(audience.equals(RESOURCE), offline.validateResult(bearer(user)) instanceof AccessTokenValidationResult.Succeeded);
		}
	}
	/** An application can move a resource from one kind of caller to the other. Tokens from before do not change their kind with it. */
	@Test void tokenKeepsItsKindWhenItsResourceMoves() {
		this.issuer.register(OAuthServerClientRegistration.withClientId("subject").configurationVersion("v1").redirectUris(List.of(java.net.URI.create(OAuthIssuerEngineFixture.REDIRECT)))
				.allowedScopesByResource(OAuthIssuerEngineFixture.resources()).refreshTokenPermitted(true).build());
		String user = text(this.issuer.signIn(), "access_token"), machine = this.issuer.token();
		// The user "subject" signs in to a client with the same ID, so even the subject and the client ID agree.
		String alike = text(this.issuer.signIn("subject"), "access_token"); assertEquals(text(claims(alike), "sub"), text(claims(alike), "client_id"));
		this.issuer.server = this.issuer.build(builder -> builder.resources(Map.of(SCIM, Set.of("scim", "scim.read"))).clientCredentialsResources(OAuthIssuerEngineFixture.resources()));
		this.issuer.register(this.issuer.machine("subject").allowedScopesByResource(OAuthIssuerEngineFixture.resources()).build());
		int reads = this.issuer.store.reads; refused(this.issuer.server.validateClientAccessTokenResult(bearer(user), RESOURCE));
		assertEquals(reads, this.issuer.store.reads); // Its subject is not its client, so nothing needs to be looked up.
		refused(this.issuer.server.validateClientAccessTokenResult(bearer(alike), RESOURCE));
		assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class, this.issuer.server.validateAccessTokenResult(bearer(machine), SCIM));
		assertFalse(this.issuer.active(user, RESOURCE)); assertFalse(this.issuer.active(machine, SCIM));
	}
	/** RFC 9700 section 4.15: a client ID that looks like a user must not give either the other's rights. */
	@Test void clientNamedLikeAUserIsNotThatUser() {
		this.issuer.register(this.issuer.machine("subject").build());
		String machine = text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.issuer.request("grant_type=client_credentials", "subject:secret")).getResponse()), "access_token");
		String user = text(this.issuer.signIn(), "access_token"); assertEquals(text(claims(user), "sub"), text(claims(machine), "sub"));
		assertFalse(acceptsUser(machine)); this.issuer.server.revokeSubject("subject");
		assertFalse(acceptsUser(user)); assertTrue(this.issuer.accepts(machine));
		this.issuer.server.revokeAllGrants(); assertFalse(this.issuer.accepts(machine));
	}

	/** How an application cuts a machine off, or does not. Every change counts from the next check on. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> changedRegistrationDecidesAtTheNextUse() {
		record Change(boolean accepted, @NonNull Consumer<@NonNull OAuthMachineClientFixture> change) { }
		Map<String, Change> changes = new LinkedHashMap<>();
		changes.put("registration removed", new Change(false, issuer -> issuer.clients.remove(MACHINE)));
		changes.put("permission withdrawn", new Change(false, issuer -> issuer.register(issuer.machine().clientCredentialsPermitted(false).build())));
		changes.put("configuration version changed", new Change(false, issuer -> issuer.register(issuer.machine().configurationVersion("v2").build())));
		changes.put("scope withdrawn", new Change(false, issuer -> issuer.register(issuer.machine().allowedScopesByResource(Map.of(SCIM, Set.of("scim"))).build())));
		changes.put("another resource", new Change(false, issuer -> issuer.register(issuer.machine().allowedScopesByResource(Map.of(SCIM + "/new", Set.of("scim", "scim.read"))).build())));
		changes.put("became a client for users", new Change(false, issuer -> issuer.register(issuer.machine().clientCredentialsPermitted(false).authorizationCodePermitted(true)
				.redirectUris(List.of(java.net.URI.create(OAuthIssuerEngineFixture.REDIRECT))).build())));
		changes.put("scope withdrawn by the issuer", new Change(false, issuer -> issuer.server = issuer.build(builder -> builder.clientCredentialsResources(Map.of(SCIM, Set.of("scim"))))));
		changes.put("issuer fence advanced", new Change(false, issuer -> issuer.server.revokeAllGrants()));
		changes.put("scope added", new Change(true, issuer -> issuer.register(issuer.machine().allowedScopesByResource(Map.of(SCIM, Set.of("scim", "scim.read", "more"))).build())));
		changes.put("second secret added", new Change(true, issuer -> issuer.secrets.add("second")));
		// Deleting a secret stops new tokens only. A leak needs a new configuration version as well.
		changes.put("secret deleted", new Change(true, issuer -> issuer.secrets.clear()));
		return changes.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			var issuer = new OAuthMachineClientFixture(); String token = issuer.token(); assertTrue(issuer.accepts(token)); assertTrue(issuer.active(token, SCIM));
			entry.getValue().change().accept(issuer); int rows = issuer.store.rows.size();
			if (entry.getValue().accepted()) assertTrue(issuer.accepts(token)); else refused(issuer.validate(token));
			assertEquals(entry.getValue().accepted(), issuer.active(token, SCIM)); assertEquals(rows, issuer.store.rows.size());
			// A change of the registration suspends a token, so restoring the registration brings it back. A revocation is for good.
			issuer.register(issuer.machine().build()); issuer.server = issuer.build(UnaryOperator.identity());
			assertEquals(!entry.getKey().equals("issuer fence advanced"), issuer.accepts(token));
		}));
	}
	@Test void tokenEndsByTheStoreClockWithTheConfiguredSkew() {
		String token = this.issuer.token(); long expires = number(claims(token), "exp"), issued = number(claims(token), "iat");
		this.issuer.store.authorityNow = Instant.ofEpochSecond(expires + 30).minusSeconds(5); assertTrue(this.issuer.accepts(token)); assertTrue(this.issuer.active(token, SCIM));
		this.issuer.store.authorityNow = Instant.ofEpochSecond(expires + 30); this.issuer.calls.clear(); refused(this.issuer.validate(token));
		assertEquals(List.of(), this.issuer.calls); // The client does not matter any more.
		assertFalse(this.issuer.active(token, SCIM));
		assertEquals(NOW.getEpochSecond(), issued);
	}
	/** The end can also come while a check is under way. */
	@Test void tokenThatEndsDuringTheCheckIsRefused() {
		String token = this.issuer.token(); Instant end = Instant.ofEpochSecond(number(claims(token), "exp") + 30);
		this.issuer.store.authorityNow = end.minusNanos(1); this.issuer.store.beforeCommit = () -> this.issuer.store.authorityNow = end; refused(this.issuer.validate(token));
	}
	/** A stolen signing key that the application withdraws stops counting at once, also for a check that has already verified the signature. */
	@Test void withdrawnSigningKeyIsNoticedDuringTheCheck() {
		var snapshot = new AtomicReference<>(keys().build()); this.issuer.server = this.issuer.build(builder -> builder.signingKeys(budget -> Objects.requireNonNull(snapshot.get())));
		String token = this.issuer.token(); assertTrue(this.issuer.accepts(token)); var standby = TestJwk.Fixture.IDP_SIGNING_RSA_3072;
		this.issuer.store.beforeRead = () -> snapshot.set(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("next", standby.getPrivateKey(), standby.getPublicKey()))
				.generation("g2").publishedAt(NOW).compromisedKeyIds(Set.of("key")).build());
		refused(this.issuer.validate(token)); assertFalse(this.issuer.active(token, SCIM));
	}
	@Test void registrationIsReadAfterTheRecordAndAgainAfterAConflict() {
		String token = this.issuer.token(); int reads = this.issuer.store.reads; this.issuer.calls.clear();
		this.issuer.beforeLookup = () -> assertTrue(this.issuer.store.reads >= reads + 2); // The issuer's fence and the token's record.
		this.issuer.store.conflicts = 1; assertTrue(this.issuer.accepts(token)); assertEquals(2, this.issuer.calls.size());
		this.issuer.store.conflicts = 1; this.issuer.store.beforeCommit = () -> this.issuer.clients.remove(MACHINE); refused(this.issuer.validate(token));
		this.issuer.register(this.issuer.machine().build()); this.issuer.revoke(token, "", BASIC); this.issuer.calls.clear(); this.issuer.beforeLookup = null;
		refused(this.issuer.validate(token)); assertEquals(List.of(), this.issuer.calls);
	}
	/** A fault must not look like a bad token: the client would believe that its credentials are wrong. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> faultsAreNeverARejection() {
		record Fault(OAuthServerException.@NonNull Reason expected, @NonNull Consumer<@NonNull OAuthMachineClientFixture> cause) { }
		Map<String, Fault> faults = new LinkedHashMap<>();
		faults.put("store", new Fault(STORE_UNAVAILABLE, issuer -> issuer.store.fault = new IllegalStateException("private")));
		faults.put("endless conflicts", new Fault(STORE_UNAVAILABLE, issuer -> issuer.store.conflicts = 100));
		faults.put("unknown outcome", new Fault(STORE_UNAVAILABLE, issuer -> issuer.store.unknownBefore = true)); // A check writes nothing, so nothing is in doubt.
		faults.put("repository", new Fault(SERVICE_UNAVAILABLE, issuer -> issuer.beforeLookup = () -> { throw new IllegalStateException("private"); }));
		faults.put("signing keys", new Fault(SERVICE_UNAVAILABLE, issuer -> issuer.server = issuer.build(builder -> builder.signingKeys(budget -> { throw new IllegalStateException("private"); }))));
		return faults.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			for (boolean online : new boolean[] {false, true}) {
				var issuer = new OAuthMachineClientFixture(); String token = issuer.token(); issuer.events.clear(); entry.getValue().cause().accept(issuer);
				var failure = assertThrows(OAuthServerException.class, () -> { if (online) issuer.introspect(token, SCIM); else issuer.validate(token); });
				assertEquals(entry.getValue().expected(), failure.getReason()); assertNull(failure.getCause());
				assertEquals(List.of((online ? "INTROSPECTION " : "CLIENT_ACCESS_TOKEN_VALIDATION ") + failure.getReason()), issuer.events);
			}
		}));
	}
	/** A record that says something else than its token is damage, or a token that this record does not belong to. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> damagedOrForeignRecordsNeverAdmitAToken() {
		Map<String, UnaryOperator<String>> damaged = new LinkedHashMap<>(), foreign = new LinkedHashMap<>();
		damaged.put("extra member", record -> record.replace("{\"schema\":1", "{\"subject\":\"x\",\"schema\":1"));
		damaged.put("missing member", record -> record.replaceFirst(",\"clientHash\":\"[^\"]*\"", ""));
		damaged.put("unknown status", record -> record.replace("\"ISSUED\"", "\"ACTIVE\""));
		damaged.put("no scope", record -> record.replaceFirst("\"scopes\":\\[[^\\]]*\\]", "\"scopes\":[]"));
		foreign.put("another client", record -> record.replace("\"" + MACHINE + "\"", "\"customer-2\""));
		foreign.put("another resource", record -> record.replace("\"" + SCIM + "\"", "\"" + RESOURCE + "\""));
		foreign.put("fewer scopes", record -> record.replaceFirst("\"scopes\":\\[[^\\]]*\\]", "\"scopes\":[\"scim\"]"));
		foreign.put("another configuration", record -> record.replaceFirst("\"clientHash\":\"[^\"]*\"", "\"clientHash\":\"" + "A".repeat(43) + "\""));
		List<DynamicTest> tests = new ArrayList<>();
		for (boolean corrupt : new boolean[] {true, false}) (corrupt ? damaged : foreign).forEach((name, change) -> tests.add(DynamicTest.dynamicTest(name, () -> {
			var issuer = new OAuthMachineClientFixture(); String token = issuer.token(); OAuthStoreEntry entry = issuer.entries(CLIENT_ACCESS_TOKEN).get(0);
			var codec = new OAuthStoreRecordCodec(ISSUER, OAuthIssuerEngineFixture.sealer(), 3800); String record = IssuerTestRecords.open(codec, entry, issuer.clock).toJson();
			assertNotEquals(record, change.apply(record));
			issuer.store.rows.put(entry.getKey(), IssuerTestRecords.seal(codec, entry.getKey(), entry.getRetainUntil(), change.apply(record)));
			if (corrupt) assertEquals(STORE_CORRUPT, assertThrows(OAuthServerException.class, () -> issuer.validate(token)).getReason());
			else { refused(issuer.validate(token)); assertFalse(issuer.active(token, SCIM)); }
		})));
		return tests.stream();
	}

	@Test void revocationEndsExactlyTheGivenToken() {
		String first = this.issuer.token(), second = this.issuer.token(); this.issuer.events.clear(); int rows = this.issuer.store.rows.size();
		var answer = this.issuer.revoke(first, "&token_type_hint=refresh_token&client_id=" + MACHINE + "&client_secret=secret", null);
		assertEquals(200, answer.getStatusCode()); assertEquals(0, answer.toHttpBodyWithCredentials().length); assertEquals(List.of("REVOCATION 200"), this.issuer.events);
		assertFalse(this.issuer.accepts(first)); assertFalse(this.issuer.active(first, SCIM)); assertTrue(this.issuer.accepts(second)); assertTrue(this.issuer.accepts(this.issuer.token()));
		var before = Map.copyOf(this.issuer.store.rows); this.issuer.revoke(first, "", BASIC); assertEquals(before, this.issuer.store.rows); assertEquals(rows + 1, this.issuer.store.rows.size());
	}
	/** The answer never says whether a token exists or whose it is. */
	@Test void foreignUnknownOrDifferentlyNamedTokensAreLeftAlone() {
		this.issuer.register(this.issuer.machine("customer-2").build()); JsonObject user = this.issuer.signIn(); String machine = this.issuer.token(), access = text(user, "access_token");
		var before = Map.copyOf(this.issuer.store.rows); List<OAuthServerResponse> answers = new ArrayList<>();
		for (String token : List.of(machine, access, text(user, "refresh_token"), "unknown", machine + "x")) answers.add(this.issuer.revoke(token, "", "customer-2:secret"));
		answers.add(this.issuer.revoke(machine, "&client_id=browser", null)); answers.add(this.issuer.revoke(machine, "&resource=" + OAuthIssuerEngineFixture.encode(RESOURCE), BASIC)); answers.add(this.issuer.revoke(access, "", BASIC));
		assertEquals(before, this.issuer.store.rows); assertTrue(this.issuer.accepts(machine)); assertTrue(acceptsUser(access));
		answers.add(this.issuer.revoke(machine, "&resource=" + OAuthIssuerEngineFixture.encode(SCIM), BASIC)); assertFalse(this.issuer.accepts(machine));
		assertEquals(1, answers.stream().map(answer -> List.of(answer.getStatusCode(), answer.getHeaders(), answer.toHttpBodyWithCredentials().length)).distinct().count());
	}
	/** Only the record that says the same as the token is changed, and a token that {@code revokeAllGrants} ended needs no change. */
	@Test void tokenThatCannotBeUsedAnyMoreIsNotRevokedAgain() {
		String token = this.issuer.token(); OAuthStoreEntry entry = this.issuer.entries(CLIENT_ACCESS_TOKEN).get(0);
		var codec = new OAuthStoreRecordCodec(ISSUER, OAuthIssuerEngineFixture.sealer(), 3800); String record = IssuerTestRecords.open(codec, entry, this.issuer.clock).toJson();
		for (String other : List.of(record.replaceFirst("\"scopes\":\\[[^\\]]*\\]", "\"scopes\":[\"scim\"]"), record.replace("\"" + SCIM + "\"", "\"" + RESOURCE + "\""))) {
			assertNotEquals(record, other); this.issuer.store.rows.put(entry.getKey(), IssuerTestRecords.seal(codec, entry.getKey(), entry.getRetainUntil(), other));
			var before = Map.copyOf(this.issuer.store.rows); this.issuer.revoke(token, "", BASIC); assertEquals(before, this.issuer.store.rows);
		}
		this.issuer.store.rows.put(entry.getKey(), entry); assertTrue(this.issuer.accepts(token)); this.issuer.server.revokeAllGrants();
		var before = Map.copyOf(this.issuer.store.rows); this.issuer.revoke(token, "", BASIC); assertEquals(before, this.issuer.store.rows);
	}
	/** Some clients send every parameter that they know, with an empty value for what they do not use. */
	@Test void emptyResourceIsTheSameAsNone() {
		String machine = this.issuer.token(), user = text(this.issuer.signIn(), "access_token");
		this.issuer.revoke(machine, "&resource=", BASIC); assertFalse(this.issuer.accepts(machine));
		this.issuer.revoke(user, "&client_id=browser&resource=", null); assertFalse(acceptsUser(user));
		mayCheck(SCIM); assertTrue(activeWithoutResource(this.issuer.token(), ""));
	}
	/** Giving a token up must work for as long as it could be used anywhere, whatever the configuration says by then. */
	@Test void clientCanStillGiveUpATokenAfterItsPermissionOrResourceIsGone() {
		String first = this.issuer.token(), second = this.issuer.token(); this.issuer.register(this.issuer.machine().clientCredentialsPermitted(false).configurationVersion("v2").build());
		this.issuer.revoke(first, "", BASIC); this.issuer.server = this.issuer.build(builder -> builder.clientCredentialsResources(null)); this.issuer.revoke(second, "", BASIC);
		this.issuer.register(this.issuer.machine().build()); this.issuer.server = this.issuer.build(UnaryOperator.identity()); refused(this.issuer.validate(first)); refused(this.issuer.validate(second));
	}
	@Test void revocationThatMeetsAConflictOrAnUnknownOutcome() {
		String token = this.issuer.token(); this.issuer.store.conflicts = 1; this.issuer.revoke(token, "", BASIC); assertFalse(this.issuer.accepts(token));
		String other = this.issuer.token(); this.issuer.store.unknownBefore = true;
		assertEquals(COMMIT_OUTCOME_UNKNOWN, assertThrows(OAuthServerException.class, () -> this.issuer.revoke(other, "", BASIC)).getReason());
		this.issuer.store.unknownBefore = false; assertTrue(this.issuer.accepts(other));
	}
	@Test void introspectionAnswersWithTheClaimsOfTheTokenToAnAuthorizedCaller() {
		String token = this.issuer.token(); JsonObject claims = claims(token);
		JsonObject answer = json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, this.issuer.introspect(token, SCIM)).getResponse());
		assertEquals(Set.of("active", "token_type", "iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope"), answer.getMembers().keySet());
		claims.getMembers().forEach((name, value) -> assertEquals(Optional.of(value), answer.find(name)));
		mayCheck(RESOURCE); assertEquals(UNAUTHORIZED_CLIENT, refusedIntrospection(token, SCIM));
	}
	/** Which resources the caller of the introspection endpoint may check tokens for. */
	private void mayCheck(@NonNull String @NonNull ... resources) {
		this.issuer.register(OAuthServerClientRegistration.withClientId("gateway").configurationVersion("v1").authorizationCodePermitted(false).authentication(this.issuer.secret()).introspectionResources(Set.of(resources)).build());
	}
	private OAuthServerException.@NonNull Reason refusedIntrospection(@NonNull String token, @Nullable String resource) {
		return assertInstanceOf(OAuthIntrospectionResult.Rejected.class, this.issuer.introspect(token, resource)).getReason();
	}
	private boolean activeWithoutResource(@NonNull String token, @Nullable String resource) {
		return json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, this.issuer.introspect(token, resource)).getResponse()).toJson().startsWith("{\"active\":true");
	}
	/** A resource server that may check one resource does not have to name it, whatever else the issuer offers. It never gets more than that resource. */
	@Test void callerWithOneResourceNeedNotNameIt() {
		String machine = this.issuer.token(), user = text(this.issuer.signIn(), "access_token"), old = "https://old.example/api";
		mayCheck(RESOURCE, old); assertTrue(activeWithoutResource(user, null)); assertFalse(activeWithoutResource(machine, null));
		mayCheck(SCIM, old); assertTrue(activeWithoutResource(machine, null)); assertFalse(activeWithoutResource(user, null));
		assertEquals(UNAUTHORIZED_CLIENT, refusedIntrospection(user, RESOURCE));
		this.issuer.calls.clear(); assertTrue(activeWithoutResource(machine, null)); assertEquals(List.of("repository gateway", "verifier gateway", "repository " + MACHINE), this.issuer.calls);
		mayCheck(SCIM, RESOURCE); assertEquals(INVALID_RESOURCE, refusedIntrospection(machine, null)); assertEquals(INVALID_RESOURCE, refusedIntrospection(machine, ""));
		mayCheck(old); assertEquals(UNAUTHORIZED_CLIENT, refusedIntrospection(machine, null)); assertEquals(INVALID_RESOURCE, refusedIntrospection(machine, old));
		this.issuer.clients.remove("gateway"); assertEquals(UNKNOWN_CLIENT, refusedIntrospection(machine, null));
	}
	/** A caller that loses its registration while the answer is prepared gets no answer, for either kind of token. */
	@Test void introspectionChecksTheCallerAgainAfterAConflict() {
		String machine = this.issuer.token(), user = text(this.issuer.signIn(), "access_token");
		for (String token : List.of(machine, user)) {
			String resource = token.equals(machine) ? SCIM : RESOURCE; mayCheck(SCIM, RESOURCE); this.issuer.store.conflicts = 1; assertTrue(this.issuer.active(token, resource));
			this.issuer.store.conflicts = 1; this.issuer.store.beforeCommit = () -> this.issuer.clients.remove("gateway"); assertEquals(UNKNOWN_CLIENT, refusedIntrospection(token, resource));
			mayCheck(SCIM, RESOURCE); this.issuer.store.conflicts = 1; this.issuer.store.beforeCommit = () -> mayCheck(token.equals(machine) ? RESOURCE : SCIM);
			assertEquals(UNAUTHORIZED_CLIENT, refusedIntrospection(token, resource));
		}
	}
	/** The SCIM guide names these numbers, so that an application can plan for them. */
	@Test void eachOperationMakesTheDocumentedNumberOfCalls() {
		var keyCalls = new AtomicInteger(); var snapshot = keys().build(); this.issuer.server = this.issuer.build(builder -> builder.signingKeys(budget -> { keyCalls.incrementAndGet(); return snapshot; }));
		record Cost(int reads, int commits, int keys, @NonNull List<@NonNull String> calls) { }
		String token = this.issuer.token(), client = "repository " + MACHINE;
		Function<Runnable, Cost> measured = operation -> {
			this.issuer.store.reads = 0; this.issuer.store.commits = 0; keyCalls.set(0); this.issuer.calls.clear(); operation.run();
			return new Cost(this.issuer.store.reads, this.issuer.store.commits, keyCalls.get(), List.copyOf(this.issuer.calls));
		};
		assertEquals(new Cost(7, 1, 2, List.of(client, "verifier " + MACHINE)), measured.apply(this.issuer::token));
		assertEquals(new Cost(6, 1, 2, List.of(client)), measured.apply(() -> assertTrue(this.issuer.accepts(token))));
		assertEquals(new Cost(6, 1, 2, List.of("repository gateway", "verifier gateway", client)), measured.apply(() -> assertTrue(this.issuer.active(token, SCIM))));
	}
}
