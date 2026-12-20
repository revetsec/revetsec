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

import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.DOCUMENT;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.KEYS;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.codeFields;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.documentWithKey;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.issued;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.refreshFields;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.refused;
import static com.revetsec.oauth.server.OAuthServerException.Reason.CLIENT_METADATA_UNAVAILABLE;
import static com.revetsec.oauth.server.OAuthServerException.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerException.Reason.INVALID_GRANT;
import static org.junit.jupiter.api.Assertions.*;

/** A client that only its metadata document describes, and that authenticates with the key which this document publishes. */
final class OAuthCimdKeyClientTests {
	private static final @NonNull Set<@NonNull JwsAlgorithm> ES256 = Set.of(JwsAlgorithm.ES256), BOTH = Set.of(JwsAlgorithm.ES256, JwsAlgorithm.RS256);
	private static final @NonNull String SIGNS = "\"token_endpoint_auth_method\":\"private_key_jwt\"", AT = ",\"jwks_uri\":\"" + KEYS + "\"";
	OAuthCimdKeyClientTests() { }
	private static @NonNull Map<@NonNull String, @NonNull String> named(@NonNull Map<@NonNull String, @NonNull String> fields) {
		Map<String, String> all = new LinkedHashMap<>(fields); all.put("client_id", DOCUMENT); return all;
	}
	private static @NonNull OAuthClientMetadataDocument parse(@NonNull String members, @NonNull Set<@NonNull JwsAlgorithm> algorithms) {
		String document = java.util.Objects.requireNonNull(new OAuthKeyClientFixture(DOCUMENT).publishes(members).document);
		return OAuthClientMetadataDocument.parse(DOCUMENT, document.getBytes(StandardCharsets.UTF_8), policy(), OAuthServerIngressLimits.fromDefaults(), false, false, false, algorithms);
	}
	private static @NonNull OAuthClientMetadataPolicy policy() {
		return OAuthClientMetadataPolicy.withAddressResolver((host, budget) -> { throw new AssertionError("no lookup"); }).cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(8)).build();
	}

	/** Both sides must support the key. Then it is required. Without that, only a client that also supports being public remains. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> documentAndIssuerTogetherDecideTheMethod() {
		String plural = ",\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"]", only = ",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]";
		String rs = ",\"token_endpoint_auth_signing_alg\":\"RS256\"", es = ",\"token_endpoint_auth_signing_alg\":\"ES256\"";
		return Stream.of(
				new String[] {"public", "\"token_endpoint_auth_method\":\"none\"", "none", "none"}, new String[] {"nothing said", "\"scope\":\"read\"", "none", "none"},
				new String[] {"one method, any algorithm", SIGNS + AT, "refused", "key"}, new String[] {"one method, this algorithm", SIGNS + es + AT, "refused", "key"},
				// The shape that ChatGPT publishes: it prefers the key and also works without one.
				new String[] {"prefers the key, other algorithm", SIGNS + plural + rs + AT, "none", "none"}, new String[] {"prefers the key, this algorithm", SIGNS + plural + es + AT, "none", "key"},
				new String[] {"prefers no key", "\"token_endpoint_auth_method\":\"none\"" + plural + AT, "none", "key"}, new String[] {"list only", plural.substring(1) + AT, "none", "key"},
				new String[] {"key list only", only.substring(1) + AT, "refused", "key"}, new String[] {"one method, other algorithm", SIGNS + rs + AT, "refused", "refused"},
				new String[] {"unknown algorithm", SIGNS + ",\"token_endpoint_auth_signing_alg\":\"XX\"" + AT, "refused", "refused"},
				new String[] {"a method outside its own list", SIGNS + ",\"token_endpoint_auth_methods_supported\":[\"none\"]" + AT, "refused", "refused"},
				new String[] {"a secret", "\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\",\"client_secret_post\"]" + AT, "refused", "refused"},
				new String[] {"a key without keys", SIGNS, "refused", "refused"}, new String[] {"an optional key without keys", SIGNS + plural, "none", "refused"})
				.flatMap(row -> Stream.of(0, 1).map(on -> DynamicTest.dynamicTest(row[0] + (on == 1 ? ", accepted" : ", not accepted"), () -> {
					String expected = row[2 + on];
					if (expected.equals("refused")) assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_CLIENT, assertThrows(OAuthServerAdmissionFailure.class, () -> parse(row[1], on == 1 ? ES256 : Set.of())).reason());
					else assertEquals(expected.equals("key"), parse(row[1], on == 1 ? ES256 : Set.of()).keys() != null);
				})));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> keysMustComeFromTheOriginOfTheClientId() {
		return Stream.of(Map.entry("https://client.example.com/a/b?c=d", true), Map.entry("https://CLIENT.example.com/keys", true),
				Map.entry("https://keys.example.com/keys", false), Map.entry("https://client.example.com.evil.example/keys", false), Map.entry("https://sub.client.example.com/keys", false),
				Map.entry("https://client.example.com:8443/keys", false), Map.entry("http://client.example.com/keys", false), Map.entry("https://127.0.0.1/keys", false),
				Map.entry("https://user@client.example.com/keys", false), Map.entry("https://client.example.com/keys#x", false), Map.entry("https://client.example.com", false),
				Map.entry("https://client.example.com/a/../keys", false), Map.entry("/keys", false), Map.entry("", false)).map(row -> DynamicTest.dynamicTest("address " + row.getKey(), () -> {
			String members = SIGNS + ",\"jwks_uri\":\"" + row.getKey() + "\"";
			if (row.getValue()) assertNotNull(parse(members, ES256).keys());
			else {
				OAuthKeyClientFixture f = new OAuthKeyClientFixture(DOCUMENT).publishes(members); // The user never sees a consent page for it.
				assertEquals(INVALID_CLIENT, assertInstanceOf(OAuthAuthorizationResult.Rejected.class, f.begin(BrowserBinding.fresh())).getReason()); assertEquals(List.of(DOCUMENT), f.fetched);
			}
		}));
	}
	@Test void keysInsideTheDocumentWork() {
		String inline = SIGNS + ",\"jwks\":" + ClientAssertionFixture.keySet(); assertNotNull(parse(inline, ES256).keys());
		for (String bad : List.of("{\"keys\":[]}", "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"}]}", "[]"))
			assertThrows(OAuthServerAdmissionFailure.class, () -> parse(SIGNS + ",\"jwks\":" + bad, ES256), bad);
		assertThrows(OAuthServerAdmissionFailure.class, () -> parse(inline + AT, ES256));
		OAuthKeyClientFixture f = new OAuthKeyClientFixture(DOCUMENT).publishes(inline); assertTrue(f.active(f.issued())); assertEquals(List.of(DOCUMENT), f.fetched);
	}
	/** A new key or address is a change of the document; the same document read under another setting is not the same client. */
	@Test void everythingThatDecidesTheMethodIsPartOfTheDocument() {
		List<OAuthClientMetadataDocument> documents = List.of(parse(SIGNS + AT, BOTH), parse(SIGNS + ",\"jwks_uri\":\"" + KEYS + "/2\"", BOTH), parse(SIGNS + ",\"token_endpoint_auth_signing_alg\":\"ES256\"" + AT, BOTH),
				parse(SIGNS + ",\"jwks\":" + ClientAssertionFixture.keySet(), BOTH), parse(SIGNS + ",\"jwks\":" + ClientAssertionFixture.keySet(ClientAssertionFixture.OTHER_KEY, "client-key"), BOTH), parse("\"token_endpoint_auth_method\":\"none\"", BOTH));
		for (var one : documents) for (var other : documents) assertEquals(one == other, one.sameAs(other));
		var sealer = OAuthIssuerEngineFixture.sealer(); var limits = OAuthServerIngressLimits.fromDefaults();
		assertEquals(4, Stream.of(Set.<JwsAlgorithm>of(), ES256, Set.of(JwsAlgorithm.RS256), BOTH)
				.map(algorithms -> new OAuthClientMetadataCacheCodec(OAuthKeyClientFixture.ISSUER, sealer, policy(), limits, false, false, false, algorithms).key(DOCUMENT)).distinct().count());
	}

	@Test void keyWorksForEveryRequestOfASignIn() {
		OAuthKeyClientFixture f = documentWithKey();
		assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, f.begin(BrowserBinding.fresh())); assertEquals(List.of(DOCUMENT), f.fetched);
		JsonObject first = issued(f.token(codeFields(f.code()), f.assertion().signed())); assertEquals(List.of(DOCUMENT, KEYS), f.fetched);
		// The keys are cached; the document is read again for each change of a grant.
		JsonObject second = issued(f.token(refreshFields(text(first, "refresh_token")), f.assertion().signed())); assertEquals(List.of(DOCUMENT, KEYS, DOCUMENT), f.fetched);
		assertTrue(f.active(second));
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", text(second, "refresh_token")), f.assertion().signed()));
		assertEquals(List.of(DOCUMENT, KEYS, DOCUMENT, DOCUMENT), f.fetched); assertEquals(List.of(), f.events); assertFalse(f.active(second));
	}
	/** The client ID is public. Naming it is not enough once the client has a key. */
	@Test void namingAClientWithAKeyProvesNothing() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(); var before = f.snapshot();
		refused(INVALID_CLIENT, f.token(named(codeFields(code)), null)); assertEquals(before, f.snapshot());
		refused(INVALID_CLIENT, f.token(codeFields(code), f.assertion().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).signed())); assertEquals(before, f.snapshot());
		JsonObject tokens = issued(f.token(codeFields(code), f.assertion().signed())); before = f.snapshot(); String refresh = text(tokens, "refresh_token");
		refused(INVALID_CLIENT, f.token(named(codeFields(code)), null)); refused(INVALID_CLIENT, f.token(named(refreshFields(refresh)), null));
		refused(INVALID_CLIENT, f.revoke(named(Map.of("token", refresh)), null)); refused(INVALID_CLIENT, f.revoke(named(Map.of("token", text(tokens, "access_token"))), null));
		assertEquals(before, f.snapshot()); assertTrue(f.active(tokens));
	}
	/** A request must prove the client before it can end a grant that was used with the key of a document. The application ends such a grant if no key is left. */
	@Test void clientThatDroppedItsDocumentKeyCannotRevokeAnyMore() {
		for (String change : List.of("website down", "document without the key", "method turned off", "public registration", "registration with the key")) {
			OAuthKeyClientFixture f = documentWithKey(); JsonObject tokens = f.issued(); OAuthAuthorizationServer server = f.server; var before = f.snapshot();
			switch (change) {
				case "website down" -> f.document = null;
				case "document without the key" -> f.publishes("\"token_endpoint_auth_method\":\"none\"");
				case "method turned off" -> server = f.server(Set.of());
				case "public registration" -> f.registration = OAuthKeyClientFixture.registration(DOCUMENT, null);
				default -> f.registration = OAuthKeyClientFixture.registration(DOCUMENT, OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()));
			}
			OAuthAuthorizationServer on = server; Map<String, String> fields = Map.of("token", text(tokens, "refresh_token"));
			refused(INVALID_CLIENT, f.revoke(on, named(fields), null));
			if (change.equals("website down")) assertEquals(CLIENT_METADATA_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> f.revoke(on, fields, f.assertion().signed())).getReason());
			else if (change.equals("registration with the key")) { assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(on, fields, f.assertion().signed())); assertFalse(f.active(tokens)); continue; }
			else refused(INVALID_CLIENT, f.revoke(on, fields, f.assertion().signed()));
			assertEquals(before, f.snapshot(), change); assertTrue(f.active(tokens), change);
			on.revokeSubject("subject"); assertFalse(f.active(tokens), change);
		}
	}
	/** The document names RS256 and this issuer selected only ES256. The operator learns that the algorithm is the cause, whether or not the client could also be public. */
	@Test void clientThatSignsWithAnAlgorithmThatWasNotSelectedIsToldApart() {
		for (String methods : List.of("", ",\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"]")) {
			OAuthKeyClientFixture f = new OAuthKeyClientFixture(DOCUMENT).publishes(SIGNS + methods + ",\"token_endpoint_auth_signing_alg\":\"RS256\"" + AT);
			refused(INVALID_CLIENT, f.token(codeFields("rsc1_" + "A".repeat(43)), f.assertion().key(TestJwk.Fixture.SP_SIGNING_RSA_2048, TestJws.Algorithm.RS256).signed()));
			assertEquals(List.of("CLIENT_AUTHENTICATION KEY_OR_SIGNATURE", "TOKEN INVALID_CLIENT"), f.events);
		}
	}
	@Test void clientWithoutAKeyCannotUseAnAssertionAndStaysPublic() {
		OAuthKeyClientFixture f = new OAuthKeyClientFixture(DOCUMENT).publishes("\"token_endpoint_auth_method\":\"none\""); String code = f.code();
		refused(INVALID_CLIENT, f.token(codeFields(code), f.assertion().signed())); assertEquals(List.of(DOCUMENT), f.fetched);
		assertEquals(List.of("CLIENT_AUTHENTICATION CLIENT_MISMATCH", "TOKEN INVALID_CLIENT"), f.events);
		JsonObject tokens = issued(f.token(named(codeFields(code)), null)); f.fetched.clear();
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(named(Map.of("token", text(tokens, "access_token"))), null)); assertEquals(List.of(), f.fetched); assertFalse(f.active(tokens));
	}
	/** Anyone can write an assertion that names any address. Only a live code or token of that client makes the issuer ask it. */
	@Test void nothingIsFetchedForARequestThatCannotSucceed() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(), used = f.assertion().signed(); JsonObject tokens = issued(f.token(codeFields(code), used));
		String refresh = text(tokens, "refresh_token"), access = text(tokens, "access_token"), waiting = f.code(); f.fetched.clear(); var before = f.snapshot();
		refused(INVALID_CLIENT, f.token(codeFields(code), used)); refused(INVALID_CLIENT, f.token(refreshFields(refresh), used)); refused(INVALID_CLIENT, f.revoke(Map.of("token", refresh), used));
		for (ClientAssertionFixture wrong : List.of(f.assertion().claim("aud", "https://other.example"), f.assertion().expires(OAuthKeyClientFixture.NOW.minusSeconds(60)), f.assertion().type("at+jwt"), f.assertion().claim("iss", "https://other.example")))
			refused(INVALID_CLIENT, f.token(codeFields(waiting), wrong.signed()));
		String attacker = ClientAssertionFixture.from("https://attacker.example.com/metadata", OAuthKeyClientFixture.ISSUER, OAuthKeyClientFixture.NOW).signed();
		for (var fields : List.of(codeFields(waiting), codeFields("rsc1_" + "A".repeat(43)), refreshFields("rsr1_" + "A".repeat(43)), refreshFields(refresh), codeFields("x")))
			assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields, attacker)).getReason());
		// For a token that this client cannot end, revocation has its ordinary empty answer, which tells nothing.
		for (String token : List.of("x", "rsr1_" + "A".repeat(43), refresh, access)) assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", token), attacker));
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", "x"), f.assertion().signed()));
		assertEquals(List.of(), f.fetched); assertEquals(before, f.snapshot()); assertTrue(f.active(tokens));
	}
	/** The request of the victim, sent again or with another signature, does not end the victim's grant. */
	@Test void usedCodeEndsTheGrantOnlyForTheProvenClient() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(); JsonObject tokens = issued(f.token(codeFields(code), f.assertion().signed()));
		refused(INVALID_CLIENT, f.token(codeFields(code), f.assertion().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).signed())); assertTrue(f.active(tokens));
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(codeFields(code), f.assertion().signed())).getReason()); assertFalse(f.active(tokens));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> inactiveOrWrongResourceNeedsNoMetadataToRevoke() {
		return Stream.of("subject", "issuer", "revoked", "resource").flatMap(change -> Stream.of("access_token", "refresh_token")
				.map(kind -> DynamicTest.dynamicTest(change + " " + kind, () -> {
					OAuthKeyClientFixture f = documentWithKey();
					JsonObject tokens = f.issued();
					String token = text(tokens, kind);
					if (change.equals("subject")) f.server.revokeSubject("subject");
					if (change.equals("issuer")) f.server.revokeAllGrants();
					if (change.equals("revoked")) f.revoke(Map.of("token", token), f.assertion().signed());
					boolean active = change.equals("resource");
					assertEquals(active, f.active(tokens));
					f.fetched.clear();
					f.status = 503;
					var fields = active ? Map.of("token", token, "resource", "https://other.example/api") : Map.of("token", token);
					var before = f.snapshot(); int commits = f.store.commits;
					assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(fields, f.assertion().signed()));
					assertEquals(List.of(), f.fetched);
					assertEquals(before, f.snapshot()); assertEquals(commits + 1, f.store.commits);
					assertTrue(java.util.Objects.requireNonNull(f.store.lastTransaction).getMutations().isEmpty());
					assertEquals(active, f.active(tokens));
				})));
	}
	/** The token and its grant are two reads. If a refresh comes between them, they do not fit together, which is no damage. */
	@Test void refreshDuringARevocationDoesNotStopIt() {
		OAuthKeyClientFixture f = documentWithKey();
		String refresh = text(f.issued(), "refresh_token");
		List<JsonObject> rotated = new java.util.ArrayList<>();
		f.store.beforeReadKey = key -> {
			if (key.getKind() != OAuthStoreKey.Kind.GRANT) return;
			f.store.beforeReadKey = null;
			rotated.add(issued(f.token(refreshFields(refresh), f.assertion().signed())));
			assertTrue(f.active(rotated.get(0)));
		};
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", refresh), f.assertion().signed()));
		assertEquals(1, rotated.size()); assertFalse(f.active(rotated.get(0)));
	}
	/** A refresh token and a grant that still do not fit together when nothing changed are damage, and no reason to ask the client's website. */
	@Test void revocationReportsADamagedPair() {
		OAuthKeyClientFixture f = documentWithKey();
		String refresh = text(f.issued(), "refresh_token");
		OAuthStoreEntry old = f.store.rows.values().stream().filter(entry -> entry.getKey().getKind() == OAuthStoreKey.Kind.REFRESH_TOKEN).findFirst().orElseThrow();
		issued(f.token(refreshFields(refresh), f.assertion().signed()));
		f.store.rows.put(old.getKey(), old);
		f.fetched.clear();
		assertEquals(OAuthServerException.Reason.STORE_CORRUPT, assertThrows(OAuthServerException.class,
				() -> f.revoke(Map.of("token", refresh), f.assertion().signed())).getReason());
		assertEquals(List.of(), f.fetched);
	}
	/** The token was still stored when the request began. */
	@Test void tokenThatEndsDuringTheLookupNeedsNoMetadata() {
		OAuthKeyClientFixture f = documentWithKey();
		String access = text(f.issued(), "access_token");
		Instant end = f.store.rows.values().stream().filter(entry -> entry.getKey().getKind() == OAuthStoreKey.Kind.ACCESS_TOKEN).findFirst().orElseThrow().getRetainUntil();
		f.store.authorityNow = end.minusNanos(1);
		String assertion = f.assertion().signed();
		f.fetched.clear();
		f.store.beforeReadKey = key -> { if (key.getKind() == OAuthStoreKey.Kind.GRANT) f.store.authorityNow = end; };
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", access), assertion));
		assertEquals(List.of(), f.fetched);
	}
	/** The answer that there is nothing to end needs the store's word. */
	@Test void revocationThatTheStoreNeverConfirmsFails() {
		OAuthKeyClientFixture f = documentWithKey();
		String refresh = text(f.issued(), "refresh_token");
		f.server.revokeSubject("subject"); f.store.conflicts = Integer.MAX_VALUE;
		assertEquals(OAuthServerException.Reason.STORE_UNAVAILABLE, assertThrows(OAuthServerException.class,
				() -> f.revoke(Map.of("token", refresh), f.assertion().signed())).getReason());
	}
	@Test void anOversizedResultLeavesTheCodeRefreshTokenAndClientAssertionUsable() {
		OAuthKeyClientFixture f = documentWithKey();
		OAuthAuthorizationServer small = f.builder(ES256).maximumRequestBodyBytes(1024).build();
		var fields = codeFields(f.code());
		for (int i = 0; i < 2; i++) {
			var request = fields;
			String assertion = f.assertion().signed();
			var before = f.snapshot();
			assertEquals(OAuthServerException.Reason.CONFIGURATION_INVALID, assertThrows(OAuthServerException.class,
					() -> f.token(small, request, assertion)).getReason());
			assertEquals(before, f.snapshot());
			fields = refreshFields(text(issued(f.token(request, assertion)), "refresh_token"));
		}
	}
	@Test void expiredClientKeysNeverAnswerForAFailedRefresh() {
		for (boolean timeout : List.of(true, false)) {
			OAuthKeyClientFixture f = documentWithKey();
			String refresh = text(f.issued(), "refresh_token");
			f.fetched.clear(); f.store.authorityNow = f.store.authorityNow.plusSeconds(680);
			var before = f.snapshot();
			f.keysTimeOut = timeout;
			if (!timeout) f.keySet = "{}";
			for (int i = 0; i < 2; i++)
				assertEquals(CLIENT_METADATA_UNAVAILABLE, assertThrows(OAuthServerException.class,
						() -> f.token(refreshFields(refresh), f.assertion().signed())).getReason());
			assertEquals(List.of(DOCUMENT, KEYS, DOCUMENT), f.fetched);
			assertEquals(before, f.snapshot());
		}
	}
	@Test void websiteThatDoesNotAnswerChangesNothing() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(); var before = f.snapshot(); String keySet = f.keySet;
		for (String broken : new String[] {null, "<html>", "{}"}) {
			f.keySet = broken; f.store.authorityNow = f.store.authorityNow.plusSeconds(5);
			assertEquals(CLIENT_METADATA_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> f.token(codeFields(code), f.assertion().signed())).getReason());
		}
		assertEquals(before, f.snapshot()); assertEquals(List.of(), f.events);
		f.keySet = keySet; f.store.authorityNow = f.store.authorityNow.plusSeconds(90); issued(f.token(codeFields(code), f.assertion().signed()));
	}
	/** A fetch that only had what was left of its request's time says nothing about the website, so the next request may try at once. */
	@Test void fetchThatWasCutShortIsRepeatedAtOnce() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(); OAuthAuthorizationServer server = f.builder(ES256).requestTimeout(java.time.Duration.ofSeconds(10)).build();
		f.keysTimeOut = true; assertEquals(CLIENT_METADATA_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> f.token(server, codeFields(code), f.assertion().signed())).getReason());
		f.keysTimeOut = false; issued(f.token(server, codeFields(code), f.assertion().signed()));
	}
	@Test void websiteThatTimedOutIsNotAskedAgainAtOnce() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code(); f.keysTimeOut = true;
		for (int i = 0; i < 3; i++) { assertThrows(OAuthServerException.class, () -> f.token(codeFields(code), f.assertion().signed())); f.keysTimeOut = false; }
		assertEquals(1, f.fetched.stream().filter(KEYS::equals).count()); f.store.authorityNow = f.store.authorityNow.plusSeconds(60); issued(f.token(codeFields(code), f.assertion().signed()));
	}
	/** A client publishes its next key before it uses it. An unknown key ID makes the issuer look again, but not for every request. */
	@Test void newKeyIsFoundAndUnknownKeysDoNotCauseAFetchEach() {
		OAuthKeyClientFixture f = documentWithKey(); String refresh = text(f.issued(), "refresh_token"); f.fetched.clear();
		f.keySet = TestJwk.keySet(List.of(TestJwk.withFixture(ClientAssertionFixture.KEY).kid("client-key").toJson(), TestJwk.withFixture(ClientAssertionFixture.OTHER_KEY).kid("next").toJson()));
		f.store.authorityNow = f.store.authorityNow.plusSeconds(60);
		refresh = text(issued(f.token(refreshFields(refresh), f.assertion().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).keyId("next").signed())), "refresh_token");
		assertEquals(List.of(DOCUMENT, KEYS), f.fetched); f.fetched.clear();
		for (int i = 0; i < 5; i++) refused(INVALID_CLIENT, f.token(refreshFields(refresh), f.assertion().keyId("unknown-" + i).signed()));
		assertEquals(0, f.fetched.stream().filter(KEYS::equals).count());
	}
	/** Anyone can start a sign-in with an own document. Only a request with a live code or token may take a place in the cache. */
	@Test void signInsDoNotPushKeysOutOfTheCache() {
		OAuthKeyClientFixture f = documentWithKey(); var document = parse(SIGNS + AT, ES256);
		var fetcher = new OAuthClientMetadataFetcher(OAuthKeyClientFixture.ISSUER, OAuthIssuerEngineFixture.sealer(), policy(), OAuthServerIngressLimits.fromDefaults(), false, false, false,
				com.revetsec.OutboundUriPolicy.defaultInstance(), java.time.Clock.systemUTC(), java.time.Duration.ofSeconds(5), (uri, deadline) -> { throw new AssertionError("no fetch"); }, ES256);
		JwksSource kept = fetcher.authentication(document, true).jwksSource(); assertSame(kept, fetcher.authentication(document, true).jwksSource()); assertNotSame(kept, fetcher.authentication(document, false).jwksSource());
		for (int i = 0; i < 200; i++) assertNotSame(kept, fetcher.authentication(parse(SIGNS + ",\"jwks_uri\":\"" + KEYS + "/" + i + "\"", ES256), false).jwksSource());
		assertSame(kept, fetcher.authentication(document, true).jwksSource());
		for (int i = 0; i < 128; i++) fetcher.authentication(parse(SIGNS + ",\"jwks_uri\":\"" + KEYS + "/" + i + "\"", ES256), true);
		assertNotSame(kept, fetcher.authentication(document, true).jwksSource()); assertEquals(List.of(), f.fetched);
	}
	@Test void registrationOfTheSameUrlDecides() {
		OAuthKeyClientFixture f = documentWithKey(); String code = f.code();
		f.registration = OAuthKeyClientFixture.registration(DOCUMENT, OAuthIssuerEngineFixture.secret("x"));
		refused(INVALID_CLIENT, f.token(codeFields(code), f.assertion().signed())); assertEquals(List.of(), f.fetched);
		assertEquals(List.of("CLIENT_AUTHENTICATION CLIENT_MISMATCH", "TOKEN INVALID_CLIENT"), f.events);
	}
	/** Turning the setting on keeps the grants of a client that was public until then. Turning it off ends those that a key began. */
	@Test void grantsFollowTheStrongerMethodOnly() {
		String members = "\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"]" + AT;
		OAuthKeyClientFixture off = new OAuthKeyClientFixture(DOCUMENT, Set.of()).publishes(members); OAuthAuthorizationServer on = off.server(ES256);
		String refresh = text(issued(off.token(named(codeFields(off.code())), null)), "refresh_token");
		refused(INVALID_CLIENT, off.token(on, named(refreshFields(refresh)), null));
		refresh = text(issued(off.token(on, refreshFields(refresh), off.assertion().signed())), "refresh_token");
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, off.token(named(refreshFields(refresh)), null)).getReason());
		issued(off.token(on, refreshFields(refresh), off.assertion().signed()));
	}
	@Test void documentThatNowRequiresAKeyStopsAnUnfinishedPublicSignIn() {
		OAuthKeyClientFixture f = new OAuthKeyClientFixture(DOCUMENT).publishes("\"token_endpoint_auth_method\":\"none\""); String code = f.code();
		f.publishes(SIGNS + AT); refused(INVALID_CLIENT, f.token(named(codeFields(code)), null)); issued(f.token(codeFields(code), f.assertion().signed()));
	}
}
