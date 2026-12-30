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
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.oauth.DpopIssuerFixture;
import com.revetsec.oauth.InMemoryDpopReplayCache;
import com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason;
import com.revetsec.testing.TestJws;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIdentityAssertionFixture.*;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.AUDIENCE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.CLIENT_MISMATCH;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.ISSUER_NOT_TRUSTED;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.KEY_OR_SIGNATURE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.MALFORMED;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.REPLAYED;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.RESOURCE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.TIME;
import static org.junit.jupiter.api.Assertions.*;

/** The identity assertion grant (ID-JAG) through the public engine. */
final class OAuthIdentityAssertionTests {
	private final @NonNull OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
	OAuthIdentityAssertionTests() { }
	private static @NonNull JsonArray array(@NonNull String @NonNull ... values) {
		return JsonArray.fromElements(Arrays.stream(values).map(value -> (JsonValue) JsonString.fromValue(value)).toList());
	}
	private static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(java.nio.charset.StandardCharsets.UTF_8); }
	private static @NonNull DynamicTest check(@NonNull String name, @NonNull Consumer<@NonNull OAuthIdentityAssertionFixture> work) {
		return DynamicTest.dynamicTest(name, () -> work.accept(new OAuthIdentityAssertionFixture()));
	}
	private static @NonNull DynamicTest refuses(@NonNull String name, @NonNull AssertionRejectionReason why, @NonNull String description, @NonNull UnaryOperator<@NonNull ClientAssertionFixture> change) {
		return check(name, f -> f.refused(change.apply(f.assertion()), why, description));
	}

	@Test void sharedResourceRejectsAnIdentityAssertionMappedToItsOwnClient() {
		f.server = f.builder().clientCredentialsResources(Map.of(MCP, Set.of("provision"))).sharedResources(Set.of(MCP)).build();
		f.server().establishNewSubject("client");
		f.decision = context -> OAuthAuthorizationDecision.withSubject(context.getClientId())
				.authorizedScopesByResource(Map.of(context.getResource(), context.getScopes())).build();
		var request = fields(f.assertion().signed());
		f.fails(request, CONFIGURATION_INVALID);
		assertTrue(f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).isEmpty());
		f.decision = OAuthIdentityAssertionFixture::all;
		assertTrue(f.active(f.issued(request), MCP));
	}

	@Test void identityAssertionAndProofHaveSeparateOneUseChecksAcrossAConflict() {
		var signer = new DpopIssuerFixture();
		var clock = Clock.fixed(NOW, java.time.ZoneOffset.UTC);
		var cache = InMemoryDpopReplayCache.fromLimit(10);
		var origin = URI.create(MCP).resolve("/");
		f.clients.put("client", client("client").requireDpop(true).build());
		f.server = f.builder().clientCredentialsResources(Map.of(MCP, Set.of("provision"))).sharedResources(Set.of(MCP))
				.dpopPolicy(OAuthIssuerDpopPolicy.withReplayCache(cache).publicOriginsByResource(Map.of(MCP, origin)).build()).build();
		var request = fields(f.assertion().signed());
		assertEquals(INVALID_DPOP_PROOF, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(request)).getReason());
		assertTrue(f.contexts.isEmpty());
		assertTrue(f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).isEmpty());

		URI endpoint = URI.create(ISSUER + "/token");
		String proof = signer.sign(endpoint, null, clock);
		f.store.conflicts = 1;
		var tokens = OAuthKeyClientFixture.issued(present(request, proof));
		assertEquals("DPoP", text(tokens, "token_type"));
		assertFalse(tokens.getMembers().containsKey("refresh_token"));
		assertEquals(1, f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		assertEquals(1, f.entries(OAuthStoreKey.Kind.ACCESS_TOKEN).size());
		assertFalse(f.active(tokens, MCP));
		String access = text(tokens, "access_token");
		var caller = f.server().validateDpopCallerResult(MCP, "POST", "/mcp", List.of("DPoP " + access),
				List.of(signer.sign(URI.create(MCP), access, clock)));
		assertInstanceOf(OAuthIssuerCallerResult.User.class, caller);

		var next = fields(f.assertion().signed());
		assertEquals(INVALID_DPOP_PROOF, assertInstanceOf(OAuthTokenResult.Rejected.class, present(next, proof)).getReason());
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class,
				present(request, signer.sign(endpoint, null, clock))).getReason());
		assertEquals(1, f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		assertEquals("DPoP", text(OAuthKeyClientFixture.issued(present(next, signer.sign(endpoint, null, clock))), "token_type"));
		assertEquals(2, f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
	}

	private @NonNull OAuthTokenResult present(@NonNull Map<@NonNull String, @NonNull String> request, @NonNull String proof) {
		return f.server().tokenResult("POST", null, bytes(OAuthIssuerEngineFixture.form(request)),
				Map.of("Content-Type", List.of("application/x-www-form-urlencoded"), "DPoP", List.of(proof)));
	}

	@Test void assertionBecomesOneAccessTokenAndNoRefreshToken() {
		f.decision = context -> {
			assertEquals("connection", context.getConnectionId()); assertEquals(PROVIDER, context.getIssuer()); assertEquals("employee-7", context.getSubject());
			assertEquals(Optional.empty(), context.getTenant()); assertEquals(Optional.empty(), context.getAudienceTenant()); assertEquals(Optional.of("ann@example.com"), context.getEmail());
			assertEquals("client", context.getClientId()); assertEquals(MCP, context.getResource()); assertEquals(Set.of("read"), context.getScopes());
			assertEquals(Optional.of(JsonString.fromValue("mfa")), context.getClaims().getClaim("acr")); assertEquals("OAuthIdentityAssertionContext{<redacted>}", context.toString());
			return all(context);
		};
		JsonObject tokens = f.issued(f.assertion().claim("email", "ann@example.com").claim("acr", "mfa"));
		assertEquals(Set.of("access_token", "token_type", "expires_in", "scope"), tokens.getMembers().keySet());
		assertEquals("read", text(tokens, "scope")); assertEquals(JsonNumber.fromValue(300L), tokens.getMembers().get("expires_in"));
		var succeeded = assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class, f.server().validateAccessTokenResult(bearer(tokens), MCP));
		assertEquals(Optional.of("user"), succeeded.getAccessToken().getSubject()); assertEquals(Optional.of("client"), succeeded.getAccessToken().getClientId());
		assertEquals(List.of(), f.events); assertFalse(f.active(tokens, FILES));
		// The handle that the application got is the grant's, so it can end this access.
		f.server().revokeGrant(f.contexts.get(0).getGrantValue()); assertFalse(f.active(tokens, MCP));
	}
	/** Grant, access token and proof of use. The proof names neither the identity provider nor the user. */
	@Test void oneCommitStoresTheGrantTheTokenAndTheProof() {
		f.issued(f.assertion().expires(NOW.plusSeconds(90))); OAuthStoreTransaction commit = java.util.Objects.requireNonNull(f.store.lastTransaction);
		assertEquals(List.of(OAuthStoreKey.Kind.GRANT, OAuthStoreKey.Kind.ACCESS_TOKEN, OAuthStoreKey.Kind.CONSUMED_ASSERTION),
				commit.getMutations().stream().map(change -> change.getKey().getKind()).toList());
		assertEquals(0, f.entries(OAuthStoreKey.Kind.REFRESH_TOKEN).size());
		OAuthStoreEntry proof = f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).get(0); Instant expires = NOW.plusSeconds(90 + 30), until = NOW.plusSeconds(90 + 60 + 60);
		String id = OAuthOneUseAssertion.fromIdentity(OAuthOneUseAssertion.Purpose.IDENTITY_ASSERTION, expires, until, bytes(PROVIDER), bytes(""), bytes("id-0")).id();
		// Kept until no server could accept the assertion any more, whatever its clock says.
		assertTrue(proof.getKey().getStorageKey().endsWith(":" + id)); assertEquals(until, proof.getRetainUntil());
		Map<String, String> stored = new LinkedHashMap<>(); IssuerTestRecords.open(new OAuthStoreRecordCodec(ISSUER, OAuthIssuerEngineFixture.sealer(), 3800), proof, java.time.Clock.fixed(NOW, java.time.ZoneOffset.UTC)).getMembers().forEach((name, value) -> stored.put(name, value.toJson()));
		assertEquals(Map.of("schema", "1", "id", '"' + id + '"', "purpose", "\"identity_assertion\"", "expires", Long.toString(expires.getEpochSecond()), "retain", Long.toString(until.getEpochSecond())), stored);
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> assertionMustBeMeantForThisRequest() {
		JsonValue nothing = null;
		return Stream.of(
				refuses("no type", MALFORMED, NOT_ACCEPTED, a -> a.type(null)), refuses("a plain JWT", MALFORMED, NOT_ACCEPTED, a -> a.type("JWT")),
				refuses("an access token", MALFORMED, NOT_ACCEPTED, a -> a.type("at+jwt")), refuses("a client assertion", MALFORMED, NOT_ACCEPTED, a -> a.type("client-authentication+jwt")),
				refuses("no issuer", MALFORMED, NOT_ACCEPTED, a -> a.claim("iss", nothing)), refuses("no subject", MALFORMED, NOT_ACCEPTED, a -> a.claim("sub", nothing)),
				refuses("an empty subject", MALFORMED, NOT_ACCEPTED, a -> a.claim("sub", "")), refuses("no ID", MALFORMED, NOT_ACCEPTED, a -> a.claim("jti", nothing)),
				refuses("an empty ID", MALFORMED, NOT_ACCEPTED, a -> a.claim("jti", "")), refuses("no issue time", MALFORMED, NOT_ACCEPTED, a -> a.claim("iat", nothing)),
				refuses("no expiry", MALFORMED, NOT_ACCEPTED, a -> a.claim("exp", nothing)), refuses("no client", MALFORMED, NOT_ACCEPTED, a -> a.claim("client_id", nothing)),
				refuses("a client that is no text", MALFORMED, NOT_ACCEPTED, a -> a.claim("client_id", 1)), refuses("another client", CLIENT_MISMATCH, OTHER_PARTY, a -> a.claim("client_id", "other")),
				refuses("no audience", MALFORMED, NOT_ACCEPTED, a -> a.claim("aud", nothing)), refuses("another audience", AUDIENCE, OTHER_PARTY, a -> a.claim("aud", "https://other.example")),
				refuses("the token endpoint as audience", AUDIENCE, OTHER_PARTY, a -> a.claim("aud", ISSUER + "/token")), refuses("a slash after the audience", AUDIENCE, OTHER_PARTY, a -> a.claim("aud", ISSUER + "/")),
				refuses("a second audience", AUDIENCE, OTHER_PARTY, a -> a.claim("aud", array(ISSUER, "https://other.example"))), refuses("the audience twice", AUDIENCE, OTHER_PARTY, a -> a.claim("aud", array(ISSUER, ISSUER))),
				refuses("expired", TIME, WRONG_TIME, a -> a.claim("iat", NOW.minusSeconds(100).getEpochSecond()).expires(NOW.minusSeconds(30))),
				refuses("from the future", TIME, WRONG_TIME, a -> a.claim("iat", NOW.plusSeconds(31).getEpochSecond())), refuses("not valid yet", TIME, WRONG_TIME, a -> a.claim("nbf", NOW.plusSeconds(31).getEpochSecond())),
				refuses("valid for too long", TIME, WRONG_TIME, a -> a.expires(NOW.plusSeconds(601))),
				refuses("bound to a key", MALFORMED, NOT_ACCEPTED, a -> a.claim("cnf", JsonObject.builder().put("jkt", "x").build())),
				refuses("with authorization details", MALFORMED, NOT_ACCEPTED, a -> a.claim("authorization_details", JsonArray.fromElements(List.of()))),
				refuses("an empty tenant", MALFORMED, NOT_ACCEPTED, a -> a.claim("tenant", "")), refuses("a tenant that is null", MALFORMED, NOT_ACCEPTED, a -> a.claim("tenant", JsonNull.defaultInstance())),
				refuses("an empty audience tenant", MALFORMED, NOT_ACCEPTED, a -> a.claim("aud_tenant", "")), refuses("a scope that is no text", MALFORMED, NOT_ACCEPTED, a -> a.claim("scope", array("read"))),
				refuses("a resource that is no text", MALFORMED, NOT_ACCEPTED, a -> a.claim("resource", JsonBoolean.fromValue(true))), refuses("no resource in the list", MALFORMED, NOT_ACCEPTED, a -> a.claim("resource", array())),
				check("a good one at each limit", f -> {
					f.issued(f.assertion().claim("aud", array(ISSUER)).expires(NOW.plusSeconds(600)));
					f.issued(f.assertion().claim("iat", NOW.minusSeconds(100).getEpochSecond()).expires(NOW.minusSeconds(29)));
				}),
				check("no text at all", f -> f.refused(fields("x"), INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION MALFORMED")));
	}
	/** Nothing was asked and nothing was fetched for an assertion that fails by itself, whoever it claims to be from. */
	@Test void assertionThatFailsByItselfCausesNoWork() {
		f.refused(f.assertion().claim("client_id", "other"), CLIENT_MISMATCH, OTHER_PARTY); f.refused(f.assertion().expires(NOW.minusSeconds(60)), TIME, WRONG_TIME);
		f.refused(fields(TestJws.withAlgorithm(TestJws.Algorithm.HS256).typ(TYPE).payload(f.assertion().claims().toJson()).sign("x".repeat(32).getBytes(java.nio.charset.StandardCharsets.UTF_8))), INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION KEY_OR_SIGNATURE");
		assertEquals(List.of(), f.hints); assertEquals(List.of(), f.fetched); assertEquals(List.of(), f.contexts);
	}

	/** Who is not trusted, whose tenant is wrong and whose signature is wrong all get the same answer. Only a trusted provider is asked for keys. */
	@Test void answerDoesNotTellWhoIsTrusted() {
		for (String stranger : List.of("https://stranger.example", PROVIDER + "/", PROVIDER + "2", "https://idp.example.com/other", "https://IDP.example.com/org", "http://idp.example.com/org", "x"))
			f.refused(f.assertion().claim("iss", stranger), ISSUER_NOT_TRUSTED, NOT_ACCEPTED);
		f.refused(f.assertion().claim("tenant", "other"), ISSUER_NOT_TRUSTED, NOT_ACCEPTED);
		assertEquals(List.of(), f.fetched); assertEquals(8, f.hints.size());
		assertEquals(Optional.of("other"), f.hints.get(7).getTenant()); assertEquals("OAuthIdentityAssertionIssuerHint{<redacted>}", f.hints.get(7).toString());
		f.refused(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256), KEY_OR_SIGNATURE, NOT_ACCEPTED); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
		assertEquals(List.of(), f.contexts);
	}
	/** The one answer that shows trust: a trusted provider that does not answer gives a 503, which is no verdict about the assertion. */
	@Test void trustedProviderThatDoesNotAnswerLooksDifferentFromAStranger() {
		f.web.clear(); f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE); f.refused(f.assertion().claim("iss", "https://stranger.example"), ISSUER_NOT_TRUSTED, NOT_ACCEPTED);
	}
	/** A connection that names a tenant accepts only that tenant, and a connection without one accepts only assertions without. */
	@Test void tenantMustBeExactlyTheExpectedOne() {
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("acme").tenant("acme").build());
		f.refused(f.assertion(), ISSUER_NOT_TRUSTED, NOT_ACCEPTED); f.refused(f.assertion().claim("tenant", "ACME"), ISSUER_NOT_TRUSTED, NOT_ACCEPTED);
		f.issued(f.assertion().claim("tenant", "acme")); assertEquals(Optional.of("acme"), f.contexts.get(0).getTenant()); assertEquals("acme", f.contexts.get(0).getConnectionId());
	}
	/** The application's database compares without letter case. The issuer that it stored still decides, so another organization at the same provider stays out. */
	@Test void carelessLookupDoesNotLetOneIssuerInForAnother() {
		String other = "https://idp.example.com/ORG"; f.serve(other + "/.well-known/openid-configuration", discovery(other, PROVIDER_KEYS + "2")); f.serve(PROVIDER_KEYS + "2", ClientAssertionFixture.keySet(ATTACKER, "provider-key"));
		f.trust = hint -> hint.getIssuer().equalsIgnoreCase(PROVIDER) ? Optional.of(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER, "connection")) : Optional.empty();
		f.refused(f.assertion().claim("iss", other).key(ATTACKER, TestJws.Algorithm.RS256), ISSUER_NOT_TRUSTED, NOT_ACCEPTED); assertEquals(List.of(), f.fetched);
	}
	@Test void sharedIssuerKeepsItsTenantsApart() {
		f.trust = hint -> hint.getTenant().map(tenant -> OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection of " + tenant).tenant(tenant).build());
		f.issued(f.assertion().claim("tenant", "a").jti("same")); f.issued(f.assertion().claim("tenant", "b").jti("same"));
		f.refused(f.assertion().claim("tenant", "a").jti("same"), REPLAYED, USED);
		assertEquals(List.of("connection of a", "connection of b"), f.contexts.stream().map(OAuthIdentityAssertionContext::getConnectionId).distinct().toList());
		assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
	}
	/** An assertion for one workspace never works in another. The answer comes after the signature, so it tells strangers nothing. */
	@Test void audienceTenantMustBeExactlyTheExpectedOne() {
		f.refused(f.assertion().claim("aud_tenant", "b"), AUDIENCE, OTHER_PARTY); f.refused(f.assertion().claim("aud_tenant", "b").key(ATTACKER, TestJws.Algorithm.RS256), KEY_OR_SIGNATURE, NOT_ACCEPTED);
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").audienceTenant("a").build());
		f.refused(f.assertion(), AUDIENCE, OTHER_PARTY); f.refused(f.assertion().claim("aud_tenant", "b"), AUDIENCE, OTHER_PARTY);
		f.issued(f.assertion().claim("aud_tenant", "a")); assertEquals(Optional.of("a"), f.hints.get(f.hints.size() - 1).getAudienceTenant());
		assertEquals(Optional.of("a"), f.contexts.get(0).getAudienceTenant());
	}
	@Test void signingAlgorithmMustBeAllowedForTheIssuer() {
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").allowedAlgorithms(Set.of(com.revetsec.jose.JwsAlgorithm.PS256)).build());
		f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED); f.issued(f.assertion().key(KEY, TestJws.Algorithm.PS256));
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER, "connection"));
		f.refused(f.assertion().key(KEY, TestJws.Algorithm.PS256), KEY_OR_SIGNATURE, NOT_ACCEPTED); f.issued(f.assertion());
	}

	private static @NonNull DynamicTest resource(@NonNull String name, @Nullable JsonValue claim, @Nullable String parameter, @NonNull Object expected) {
		return check(name, f -> {
			var fields = fields(f.assertion().claim("resource", claim).signed(), "resource", parameter);
			if (expected.equals(INVALID_RESOURCE)) f.refused(fields, INVALID_RESOURCE, "invalid_target", NO_RESOURCE);
			else if (expected.equals(INVALID_GRANT)) f.refused(fields, INVALID_GRANT, "invalid_grant", NO_RESOURCE, "IDENTITY_ASSERTION RESOURCE");
			else { JsonObject tokens = f.issued(fields); assertTrue(f.active(tokens, (String) expected)); assertEquals(expected, f.contexts.get(0).getResource()); }
		});
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> tokenIsForExactlyOneResource() {
		JsonValue mcp = JsonString.fromValue(MCP), both = array(MCP, FILES);
		return Stream.of(resource("claim", mcp, null, MCP), resource("claim in a list", array(MCP), null, MCP), resource("claim and parameter", mcp, MCP, MCP),
				resource("parameter picks from the claim", both, FILES, FILES), resource("parameter alone", null, FILES, FILES),
				resource("claim with another resource than the parameter", mcp, FILES, INVALID_RESOURCE), resource("two in the claim and no parameter", both, null, INVALID_RESOURCE),
				resource("neither, and the client has two", null, null, INVALID_RESOURCE), resource("unknown parameter", mcp, "https://resource.example.com/other", INVALID_RESOURCE),
				resource("unknown claim", JsonString.fromValue("https://resource.example.com"), null, INVALID_GRANT), resource("one unknown claim among good ones", array(MCP, "https://other.example"), MCP, INVALID_GRANT),
				resource("empty claim", JsonString.fromValue(""), MCP, INVALID_GRANT),
				// What an administrator may type differently, and nothing else.
				resource("host in capitals and default port", JsonString.fromValue("HTTPS://Resource.Example.com:443/mcp"), "https://RESOURCE.example.com/mcp", MCP),
				resource("another port", JsonString.fromValue("https://resource.example.com:8443/mcp"), null, INVALID_GRANT), resource("a slash after a path", JsonString.fromValue(MCP + "/"), null, INVALID_GRANT),
				resource("path in capitals", JsonString.fromValue("https://resource.example.com/MCP"), null, INVALID_GRANT), resource("http", JsonString.fromValue("http://resource.example.com/mcp"), null, INVALID_GRANT),
				resource("user information", JsonString.fromValue("https://x@resource.example.com/mcp"), null, INVALID_GRANT), resource("a host that only looks the same", JsonString.fromValue("https://reſource.example.com/mcp"), null, INVALID_GRANT));
	}
	@Test void clientWithOneResourceNeedsNobodyToNameIt() {
		f.clients.put("client", client("client").allowedScopesByResource(Map.of(FILES, Set.of("read"))).build());
		assertTrue(f.active(f.issued(f.assertion().claim("resource", (JsonValue) null)), FILES));
		f.refused(fields(f.assertion().claim("resource", (JsonValue) null).signed(), "resource", MCP), INVALID_RESOURCE, "invalid_target", NO_RESOURCE);
		// The assertion is only for a resource that this client may not use. Another request does not help, so it is told that it has no access.
		f.refused(fields(f.assertion().signed()), ACCESS_DENIED, "access_denied", NOT_PERMITTED); f.refused(fields(f.assertion().signed(), "resource", MCP), ACCESS_DENIED, "access_denied", NOT_PERMITTED);
		// An assertion for several resources leaves a choice that the client has to make, even if only one is open to it.
		JsonArray both = array(MCP, FILES); f.refused(fields(f.assertion().claim("resource", both).signed(), "resource", MCP), INVALID_RESOURCE, "invalid_target", NO_RESOURCE);
		f.refused(fields(f.assertion().claim("resource", both).signed()), INVALID_RESOURCE, "invalid_target", NO_RESOURCE); assertTrue(f.active(f.issued(fields(f.assertion().claim("resource", both).signed(), "resource", FILES)), FILES));
	}

	private static @NonNull DynamicTest scope(@NonNull String name, @Nullable String claim, @Nullable String parameter, @Nullable String expected) {
		return check(name, f -> {
			f.clients.put("client", client("client").allowedScopesByResource(Map.of(MCP, Set.of("read", "write", "admin"))).build());
			var fields = fields(f.assertion().claim("scope", claim == null ? null : JsonString.fromValue(claim)).signed(), "scope", parameter);
			if (expected == null) f.refused(fields, INVALID_SCOPE, "invalid_scope", null);
			else { JsonObject tokens = f.issued(fields); assertEquals(expected, text(tokens, "scope")); }
		});
	}
	/** The client's registration also lists a scope that this issuer does not have. It is never granted. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> scopesAreTheIntersectionOfEveryCeiling() {
		return Stream.of(scope("claim", "read", null, "read"), scope("parameter within the claim", "read write", "write", "write"), scope("parameter beyond the claim is cut", "read", "read write", "read"),
				scope("claim beyond the issuer is cut", "read admin delete", null, "read"), scope("parameter alone", null, "write", "write"), scope("neither", null, null, "read write"),
				scope("empty parameter counts as absent", "read", "", "read"), scope("empty claim permits nothing", "", null, null), scope("empty claim against a parameter", "", "read", null),
				scope("nothing in common", "read", "write", null), scope("only an unknown scope", "admin", null, null), scope("another letter case", "Read", null, null));
	}

	@Test void applicationCanOnlyNarrowTheRequest() {
		f.decision = context -> allows(context).authorizedScopesByResource(Map.of(context.getResource(), Set.of("read"))).build();
		assertEquals("read", text(f.issued(f.assertion().claim("scope", "read write")), "scope"));
		List<java.util.function.Function<OAuthIdentityAssertionContext, OAuthAuthorizationDecision>> wider = List.of(
				context -> allows(context).refreshTokenPermitted(true).build(), context -> allows(context).authorizedScopesByResource(Map.of(MCP, Set.of("read", "write"))).build(),
				context -> allows(context).authorizedScopesByResource(Map.of(FILES, Set.of("read"))).build(),
				context -> OAuthAuthorizationDecision.withSubject("u".repeat(256)).authorizedScopesByResource(Map.of(MCP, Set.of("read"))).build());
		for (var answer : wider) { f.decision = answer; f.fails(fields(f.assertion().signed()), CONFIGURATION_INVALID); }
		f.decision = context -> OAuthAuthorizationDecision.deniedInstance(); f.refused(fields(f.assertion().signed()), ACCESS_DENIED, "access_denied", NOT_PERMITTED);
		f.decision = context -> allows(context).authorizedScopesByResource(Map.of(MCP, Set.of())).build(); f.refused(fields(f.assertion().signed()), ACCESS_DENIED, "access_denied", NOT_PERMITTED);
	}
	@Test void applicationFaultIsNoVerdictAboutTheAssertion() {
		String assertion = f.assertion().signed(); var good = f.trust;
		f.trust = hint -> null; f.fails(fields(assertion), SERVICE_UNAVAILABLE); f.trust = hint -> { throw new IllegalStateException("database"); }; f.fails(fields(assertion), SERVICE_UNAVAILABLE); f.trust = good;
		f.decision = context -> null; f.fails(fields(assertion), SERVICE_UNAVAILABLE); f.decision = context -> { throw new IllegalStateException("database"); }; f.fails(fields(assertion), SERVICE_UNAVAILABLE);
		// The application names a user without an established state, which it must create first.
		f.decision = context -> OAuthAuthorizationDecision.withSubject("new").authorizedScopesByResource(Map.of(MCP, Set.of("read"))).build(); f.fails(fields(assertion), STORE_CORRUPT);
		f.decision = OAuthIdentityAssertionFixture::all; f.issued(fields(assertion));
	}
	@Test void firstSignInCanCreateTheAccount() {
		f.decision = context -> { f.server().establishNewSubject("ann"); return OAuthAuthorizationDecision.withSubject("ann").authorizedScopesByResource(Map.of(MCP, context.getScopes())).build(); };
		JsonObject tokens = f.issued(f.assertion());
		assertEquals(Optional.of("ann"), assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class, f.server().validateAccessTokenResult(bearer(tokens), MCP)).getAccessToken().getSubject());
	}

	@Test void eachAssertionWorksOnce() {
		String assertion = f.assertion().signed(); JsonObject tokens = f.issued(fields(assertion));
		f.refused(fields(assertion), INVALID_GRANT, "invalid_grant", USED, "IDENTITY_ASSERTION REPLAYED"); assertTrue(f.active(tokens, MCP));
		// The same ID signed again is the same assertion. What else it says does not matter.
		f.refused(f.assertion().jti("id-0").claim("scope", "write").claim("sub", "other"), REPLAYED, USED);
		f.server().revokeSubject("user"); f.refused(fields(assertion), INVALID_GRANT, "invalid_grant", USED, "IDENTITY_ASSERTION REPLAYED");
	}
	@Test void refusedRequestUsesNothingUp() {
		String assertion = f.assertion().claim("scope", "read").signed();
		f.refused(fields(assertion, "client_secret", "wrong"), INVALID_CLIENT, "invalid_client", null); f.refused(fields(assertion, "scope", "write"), INVALID_SCOPE, "invalid_scope", null);
		f.refused(fields(assertion, "resource", FILES), INVALID_RESOURCE, "invalid_target", NO_RESOURCE); f.decision = context -> OAuthAuthorizationDecision.deniedInstance();
		f.refused(fields(assertion), ACCESS_DENIED, "access_denied", NOT_PERMITTED); f.decision = OAuthIdentityAssertionFixture::all; f.issued(fields(assertion));
	}
	/** Two servers get the same assertion at the same moment. The store lets one of them win. */
	@Test void twoServersHaveOneWinner() {
		String assertion = f.assertion().signed(); OAuthAuthorizationServer other = f.builder().build();
		f.store.beforeCommit = () -> OAuthKeyClientFixture.issued(token(other, fields(assertion)));
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields(assertion))).getReason());
		assertEquals(List.of("IDENTITY_ASSERTION REPLAYED", "TOKEN INVALID_GRANT"), f.events); assertEquals(1, f.entries(OAuthStoreKey.Kind.GRANT).size());
	}
	/** The application may store the handle each time it is asked, so it must not change within a request. */
	@Test void everyAttemptOfARequestHasTheSameGrantValue() {
		f.store.conflicts = 2; f.issued(f.assertion());
		assertTrue(f.contexts.size() > 2); assertEquals(1, f.contexts.stream().map(OAuthIdentityAssertionContext::getGrantValue).distinct().count());
		f.issued(f.assertion()); assertEquals(2, f.contexts.stream().map(OAuthIdentityAssertionContext::getGrantValue).distinct().count());
		f.store.conflicts = 3; f.contexts.clear(); f.fails(fields(f.assertion().signed()), STORE_UNAVAILABLE);
		// The request has failed, so this handle belongs to a grant that never came to exist. During a request it is different, as the test below shows.
		f.server().revokeGrant(f.contexts.get(0).getGrantValue());
	}
	@Test void unknownOutcomeGivesNoTokenAndTheAssertionMayBeUsed() {
		f.store.unknownAfter = true; String assertion = f.assertion().signed();
		assertEquals(COMMIT_OUTCOME_UNKNOWN, assertThrows(OAuthServerException.class, () -> f.token(fields(assertion))).getReason());
		f.store.unknownAfter = false; f.refused(fields(assertion), INVALID_GRANT, "invalid_grant", USED, "IDENTITY_ASSERTION REPLAYED");
		f.store.unknownBefore = true; String second = f.assertion().signed(); f.fails(fields(second), COMMIT_OUTCOME_UNKNOWN); f.store.unknownBefore = false; f.issued(fields(second));
	}
	/** The store's clock decides at the commit, so a slow request cannot use an assertion after its end. */
	@Test void assertionThatEndsDuringTheRequestIsRefused() {
		String assertion = f.assertion().expires(NOW.plusSeconds(10)).signed();
		f.store.beforeCommit = () -> f.store.authorityNow = NOW.plusSeconds(40);
		f.refused(fields(assertion), INVALID_GRANT, "invalid_grant", WRONG_TIME, "IDENTITY_ASSERTION TIME");
	}

	/** A request with two assertions must be stored before the first of them ends. */
	@Test void theAssertionThatEndsFirstDecides() {
		for (boolean clientFirst : List.of(true, false)) {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
			f.clients.put("client", client("client").authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
			Instant early = NOW.plusSeconds(10), late = NOW.plusSeconds(60);
			var fields = fields(f.assertion().expires(clientFirst ? late : early).signed(), "client_id", null, "client_secret", null, "client_assertion_type", ClientAssertionFixture.TYPE,
					"client_assertion", ClientAssertionFixture.from("client", ISSUER, NOW).expires(clientFirst ? early : late).signed());
			f.store.beforeCommit = () -> f.store.authorityNow = early.plusSeconds(30);
			if (clientFirst) f.refused(fields, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION TIME");
			else f.refused(fields, INVALID_GRANT, "invalid_grant", WRONG_TIME, "IDENTITY_ASSERTION TIME");
		}
	}

	/** The application has the handle before the grant exists. Revoking it too early finds nothing to end, so the user has to be refused first. */
	@Test void grantThatIsRevokedBeforeItExistsComesToExist() {
		f.store.beforeCommit = () -> f.server().revokeGrant(f.contexts.get(0).getGrantValue());
		JsonObject tokens = f.issued(f.assertion()); assertTrue(f.active(tokens, MCP)); f.server().revokeGrant(f.contexts.get(0).getGrantValue()); assertFalse(f.active(tokens, MCP));
	}
	/** Ending a user's access ends what exists at that moment. Only the application's answer keeps the user out afterwards. */
	@Test void revokingAUserDoesNotStopAnUnusedAssertion() {
		JsonObject before = f.issued(f.assertion()); String unused = f.assertion().signed();
		f.server().revokeSubject("user"); assertFalse(f.active(before, MCP));
		assertTrue(f.active(f.issued(fields(unused)), MCP));
		f.decision = context -> OAuthAuthorizationDecision.deniedInstance(); f.refused(fields(f.assertion().signed()), ACCESS_DENIED, "access_denied", NOT_PERMITTED);
	}
	/** Ways to end access: first what stops new requests, then what ends the tokens. The reason is what a request that is still running must get. */
	private static @NonNull Map<@NonNull String, Map.@NonNull Entry<@NonNull Consumer<@NonNull OAuthIdentityAssertionFixture>, OAuthServerException.@NonNull Reason>> endings() {
		Map<String, Map.Entry<Consumer<OAuthIdentityAssertionFixture>, OAuthServerException.Reason>> endings = new LinkedHashMap<>();
		endings.put("account disabled, then user revoked", Map.entry(f -> { f.decision = context -> OAuthAuthorizationDecision.deniedInstance(); f.server().revokeSubject("user"); }, ACCESS_DENIED));
		endings.put("account disabled, then all revoked", Map.entry(f -> { f.decision = context -> OAuthAuthorizationDecision.deniedInstance(); f.server().revokeAllGrants(); }, ACCESS_DENIED));
		endings.put("connection withdrawn, then user revoked", Map.entry(f -> { f.trust = hint -> Optional.empty(); f.server().revokeSubject("user"); }, INVALID_GRANT));
		endings.put("connection withdrawn, then all revoked", Map.entry(f -> { f.trust = hint -> Optional.empty(); f.server().revokeAllGrants(); }, INVALID_GRANT));
		endings.put("client removed, then all revoked", Map.entry(f -> { f.clients.clear(); f.server().revokeAllGrants(); }, UNKNOWN_CLIENT));
		endings.put("secret replaced, then all revoked", Map.entry(f -> { f.clients.put("client", client("client").authentication(OAuthIssuerEngineFixture.secret("new")).build()); f.server().revokeAllGrants(); }, INVALID_CLIENT));
		return endings;
	}
	/** Every step at which a request can take long. The action runs in the middle of it, once. */
	private static @NonNull Map<@NonNull String, @NonNull BiConsumer<@NonNull OAuthIdentityAssertionFixture, @NonNull Runnable>> slowSteps() {
		Map<String, BiConsumer<OAuthIdentityAssertionFixture, Runnable>> steps = new LinkedHashMap<>();
		steps.put("check of the secret", (f, action) -> f.clients.put("client", client("client").authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, secret, budget) -> {
			boolean right = Arrays.equals(secret, "right".getBytes(java.nio.charset.StandardCharsets.UTF_8)); action.run(); return right; })).build()));
		steps.put("question about the issuer", (f, action) -> { var answer = f.trust; f.trust = hint -> { action.run(); return answer.apply(hint); }; });
		steps.put("fetch of the provider's keys", (f, action) -> { Answer answer = java.util.Objects.requireNonNull(f.web.get(PROVIDER_KEYS)); f.web.put(PROVIDER_KEYS, () -> { action.run(); return answer.get(); }); });
		steps.put("first question about the user", (f, action) -> f.decision = context -> { action.run(); return all(context); });
		steps.put("second question about the user", (f, action) -> { int[] asked = {0}; f.decision = context -> { if (++asked[0] == 2) action.run(); return all(context); }; });
		steps.put("commit", (f, action) -> f.store.beforeCommit = action);
		return steps;
	}
	/** Whoever first stops new requests and then revokes can be sure: no request that was already running gets a token. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> accessThatEndsDuringARequestGivesNoToken() {
		return endings().entrySet().stream().flatMap(ending -> slowSteps().entrySet().stream().map(step -> check(ending.getKey() + " during the " + step.getKey(), f -> {
			boolean[] done = {false};
			step.getValue().accept(f, () -> { if (!done[0]) { done[0] = true; ending.getValue().getKey().accept(f); } });
			assertEquals(ending.getValue().getValue(), assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields(f.assertion().signed()))).getReason());
			assertTrue(done[0]); assertEquals(0, f.entries(OAuthStoreKey.Kind.GRANT).size()); assertEquals(0, f.entries(OAuthStoreKey.Kind.ACCESS_TOKEN).size());
		})));
	}
	/** The connection that the application names at the end must be the one whose keys and tenants were checked. */
	@Test void connectionThatChangesDuringTheRequestIsRefused() {
		Map<OAuthIdentityAssertionIssuer, AssertionRejectionReason> changed = new LinkedHashMap<>(); changed.put(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER, "another"), ISSUER_NOT_TRUSTED);
		changed.put(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER + "/", "connection"), ISSUER_NOT_TRUSTED); changed.put(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").tenant("t").build(), ISSUER_NOT_TRUSTED);
		changed.put(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").audienceTenant("a").build(), AUDIENCE);
		changed.forEach((now, why) -> {
			int[] asked = {0}; f.trust = hint -> Optional.of(++asked[0] == 1 ? OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER, "connection") : now);
			f.refused(f.assertion(), why, why == AUDIENCE ? OTHER_PARTY : NOT_ACCEPTED);
		});
	}
	/** For a token that exists. {@link #accessThatEndsDuringARequestGivesNoToken()} is about requests that still run. */
	@Test void everyKindOfRevocationEndsTheToken() {
		f.issued(f.assertion()); JsonObject tokens = f.issued(f.assertion());
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.server().revokeResult("POST", null, OAuthIssuerEngineFixture.form(Map.of("client_id", "client", "client_secret", "right", "token", text(tokens, "access_token"))).getBytes(java.nio.charset.StandardCharsets.UTF_8),
				Map.of("Content-Type", List.of("application/x-www-form-urlencoded"))));
		assertFalse(f.active(tokens, MCP)); tokens = f.issued(f.assertion()); assertTrue(f.active(tokens, MCP)); f.server().revokeSubject("user"); assertFalse(f.active(tokens, MCP));
		tokens = f.issued(f.assertion()); assertTrue(f.active(tokens, MCP)); f.server().revokeAllGrants(); assertFalse(f.active(tokens, MCP));
	}
	@Test void resourceServerCanAskAboutTheToken() {
		f.clients.put("api", OAuthServerClientRegistration.withClientId("api").configurationVersion("v1").authentication(OAuthIssuerEngineFixture.secret("api-secret")).authorizationCodePermitted(false).introspectionResources(Set.of(MCP)).build());
		JsonObject tokens = f.issued(f.assertion());
		var headers = Map.of("Content-Type", List.of("application/x-www-form-urlencoded"), "Authorization", List.of("Basic " + java.util.Base64.getEncoder().encodeToString("api:api-secret".getBytes(java.nio.charset.StandardCharsets.UTF_8))));
		var answer = assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, f.server().introspectionResult("POST", null,
				OAuthIssuerEngineFixture.form(Map.of("token", text(tokens, "access_token"), "resource", MCP)).getBytes(java.nio.charset.StandardCharsets.UTF_8), headers));
		JsonObject facts = OAuthStoreRecordCodecV2.parse(new String(answer.getResponse().toHttpBodyWithCredentials(), java.nio.charset.StandardCharsets.UTF_8), 65536);
		assertEquals(JsonBoolean.fromValue(true), facts.getMembers().get("active")); assertEquals("user", text(facts, "sub")); assertEquals("client", text(facts, "client_id"));
	}

	@Test void clientMustProveItselfAndBePermitted() {
		f.refused(fields(f.assertion().signed(), "client_secret", null), INVALID_CLIENT, "invalid_client", null);
		f.clients.put("client", client("client").identityAssertionPermitted(false).build()); f.refused(fields(f.assertion().signed()), UNAUTHORIZED_CLIENT, "unauthorized_client", null);
		f.clients.put("client", client("client").identityAssertionPermitted(false).authentication(null).build()); f.refused(fields(f.assertion().signed(), "client_secret", null), INVALID_CLIENT, "invalid_client", null);
		f.clients.remove("client"); f.refused(fields(f.assertion().signed()), UNKNOWN_CLIENT, "invalid_client", null); assertEquals(List.of(), f.hints);
	}
	@Test void clientMayProveItselfInTheHeaderOrWithItsKey() {
		String assertion = f.assertion().signed(); var headers = Map.of("Content-Type", List.of("application/x-www-form-urlencoded"),
				"Authorization", List.of("Basic " + java.util.Base64.getEncoder().encodeToString("client:right".getBytes(java.nio.charset.StandardCharsets.UTF_8))));
		OAuthKeyClientFixture.issued(f.server().tokenResult("POST", null, OAuthIssuerEngineFixture.form(fields(assertion, "client_id", null, "client_secret", null)).getBytes(java.nio.charset.StandardCharsets.UTF_8), headers));
		f.clients.put("client", client("client").authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		String proof = ClientAssertionFixture.from("client", ISSUER, NOW).signed(); var fields = fields(f.assertion().signed(), "client_id", null, "client_secret", null, "client_assertion_type", ClientAssertionFixture.TYPE, "client_assertion", proof);
		f.issued(fields); assertEquals(3, f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		// Both proofs are used now. The client's own is looked at first, because who asks is decided before what is asked.
		f.refused(fields, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION REPLAYED");
		var again = new LinkedHashMap<>(fields); again.put("assertion", f.assertion().signed()); f.refused(again, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION REPLAYED");
	}
	/** One kind of token is never accepted in the place of the other, whichever key signed it. */
	@Test void clientAssertionAndIdentityAssertionAreNotInterchangeable() {
		f.clients.put("client", client("client").authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer("client").connectionId("connection").jwksSource(ClientAssertionFixture.keys()).allowedAlgorithms(Set.of(com.revetsec.jose.JwsAlgorithm.ES256)).build());
		String client = ClientAssertionFixture.from("client", ISSUER, NOW).claim("client_id", "client").signed(), identity = ClientAssertionFixture.from("client", ISSUER, NOW).claim("client_id", "client").claim("resource", MCP).jti("2").type(TYPE).signed();
		UnaryOperator<Map<String, String>> keyed = fields -> { var changed = new LinkedHashMap<>(fields); changed.remove("client_secret"); changed.put("client_assertion_type", ClientAssertionFixture.TYPE); return changed; };
		var swapped = keyed.apply(fields(client)); swapped.put("client_assertion", identity); f.refused(swapped, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION MALFORMED");
		var twice = keyed.apply(fields(client)); twice.put("client_assertion", client); f.refused(twice, INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION MALFORMED");
		var right = keyed.apply(fields(identity)); right.put("client_assertion", client); f.issued(right);
	}
	/** Another request won, and meanwhile the client was removed, replaced, got a new secret or lost a permission. The second attempt must notice. */
	@Test void conflictChecksTheClientAgain() {
		Map<Consumer<OAuthIdentityAssertionFixture>, OAuthServerException.Reason> changes = new LinkedHashMap<>();
		changes.put(f -> f.clients.remove("client"), UNKNOWN_CLIENT); changes.put(f -> f.clients.put("client", client("client").configurationVersion("v2").build()), INVALID_CLIENT);
		changes.put(f -> f.clients.put("client", client("client").authentication(OAuthIssuerEngineFixture.secret("new")).build()), INVALID_CLIENT);
		changes.put(f -> f.clients.put("client", client("client").identityAssertionPermitted(false).build()), UNAUTHORIZED_CLIENT);
		changes.put(f -> f.clients.put("client", client("client").allowedScopesByResource(Map.of(FILES, Set.of("read"))).build()), ACCESS_DENIED);
		changes.forEach((change, reason) -> {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.store.conflicts = 1; f.store.beforeCommit = () -> change.accept(f);
			assertEquals(reason, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields(f.assertion().signed()))).getReason()); assertEquals(0, f.entries(OAuthStoreKey.Kind.GRANT).size());
		});
	}
	/** A client with a key proves itself again with the same assertion, which is no second use. A key that was withdrawn meanwhile no longer counts. */
	@Test void conflictChecksTheKeyOfTheClientAgain() {
		for (boolean withdrawn : List.of(false, true)) {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); Consumer<String> keys = set -> f.clients.put("client", client("client").authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys(set))).build());
			keys.accept(ClientAssertionFixture.keySet()); f.store.conflicts = 1; if (withdrawn) f.store.beforeCommit = () -> keys.accept(ClientAssertionFixture.keySet(ClientAssertionFixture.OTHER_KEY, "client-key"));
			var fields = fields(f.assertion().signed(), "client_id", null, "client_secret", null, "client_assertion_type", ClientAssertionFixture.TYPE, "client_assertion", ClientAssertionFixture.from("client", ISSUER, NOW).signed());
			if (withdrawn) { assertEquals(INVALID_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields)).getReason()); assertEquals(0, f.entries(OAuthStoreKey.Kind.GRANT).size()); }
			else assertTrue(f.active(f.issued(fields), MCP));
		}
	}
	@Test void longNamesThatCouldNotBeStoredAreRefusedBeforeAnythingIsWritten() {
		String id = "client-" + "x".repeat(2000); f.clients.put(id, client(id).build());
		f.refused(fields(f.assertion(id).signed(), "client_id", id), MALFORMED_REQUEST, "invalid_request", null);
	}

	@Test void grantIsOffUntilTheApplicationTurnsItOn() {
		f.server = f.builder().identityAssertionPolicy(null).build(); f.refused(fields(f.assertion().signed()), UNSUPPORTED_GRANT_TYPE, "unsupported_grant_type", null);
		f.server = f.builder().identityAssertionPolicy(OAuthIdentityAssertionPolicy.disabledInstance()).build(); f.refused(fields(f.assertion().signed()), UNSUPPORTED_GRANT_TYPE, "unsupported_grant_type", null);
		assertEquals(List.of(), f.hints);
	}
	@Test void assertionLifetimeLimitCanBeChanged() {
		f.server = f.builder().identityAssertionPolicy(f.policy().maximumAssertionLifetime(Duration.ofMinutes(1)).build()).build();
		f.refused(f.assertion().expires(NOW.plusSeconds(61)), TIME, WRONG_TIME); f.issued(f.assertion().expires(NOW.plusSeconds(60)));
	}
	@Test void textIsTheSameWhateverWasSent() {
		// The answer never repeats anything from the request, so nothing in it can mislead a reader or inject markup.
		f.refused(f.assertion().claim("iss", "https://evil.example/<b>").claim("tenant", "\"}<script>"), ISSUER_NOT_TRUSTED, NOT_ACCEPTED);
		f.refused(f.assertion().claim("aud", "\"}<script>"), AUDIENCE, OTHER_PARTY);
	}

	@Test void accessExpiryBoundsTheCommitEvenWhenTheIdentityAssertionIsValidLonger() {
		var lifetime = Duration.ofSeconds(90);
		f.server = f.builder().accessTokenLifetime(lifetime).build();
		f.issued(f.assertion().expires(NOW.plusSeconds(100)));
		var transaction = java.util.Objects.requireNonNull(f.store.lastTransaction);
		assertEquals(OAuthGrantRetention.expiry(NOW, lifetime),
				transaction.getTemporalCondition().orElseThrow().getValidBeforeExclusive().orElseThrow());
	}
}
