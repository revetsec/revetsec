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
import com.revetsec.internal.http.HttpExchangeException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static com.revetsec.oauth.server.OAuthIdentityAssertionFixture.*;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.DOCUMENT;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.KEYS;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static org.junit.jupiter.api.Assertions.*;

/** The identity assertion grant for a client that only its metadata document describes. */
final class OAuthIdentityAssertionDocumentClientTests {
	private static final @NonNull String KEY_ONLY = "\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks_uri\":\"" + KEYS + "\"";
	private final @NonNull OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
	OAuthIdentityAssertionDocumentClientTests() { f.publish(); }
	private @NonNull Map<@NonNull String, @NonNull String> request() { return f.documentFields(f.assertion(DOCUMENT).signed()); }

	/** The identity provider is asked first, because only its signature shows that this client's website has to be asked at all. */
	@Test void clientNeedsNoRegistration() {
		assertTrue(f.active(f.issued(request()), MCP)); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS, DOCUMENT, KEYS), f.fetched);
		assertEquals(DOCUMENT, f.contexts.get(0).getClientId()); f.fetched.clear(); f.issued(request()); assertEquals(List.of(), f.fetched);
	}
	@Test void nothingIsFetchedFromTheClientForARequestThatCannotSucceed() {
		f.issued(f.assertion()); f.fetched.clear(); String used = f.assertion().claim("client_id", DOCUMENT).jti("id-0").signed();
		f.refused(f.documentFields(f.assertion(DOCUMENT).claim("iss", "https://stranger.example").signed()), INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION ISSUER_NOT_TRUSTED");
		f.refused(f.documentFields(f.assertion(DOCUMENT).key(ATTACKER, com.revetsec.testing.TestJws.Algorithm.RS256).signed()), INVALID_GRANT, "invalid_grant", NOT_ACCEPTED, "IDENTITY_ASSERTION KEY_OR_SIGNATURE");
		f.refused(f.documentFields(f.assertion("client").signed()), INVALID_GRANT, "invalid_grant", OTHER_PARTY, "IDENTITY_ASSERTION CLIENT_MISMATCH");
		f.refused(f.documentFields(used), INVALID_GRANT, "invalid_grant", USED, "IDENTITY_ASSERTION REPLAYED"); assertEquals(List.of(), f.fetched);
		// Nor for a client assertion that was used.
		var first = request(); f.issued(first); f.fetched.clear(); f.server = f.builder().build(); var again = new LinkedHashMap<>(first); again.put("assertion", f.assertion(DOCUMENT).signed());
		f.refused(again, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION REPLAYED"); assertFalse(f.fetched.contains(DOCUMENT)); assertFalse(f.fetched.contains(KEYS));
	}
	/** A document that is still current serves this grant, so the client's website need not answer each time. */
	@Test void currentDocumentIsEnough() {
		f.issued(request()); f.web.remove(DOCUMENT); f.web.remove(KEYS); f.advance(Duration.ofSeconds(119)); f.issued(request());
		f.advance(Duration.ofSeconds(2)); f.fails(request(), CLIENT_METADATA_UNAVAILABLE);
	}
	/** The document has to name the grant and a key. Naming the grant as a public client, as some clients do, permits nothing. */
	@Test void documentPermitsTheGrantItself() {
		f.publish("\"authorization_code\"", KEY_ONLY); f.refused(request(), UNAUTHORIZED_CLIENT, "unauthorized_client", null);
		OAuthIdentityAssertionFixture other = new OAuthIdentityAssertionFixture(); other.publish("\"authorization_code\",\"" + GRANT + "\"", "\"token_endpoint_auth_method\":\"none\"");
		var open = other.documentFields(other.assertion(DOCUMENT).signed()); open.remove("client_assertion"); open.remove("client_assertion_type"); other.refused(open, INVALID_CLIENT, "invalid_client", null);
		other.refused(other.documentFields(other.assertion(DOCUMENT).signed()), INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION CLIENT_MISMATCH"); assertEquals(0, other.entries(OAuthStoreKey.Kind.GRANT).size());
	}
	/** Without this grant, the issuer treats such a document as before: an unknown grant in it changes nothing. */
	@Test void documentWithTheGrantStaysUsableWhereTheGrantIsOff() {
		f.server = f.builder().identityAssertionPolicy(null).build(); f.refused(request(), UNSUPPORTED_GRANT_TYPE, "unsupported_grant_type", null); assertEquals(List.of(), f.fetched);
	}
	@Test void clientMustProveItself() {
		var fields = request(); fields.remove("client_assertion"); fields.remove("client_assertion_type"); f.refused(fields, INVALID_CLIENT, "invalid_client", null);
		var wrong = request(); wrong.put("client_assertion", ClientAssertionFixture.from(DOCUMENT, ISSUER, NOW).jti("x").key(ClientAssertionFixture.OTHER_KEY, com.revetsec.testing.TestJws.Algorithm.ES256).signed());
		f.refused(wrong, INVALID_CLIENT, "invalid_client", null, "CLIENT_AUTHENTICATION KEY_OR_SIGNATURE");
	}
	/** Grant, token and both proofs go into one commit. */
	@Test void bothProofsAreUsedTogether() {
		f.issued(request()); assertEquals(List.of(OAuthStoreKey.Kind.GRANT, OAuthStoreKey.Kind.ACCESS_TOKEN, OAuthStoreKey.Kind.CONSUMED_ASSERTION, OAuthStoreKey.Kind.CONSUMED_ASSERTION),
				java.util.Objects.requireNonNull(f.store.lastTransaction).getMutations().stream().map(change -> change.getKey().getKind()).toList());
	}
	/** Another request won. The current document is used again, and a changed one counts as soon as the old one is no longer current. */
	@Test void conflictDoesNotAskTheWebsiteAgain() {
		f.store.conflicts = 2; f.issued(request()); assertEquals(1, f.fetched.stream().filter(DOCUMENT::equals).count()); assertEquals(1, f.fetched.stream().filter(KEYS::equals).count());
	}
	/** The client's own website can make a request last long. Whoever withdraws the connection and then revokes meanwhile can be sure that it gets no token. */
	@Test void accessThatEndsWhileTheClientsWebsiteAnswersGivesNoToken() {
		for (String slow : List.of(DOCUMENT, KEYS)) for (boolean all : List.of(false, true)) {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.publish(); Answer good = java.util.Objects.requireNonNull(f.web.get(slow));
			f.web.put(slow, () -> { f.trust = hint -> Optional.empty(); if (all) f.server().revokeAllGrants(); else f.server().revokeSubject("user"); return good.get(); });
			assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(f.documentFields(f.assertion(DOCUMENT).signed()))).getReason(), slow); assertEquals(0, f.entries(OAuthStoreKey.Kind.GRANT).size());
		}
	}
	/** Four fetches may be too many for the first request. Each one that finished is not repeated, and no proof is used up. */
	@Test void coldRequestKeepsWhatItAlreadyRead() {
		f.server = f.builder().totalDeadline(Duration.ofSeconds(2)).requestTimeout(Duration.ofSeconds(2)).build(); var request = request();
		Answer discovery = java.util.Objects.requireNonNull(f.web.get(DISCOVERY)); f.web.put(DISCOVERY, () -> { pause(1600); return discovery.get(); });
		for (String slow : List.of(PROVIDER_KEYS, DOCUMENT, KEYS)) {
			Answer good = java.util.Objects.requireNonNull(f.web.get(slow)); f.web.put(slow, () -> { throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); });
			assertInstanceOf(OAuthServerTransportException.class, assertThrows(OAuthServerException.class, () -> f.token(request)), slow); f.web.put(slow, good);
		}
		f.issued(request); assertEquals(1, f.fetched.stream().filter(DISCOVERY::equals).count()); assertEquals(2, f.fetched.stream().filter(PROVIDER_KEYS::equals).count());
		assertEquals(2, f.fetched.stream().filter(DOCUMENT::equals).count()); assertEquals(2, f.fetched.stream().filter(KEYS::equals).count());
	}
	@Test void originsThatTheApplicationAllowsAreTheOnlyOnes() {
		f.server = f.builder().clientMetadataPolicy(OAuthClientMetadataPolicy.withAddressResolver((host, budget) -> { throw new AssertionError("no lookup"); }).cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(8))
				.allowedOrigins(Set.of(java.net.URI.create("https://other.example.com"))).build()).build();
		assertEquals(UNKNOWN_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(request())).getReason()); assertFalse(f.fetched.contains(DOCUMENT));
	}
	/** The document says which resources and scopes exist as little as before: the issuer and the assertion decide. */
	@Test void documentCannotWidenTheAssertion() {
		f.publish("\"authorization_code\",\"" + GRANT + "\"", KEY_ONLY + ",\"scope\":\"read write\""); assertEquals("read", OAuthIssuerEngineFixture.text(f.issued(request()), "scope"));
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").audienceTenant("a").build()); assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(request())).getReason());
	}
}
