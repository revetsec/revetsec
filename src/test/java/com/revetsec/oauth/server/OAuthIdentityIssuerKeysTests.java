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
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIdentityAssertionFixture.*;
import static com.revetsec.oauth.server.OAuthServerException.Reason.CONFIGURATION_INVALID;
import static com.revetsec.oauth.server.OAuthServerException.Reason.IDENTITY_ISSUER_UNAVAILABLE;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.KEY_OR_SIGNATURE;
import static org.junit.jupiter.api.Assertions.*;

/** How the issuer finds the keys of an identity provider, through the public engine. */
final class OAuthIdentityIssuerKeysTests {
	private final @NonNull OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
	OAuthIdentityIssuerKeysTests() { }
	private void unavailable() { f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE); }
	private void fails(@NonNull String address, HttpExchangeException.@NonNull Kind kind) { f.web.put(address, () -> { throw new HttpExchangeException(kind); }); }

	@Test void keysAreFetchedOnce() {
		f.issued(f.assertion()); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched); f.fetched.clear();
		f.issued(f.assertion()); f.refused(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256), KEY_OR_SIGNATURE, NOT_ACCEPTED); assertEquals(List.of(), f.fetched);
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> addressComesFromTheIssuerAsWritten() {
		return Stream.of("https://idp.example.com", "https://idp.example.com/", "https://idp.example.com/a/b", "https://idp.example.com/a/b/", "https://idp.example.com:8443/a").map(issuer -> DynamicTest.dynamicTest(issuer, () -> {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(issuer, "connection"));
			String address = (issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer) + "/.well-known/openid-configuration";
			f.serve(address, discovery(issuer, PROVIDER_KEYS)); f.issued(f.assertion().claim("iss", issuer)); assertEquals(List.of(address, PROVIDER_KEYS), f.fetched);
		}));
	}
	/** The application trusts an issuer that no address can be made of. That is the application's mistake. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> issuerWithoutAUsableAddressNeedsItsOwnKeys() {
		return Stream.of("idp", "http://idp.example.com", "https://idp.example.com?a=b", "https://idp.example.com/a?b=c", "https://idp.example.com#x", "https://10.0.0.1", "https://localhost", "https://user@idp.example.com").map(issuer -> DynamicTest.dynamicTest(issuer, () -> {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(issuer, "connection"));
			f.fails(fields(f.assertion().claim("iss", issuer).signed()), CONFIGURATION_INVALID); assertEquals(List.of(), f.fetched);
			f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(issuer).connectionId("connection").jwksSource(ClientAssertionFixture.keys(ClientAssertionFixture.keySet(KEY, "provider-key"))).build());
			f.issued(f.assertion().claim("iss", issuer)); assertEquals(List.of(), f.fetched);
		}));
	}
	@Test void withoutAResolverNothingIsFetched() {
		f.server = f.builderWithRealTransport().identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(f.authorizer).build()).build();
		f.fails(fields(f.assertion().signed()), CONFIGURATION_INVALID);
		f.trust = hint -> Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").jwksSource(ClientAssertionFixture.keys(ClientAssertionFixture.keySet(KEY, "provider-key"))).build());
		f.issued(f.assertion());
	}
	/** The real transport connects only to public addresses, and refuses a name that has any other address as well. */
	@Test void resolverThatAnswersWithAPrivateAddressLeadsNowhere() throws Exception {
		for (List<String> addresses : List.of(List.of("127.0.0.1"), List.of("10.0.0.1"), List.of("169.254.169.254"), List.of("8.8.8.8", "192.168.0.1"), List.of("::1"), List.<String>of())) {
			List<String> asked = new ArrayList<>(); List<InetAddress> answer = new ArrayList<>(); for (String address : addresses) answer.add(InetAddress.getByName(address));
			f.server = f.builderWithRealTransport().identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(f.authorizer).addressResolver((host, budget) -> { asked.add(host); return answer; }).build()).build();
			unavailable(); assertEquals(List.of("idp.example.com"), asked, addresses.toString());
		}
	}

	private static @NonNull DynamicTest document(@NonNull String name, @NonNull String body) {
		return DynamicTest.dynamicTest(name, () -> {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.serve(DISCOVERY, body);
			f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED); assertEquals(List.of(DISCOVERY), f.fetched);
		});
	}
	/** Data that is wrong will not get right by trying again, so the client is told that the assertion is not accepted. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> wrongDiscoveryDocumentGivesNoKeys() {
		return Stream.of(document("another issuer", discovery("https://idp.example.com/other", PROVIDER_KEYS)), document("a slash after the issuer", discovery(PROVIDER + "/", PROVIDER_KEYS)),
				document("no issuer", "{\"jwks_uri\":\"" + PROVIDER_KEYS + "\"}"), document("no keys", "{\"issuer\":\"" + PROVIDER + "\"}"), document("keys without TLS", discovery(PROVIDER, "http://keys.example.net/org")),
				document("keys at a private address", discovery(PROVIDER, "https://10.0.0.1/keys")), document("keys at localhost", discovery(PROVIDER, "https://localhost/keys")),
				document("keys with user information", discovery(PROVIDER, "https://user@keys.example.net/org")), document("keys with a fragment", discovery(PROVIDER, PROVIDER_KEYS + "#x")),
				document("a relative address", discovery(PROVIDER, "/keys")), document("the issuer twice", "{\"issuer\":\"" + PROVIDER + "\",\"issuer\":\"" + PROVIDER + "\",\"jwks_uri\":\"" + PROVIDER_KEYS + "\"}"),
				document("no JSON", "<html>"), document("a list", "[]"));
	}
	@Test void wrongKeySetGivesNoKeys() {
		for (String body : List.of("<html>", "{}", "{\"keys\":[]}", ClientAssertionFixture.keySet(ATTACKER, "provider-key"))) {
			f.serve(PROVIDER_KEYS, body); f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED); f.advance(Duration.ofHours(25));
		}
	}
	/** A redirect is not followed, and no answer of a website reaches the client. */
	@Test void providerThatDoesNotAnswerLeavesTheAssertionUsable() {
		String assertion = f.assertion().expires(NOW.plusSeconds(590)).signed();
		for (String address : List.of(DISCOVERY, PROVIDER_KEYS)) {
			Answer good = f.web.get(address); assertNotNull(good);
			for (Answer bad : List.<Answer>of(() -> response(302, "", Map.of("Location", List.of("https://evil.example/"))), () -> response(404, "", Map.of()), () -> response(500, "", Map.of()), () -> { throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); })) {
				f.web.put(address, bad); f.fails(fields(assertion), IDENTITY_ISSUER_UNAVAILABLE); f.advance(Duration.ofSeconds(61));
			}
			f.web.put(address, good);
		}
		assertFalse(f.fetched.contains("https://evil.example/")); assertEquals(List.of(), f.contexts); f.issued(fields(assertion));
	}
	@Test void wholeAnswerSaysOnlyThatTheServiceIsUnavailable() {
		fails(DISCOVERY, HttpExchangeException.Kind.IO); unavailable();
		OAuthServerException failure = assertThrows(OAuthServerException.class, () -> f.token(fields(f.assertion().signed())));
		assertInstanceOf(OAuthServerTransportException.class, failure); assertFalse(failure.toString().contains("idp.example.com"));
	}

	/** A provider announces a new key before it uses it. The document that names the address of the keys is not read again for that. */
	@Test void newKeyIsFoundAndUnknownKeysDoNotCauseAFetchEach() {
		f.issued(f.assertion()); f.fetched.clear(); f.advance(Duration.ofSeconds(60)); f.serve(PROVIDER_KEYS, TestJwk.keySet(List.of(TestJwk.withFixture(KEY).kid("provider-key").toJson(), TestJwk.withFixture(ATTACKER).kid("next").toJson())));
		f.issued(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next")); assertEquals(List.of(PROVIDER_KEYS), f.fetched); f.fetched.clear();
		for (int i = 0; i < 5; i++) f.refused(f.assertion().keyId("unknown-" + i), KEY_OR_SIGNATURE, NOT_ACCEPTED);
		assertEquals(List.of(), f.fetched);
	}
	/** The provider moves its keys. The old address fails once, and then the issuer looks the new one up. */
	@Test void movedKeysAreFound() { movedKeys(() -> { throw new HttpExchangeException(HttpExchangeException.Kind.IO); }); }
	@Test void movedKeysAreFoundAfterTheirOldAddressIsGone() { movedKeys(() -> response(404, "", Map.of())); }
	private void movedKeys(@NonNull Answer old) {
		f.issued(f.assertion()); f.web.put(PROVIDER_KEYS, old); f.serve(DISCOVERY, discovery(PROVIDER, PROVIDER_KEYS + "/new")); f.serve(PROVIDER_KEYS + "/new", ClientAssertionFixture.keySet(ATTACKER, "next"));
		f.advance(Duration.ofSeconds(60)); f.fetched.clear(); assertThrows(OAuthServerException.class, () -> f.token(fields(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next").signed())));
		assertEquals(List.of(PROVIDER_KEYS), f.fetched); f.advance(Duration.ofSeconds(60)); f.fetched.clear();
		f.issued(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next")); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS + "/new"), f.fetched);
	}
	@Test void aChangedDiscoveryIssuerInvalidatesExpiredKeysAlsoDuringBackoff() {
		f.issued(f.assertion()); f.advance(Duration.ofHours(7)); f.fetched.clear();
		f.serve(DISCOVERY, discovery(PROVIDER + "/", PROVIDER_KEYS));
		for (int i = 0; i < 2; i++) f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED);
		assertEquals(List.of(DISCOVERY), f.fetched);
		f.advance(Duration.ofMinutes(1)); fails(DISCOVERY, HttpExchangeException.Kind.IO);
		unavailable();
	}
	@Test void withdrawnKeyEndpointDoesNotLeaveTheOldKeysUsable() {
		f.issued(f.assertion()); f.advance(Duration.ofHours(7)); f.fetched.clear();
		f.web.put(PROVIDER_KEYS, () -> response(410, "", Map.of()));
		unavailable(); unavailable();
		assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
	}
	@Test void onlyATemporaryOutageCanExtendExpiredProviderKeys() {
		f.issued(f.assertion()); f.advance(Duration.ofHours(7)); f.fetched.clear();
		f.web.put(PROVIDER_KEYS, () -> response(503, "", Map.of()));
		f.issued(f.assertion()); f.issued(f.assertion());
		assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
		f.advance(Duration.ofMinutes(1));
		f.serve(PROVIDER_KEYS, "{\"keys\":[]}");
		f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED);
	}
	/** The limits are the default ones. A provider that does not answer uses up five of the request's ten seconds. */
	@Test void providerThatHangsDoesNotStopRequestsThatExpiredKeysCanAnswer() {
		for (String address : List.of(DISCOVERY, PROVIDER_KEYS)) {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture();
			f.issued(f.assertion()); f.advance(Duration.ofHours(7)); f.fetched.clear();
			f.web.put(address, () -> { throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); });
			for (int i = 0; i < 4; i++) f.issued(f.assertion());
			// One request waited. The others did not, until the pause ended.
			assertEquals(1, f.fetched.stream().filter(address::equals).count());
			f.advance(Duration.ofSeconds(30)); f.issued(f.assertion()); f.issued(f.assertion());
			assertEquals(2, f.fetched.stream().filter(address::equals).count());
			f.advance(Duration.ofHours(12)); f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
		}
	}
	/** Here one fetch may use the time of the whole request. What counts is the time that the provider had, and not what is left after it. */
	@Test void providerThatUsesUpItsShareOfTheTimeIsDown() {
		f.server = f.builder().totalDeadline(Duration.ofSeconds(2)).requestTimeout(Duration.ofSeconds(2)).build(); f.issued(f.assertion()); f.advance(Duration.ofHours(7)); f.fetched.clear();
		f.web.put(DISCOVERY, () -> { pause(900); throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); });
		f.issued(f.assertion()); f.issued(f.assertion()); assertEquals(List.of(DISCOVERY), f.fetched);
	}
	/** The provider is healthy and replaced its key. A request that comes to it with almost no time left must not make it look down, because the old key would come back. */
	@Test void requestWithTooLittleTimeSaysNothingAboutTheProvider() {
		f.server = f.builder().totalDeadline(Duration.ofSeconds(2)).requestTimeout(Duration.ofSeconds(1)).build(); f.issued(f.assertion());
		f.advance(Duration.ofHours(7)); f.fetched.clear(); var find = f.trust; fails(DISCOVERY, HttpExchangeException.Kind.TIMEOUT);
		f.trust = hint -> { pause(1300); return find.apply(hint); }; unavailable(); assertEquals(List.of(DISCOVERY), f.fetched);
		f.trust = find; f.serve(DISCOVERY, discovery(PROVIDER, PROVIDER_KEYS)); f.serve(PROVIDER_KEYS, ClientAssertionFixture.keySet(ATTACKER, "next"));
		f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED); f.issued(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next"));
	}
	/** The document can outlive the keys. If their old address hangs, the next attempt reads the document again. */
	@Test void movedKeysAreFoundAlthoughTheirOldAddressHangs() {
		String moved = PROVIDER_KEYS + "/new"; var day = Map.of("Cache-Control", List.of("max-age=86400"));
		f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, PROVIDER_KEYS), day)); f.issued(f.assertion());
		f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, moved), day)); f.serve(moved, ClientAssertionFixture.keySet(ATTACKER, "next")); fails(PROVIDER_KEYS, HttpExchangeException.Kind.TIMEOUT);
		f.advance(Duration.ofMinutes(11)); f.fetched.clear(); f.issued(f.assertion()); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
		f.advance(Duration.ofSeconds(30)); f.fetched.clear(); f.refused(f.assertion(), KEY_OR_SIGNATURE, NOT_ACCEPTED); assertEquals(List.of(DISCOVERY, moved), f.fetched);
		f.issued(f.assertion().key(ATTACKER, TestJws.Algorithm.RS256).keyId("next"));
	}
	/** Anyone can name a key that does not exist. If the provider refuses the request for it, keys that have not expired still work. */
	@Test void refusedLookupOfAnUnknownKeyDoesNotEndCurrentKeys() {
		for (int status : List.of(200, 403, 404)) {
			OAuthIdentityAssertionFixture f = new OAuthIdentityAssertionFixture(); f.issued(f.assertion()); f.advance(Duration.ofMinutes(2));
			f.web.put(PROVIDER_KEYS, () -> response(status, "<html>", Map.of())); f.fetched.clear();
			if (status == 200) f.refused(f.assertion().keyId("unknown"), KEY_OR_SIGNATURE, NOT_ACCEPTED); else f.fails(fields(f.assertion().keyId("unknown").signed()), IDENTITY_ISSUER_UNAVAILABLE);
			f.issued(f.assertion()); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
			// They end when they expire. An outage after that does not bring them back.
			f.advance(Duration.ofMinutes(8)); f.web.clear(); f.fails(fields(f.assertion().signed()), IDENTITY_ISSUER_UNAVAILABLE);
		}
	}
	@Test void currentKeysOutliveAnOutageOfTheProvider() {
		f.issued(f.assertion()); f.web.clear(); f.advance(Duration.ofMinutes(5)); f.issued(f.assertion());
		// Keys have an end. After it nothing is accepted, however long the provider is away.
		f.advance(Duration.ofDays(3)); unavailable();
	}
	@Test void onlyTheMostRecentProvidersAreKept() {
		f.server = f.builder().identityAssertionPolicy(f.policy().maximumCachedKeySets(1).build()).build();
		String other = "https://other.example.com"; f.trust = hint -> Stream.of(PROVIDER, other).filter(hint.getIssuer()::equals).findFirst().map(issuer -> OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(issuer, issuer)); f.serve(other + "/.well-known/openid-configuration", discovery(other, PROVIDER_KEYS));
		f.issued(f.assertion()); f.issued(f.assertion().claim("iss", other)); f.fetched.clear(); f.issued(f.assertion()); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
	}

	/** The first request of a new server may need more time than it has. What it already read helps the next one. */
	@Test void fetchesOfARequestThatRanOutOfTimeAreNotLost() {
		Answer keys = f.web.get(PROVIDER_KEYS); assertNotNull(keys); String assertion = f.assertion().signed();
		f.server = f.builder().totalDeadline(Duration.ofSeconds(2)).requestTimeout(Duration.ofSeconds(2)).build();
		f.web.put(DISCOVERY, () -> { pause(1600); return response(200, discovery(PROVIDER, PROVIDER_KEYS), Map.of()); }); fails(PROVIDER_KEYS, HttpExchangeException.Kind.TIMEOUT); f.fails(fields(assertion), IDENTITY_ISSUER_UNAVAILABLE); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched); f.fetched.clear();
		// The same assertion, at the same moment: no waiting, and only what is missing is fetched.
		f.web.put(PROVIDER_KEYS, keys); f.issued(fields(assertion)); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
	}
	/** A provider that had enough time is slow or broken, and is left alone for a while. The document that it just sent is kept, or a slow provider could never finish. */
	@Test void providerThatTimedOutIsNotAskedAgainAtOnce() {
		Answer keys = f.web.get(PROVIDER_KEYS); assertNotNull(keys); fails(PROVIDER_KEYS, HttpExchangeException.Kind.TIMEOUT); unavailable(); f.web.put(PROVIDER_KEYS, keys); f.fetched.clear();
		unavailable(); assertEquals(List.of(), f.fetched); f.advance(Duration.ofSeconds(60)); f.issued(f.assertion()); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
	}
	/** The pause can be longer than the document may be cached. The keys may have moved meanwhile, so the document is read again first. */
	@Test void documentThatExpiredDuringThePauseIsReadAgain() {
		f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, PROVIDER_KEYS), Map.of("Cache-Control", List.of("no-cache")))); Answer keys = f.web.get(PROVIDER_KEYS); assertNotNull(keys);
		fails(PROVIDER_KEYS, HttpExchangeException.Kind.TIMEOUT); unavailable(); f.advance(Duration.ofMinutes(9)); f.fetched.clear();
		unavailable(); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched); f.advance(Duration.ofMinutes(9)); f.fetched.clear();
		f.web.put(PROVIDER_KEYS, keys); f.issued(f.assertion()); assertEquals(List.of(DISCOVERY, PROVIDER_KEYS), f.fetched);
	}
	/** A longer life that the provider chose stays. */
	@Test void pauseDoesNotShortenTheLifeOfADocument() {
		f.web.put(DISCOVERY, () -> response(200, discovery(PROVIDER, PROVIDER_KEYS), Map.of("Cache-Control", List.of("max-age=7200")))); Answer keys = f.web.get(PROVIDER_KEYS); assertNotNull(keys);
		fails(PROVIDER_KEYS, HttpExchangeException.Kind.TIMEOUT); unavailable(); f.web.put(PROVIDER_KEYS, keys); f.advance(Duration.ofMinutes(90)); f.fetched.clear();
		f.issued(f.assertion()); assertEquals(List.of(PROVIDER_KEYS), f.fetched);
	}
}
