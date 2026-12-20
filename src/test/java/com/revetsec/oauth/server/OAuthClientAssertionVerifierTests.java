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

import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.deadline;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.post;
import static com.revetsec.oauth.server.OAuthServerObserver.AssertionRejectionReason.*;
import static org.junit.jupiter.api.Assertions.*;

/** Which client assertions the issuer accepts, rule by rule. */
final class OAuthClientAssertionVerifierTests {
	private static final @NonNull String CLIENT = "client";
	OAuthClientAssertionVerifierTests() { }
	private static @NonNull OAuthClientAssertionVerifier verifier(@NonNull Duration skew) {
		return new OAuthClientAssertionVerifier(ISSUER, Set.of(JwsAlgorithm.ES256, JwsAlgorithm.RS256), skew, Clock.fixed(NOW, ZoneOffset.UTC));
	}
	private static @NonNull ClientAssertionFixture good() { return ClientAssertionFixture.from(CLIENT, ISSUER, NOW); }
	private static @NonNull OAuthServerRequest request(@NonNull String type, @NonNull String assertion) {
		return post(OAuthServerRequest.Endpoint.TOKEN, form(Map.of("client_assertion_type", type, "client_assertion", assertion)));
	}
	private static OAuthClientAssertionVerifier.@NonNull Unverified read(@NonNull OAuthClientAssertionVerifier verifier, @NonNull String type, @NonNull String assertion) {
		OAuthServerRequest request = request(type, assertion);
		return verifier.read(java.util.Objects.requireNonNull(request.clientAssertion()), request);
	}
	private static OAuthClientAssertionVerifier.@NonNull Unverified accepted(@NonNull OAuthClientAssertionVerifier verifier, @NonNull String assertion) {
		OAuthClientAssertionVerifier.Unverified read = read(verifier, ClientAssertionFixture.TYPE, assertion);
		verifier.verify(read, OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()), deadline());
		return read;
	}
	private static void refused(OAuthServerObserver.@NonNull AssertionRejectionReason reason, org.junit.jupiter.api.function.@NonNull Executable call) {
		OAuthServerAdmissionFailure failure = assertThrows(OAuthServerAdmissionFailure.class, call);
		assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_CLIENT, failure.reason()); assertNull(failure.getCause());
		assertEquals(new OAuthServerAdmissionFailure.AssertionRejection(OAuthServerObserver.AssertionKind.CLIENT_AUTHENTICATION, reason), failure.assertion());
	}
	private static @NonNull DynamicTest refusedBeforeAnyKey(@NonNull String name, OAuthServerObserver.@NonNull AssertionRejectionReason reason, @NonNull Consumer<@NonNull ClientAssertionFixture> change) {
		return DynamicTest.dynamicTest(name, () -> {
			ClientAssertionFixture assertion = good(); change.accept(assertion);
			refused(reason, () -> read(verifier(Duration.ZERO), ClientAssertionFixture.TYPE, assertion.signed()));
		});
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> acceptedForms() {
		return Stream.<Map.Entry<String, Consumer<ClientAssertionFixture>>>of(
				Map.entry("as built", assertion -> { }),
				Map.entry("the type of RFC 10070", assertion -> assertion.type("client-authentication+jwt")),
				Map.entry("no type", assertion -> assertion.type(null)),
				Map.entry("a type in other letters", assertion -> assertion.type("application/jwt")),
				Map.entry("the issuer in a list of one", assertion -> assertion.claim("aud", JsonArray.fromElements(List.of(JsonString.fromValue(ISSUER))))),
				// RFC 7523 asks for neither. The proof of use does not need them.
				Map.entry("no jti", assertion -> assertion.claim("jti", (com.revetsec.json.JsonValue) null)),
				Map.entry("no iat", assertion -> assertion.claim("iat", (com.revetsec.json.JsonValue) null)),
				Map.entry("one hour", assertion -> assertion.expires(NOW.plusSeconds(3600))))
				.map(form -> DynamicTest.dynamicTest(form.getKey(), () -> {
					ClientAssertionFixture assertion = good(); form.getValue().accept(assertion);
					assertEquals(CLIENT, accepted(verifier(Duration.ZERO), assertion.signed()).clientId());
				}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> refusedFormsNeedNoKey() {
		JsonString other = JsonString.fromValue("https://other.example");
		return Stream.of(
				refusedBeforeAnyKey("an access token", MALFORMED, assertion -> assertion.type("at+jwt")),
				refusedBeforeAnyKey("an identity assertion", MALFORMED, assertion -> assertion.type("oauth-id-jag+jwt")),
				refusedBeforeAnyKey("no subject", MALFORMED, assertion -> assertion.claim("sub", (com.revetsec.json.JsonValue) null)),
				refusedBeforeAnyKey("an empty subject", MALFORMED, assertion -> assertion.claim("sub", "").claim("iss", "")),
				refusedBeforeAnyKey("a subject that is no string", MALFORMED, assertion -> assertion.claim("sub", 1)),
				refusedBeforeAnyKey("no issuer", MALFORMED, assertion -> assertion.claim("iss", (com.revetsec.json.JsonValue) null)),
				refusedBeforeAnyKey("no audience", MALFORMED, assertion -> assertion.claim("aud", (com.revetsec.json.JsonValue) null)),
				refusedBeforeAnyKey("no expiry", MALFORMED, assertion -> assertion.claim("exp", (com.revetsec.json.JsonValue) null)),
				refusedBeforeAnyKey("a null expiry", MALFORMED, assertion -> assertion.claim("exp", JsonNull.defaultInstance())),
				refusedBeforeAnyKey("a key confirmation that nobody checks", MALFORMED, assertion -> assertion.claim("cnf", JsonObject.builder().put("jkt", "x").build())),
				// A platform signs such a token for its customer's workload. The client has not signed it.
				refusedBeforeAnyKey("a token of a platform", CLIENT_MISMATCH, assertion -> assertion.claim("iss", "https://token.actions.githubusercontent.com")),
				refusedBeforeAnyKey("the token endpoint as audience", AUDIENCE, assertion -> assertion.claim("aud", ISSUER + "/token")),
				refusedBeforeAnyKey("another server as audience", AUDIENCE, assertion -> assertion.claim("aud", other)),
				refusedBeforeAnyKey("the issuer and another server", AUDIENCE, assertion -> assertion.claim("aud", JsonArray.fromElements(List.of(JsonString.fromValue(ISSUER), other)))),
				refusedBeforeAnyKey("the issuer twice", AUDIENCE, assertion -> assertion.claim("aud", JsonArray.fromElements(List.of(JsonString.fromValue(ISSUER), JsonString.fromValue(ISSUER))))),
				refusedBeforeAnyKey("the issuer with a slash", AUDIENCE, assertion -> assertion.claim("aud", ISSUER + "/")),
				refusedBeforeAnyKey("a lifetime over one hour", TIME, assertion -> assertion.expires(NOW.plusSeconds(3601))),
				refusedBeforeAnyKey("an enormous lifetime", TIME, assertion -> assertion.expires(Instant.parse("9999-12-31T23:59:59Z"))),
				refusedBeforeAnyKey("expired", TIME, assertion -> assertion.expires(NOW)),
				refusedBeforeAnyKey("issued in the future", TIME, assertion -> assertion.claim("iat", NOW.getEpochSecond() + 1)),
				refusedBeforeAnyKey("not valid yet", TIME, assertion -> assertion.claim("nbf", NOW.getEpochSecond() + 1)),
				refusedBeforeAnyKey("an algorithm that the issuer does not accept", KEY_OR_SIGNATURE, assertion -> assertion.key(TestJwk.Fixture.IDP_SIGNING_RSA_2048, TestJws.Algorithm.PS256)));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> textThatIsNoSignedJwtIsRefused() {
		String signed = good().signed(), payload = signed.split("\\.", -1)[1];
		return Stream.of("x", "a.b", "a.b.c", signed + ".x", signed + "=", " " + signed, signed.replace(".", ". "), "e30." + payload + ".AA", good().unsigned().alg("none").unsigned())
				.map(text -> DynamicTest.dynamicTest(text, () -> {
					OAuthServerAdmissionFailure failure = assertThrows(OAuthServerAdmissionFailure.class, () -> read(verifier(Duration.ZERO), ClientAssertionFixture.TYPE, text));
					assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_CLIENT, failure.reason()); assertNotNull(failure.assertion());
				}));
	}
	@Test void assertionTypeMustBeTheOneForJwt() {
		for (String type : List.of("x", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", ClientAssertionFixture.TYPE + " "))
			refused(MALFORMED, () -> read(verifier(Duration.ZERO), type, good().signed()));
	}
	/** The parameter only repeats what the assertion says. */
	@Test void clientIdParameterMayBeMissingButNotDifferent() {
		for (String named : List.of(CLIENT, "other")) {
			OAuthServerRequest request = post(OAuthServerRequest.Endpoint.TOKEN, form(Map.of("client_assertion_type", ClientAssertionFixture.TYPE, "client_assertion", good().signed(), "client_id", named)));
			if (named.equals(CLIENT)) assertEquals(CLIENT, verifier(Duration.ZERO).read(java.util.Objects.requireNonNull(request.clientAssertion()), request).clientId());
			else refused(CLIENT_MISMATCH, () -> verifier(Duration.ZERO).read(java.util.Objects.requireNonNull(request.clientAssertion()), request));
		}
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> clockSkewMovesBothEndsAndTheProofOutlivesThem() {
		return Stream.of(0L, 30L, 60L).map(seconds -> DynamicTest.dynamicTest(seconds + " seconds", () -> {
			OAuthClientAssertionVerifier verifier = verifier(Duration.ofSeconds(seconds));
			accepted(verifier, good().expires(NOW.plusSeconds(1 - seconds)).claim("iat", NOW.getEpochSecond() + seconds).signed());
			refused(TIME, () -> accepted(verifier, good().expires(NOW.minusSeconds(seconds)).claim("iat", NOW.getEpochSecond() - 100).signed()));
			refused(TIME, () -> accepted(verifier, good().claim("iat", NOW.getEpochSecond() + seconds + 1).signed()));
			OAuthOneUseAssertion longest = accepted(verifier, good().expires(NOW.plusSeconds(3600 + seconds)).signed()).oneUse();
			refused(TIME, () -> accepted(verifier, good().expires(NOW.plusSeconds(3601 + seconds)).signed()));
			// No server of this issuer can accept the assertion any more when its proof of use is dropped.
			assertEquals(NOW.plusSeconds(3600 + 2 * seconds), longest.expires()); assertEquals(NOW.plusSeconds(3600 + seconds + 60 + 60), longest.retain());
		}));
	}
	@Test void nodesWithDifferentClockSkewKeepTheSameProofUntilEveryRequestHasEnded() {
		String assertion = good().expires(NOW.plusSeconds(90)).signed();
		OAuthOneUseAssertion strict = accepted(verifier(Duration.ZERO), assertion).oneUse();
		OAuthOneUseAssertion tolerant = accepted(verifier(Duration.ofSeconds(60)), assertion).oneUse();
		assertEquals(strict.id(), tolerant.id());
		assertEquals(NOW.plusSeconds(90), strict.validBefore());
		assertEquals(NOW.plusSeconds(150), tolerant.validBefore());
		assertEquals(tolerant.validBefore().plusSeconds(60), strict.retain());
		assertEquals(tolerant.retain(), strict.retain());
	}
	@Test void partOfASecondCountsAsAWholeOne() {
		String signed = good().claim("exp", com.revetsec.json.JsonNumber.fromValue(new java.math.BigDecimal(NOW.getEpochSecond() + 10).add(new java.math.BigDecimal("0.25")))).signed();
		OAuthOneUseAssertion proof = accepted(verifier(Duration.ZERO), signed).oneUse();
		assertEquals(NOW.plusMillis(10_250), proof.validBefore());
		assertEquals(NOW.plusSeconds(11), proof.expires());
		assertEquals(NOW.plusSeconds(131), proof.retain());
	}
	/** An ECDSA signature has a second valid spelling, and a client can sign the same content twice. Both are the same assertion. */
	@Test void proofOfUseDoesNotDependOnTheSignature() {
		OAuthClientAssertionVerifier verifier = verifier(Duration.ZERO);
		String first = good().signed(), second = good().signed(); assertNotEquals(first, second);
		assertEquals(accepted(verifier, first).oneUse().id(), accepted(verifier, second).oneUse().id());
		assertNotEquals(accepted(verifier, first).oneUse().id(), accepted(verifier, good().jti("2").signed()).oneUse().id());
		assertEquals("Unverified{<redacted>}", accepted(verifier, first).toString()); assertEquals("OAuthClientAssertionVerifier{<redacted>}", verifier.toString());
	}
	@Test void signatureMustComeFromACurrentKeyOfThisClient() {
		OAuthClientAssertionVerifier verifier = verifier(Duration.ZERO);
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, good().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).signed()));
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, good().keyId("unknown").signed()));
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, good().key(TestJwk.Fixture.IDP_SIGNING_RSA_2048, TestJws.Algorithm.RS256).signed()));
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, good().unsigned().withSignature(new byte[64])));
		String signed = good().signed(), changed = good().claim("sub", "admin").claim("iss", "admin").signed();
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, changed.substring(0, changed.lastIndexOf('.')) + signed.substring(signed.lastIndexOf('.'))));
	}
	/** Where the document names an algorithm, no other key of the same client counts. */
	@Test void documentCanNarrowTheAlgorithm() {
		OAuthClientAssertionVerifier verifier = verifier(Duration.ZERO);
		String both = TestJwk.keySet(List.of(TestJwk.withFixture(ClientAssertionFixture.KEY).kid("client-key").toJson(), TestJwk.withFixture(TestJwk.Fixture.IDP_SIGNING_RSA_2048).kid("rsa").toJson()));
		String rsa = good().key(TestJwk.Fixture.IDP_SIGNING_RSA_2048, TestJws.Algorithm.RS256).keyId("rsa").signed();
		OAuthClientAssertionVerifier.Unverified read = read(verifier, ClientAssertionFixture.TYPE, rsa);
		verifier.verify(read, OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys(both), null), deadline());
		refused(KEY_OR_SIGNATURE, () -> verifier.verify(read, OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys(both), JwsAlgorithm.ES256), deadline()));
	}
	@Test void clientWithoutAKeyCannotUseAnAssertion() {
		OAuthClientAssertionVerifier.Unverified read = read(verifier(Duration.ZERO), ClientAssertionFixture.TYPE, good().signed());
		for (OAuthServerClientAuthentication authentication : List.of(OAuthServerClientAuthentication.publicClientInstance(), OAuthIssuerEngineFixture.secret("x")))
			refused(CLIENT_MISMATCH, () -> verifier(Duration.ZERO).verify(read, authentication, deadline()));
	}
	/** A header can name a key or an address. The key always comes from the client's registration or document. */
	@Test void keyMaterialInTheHeaderIsNeverUsed() {
		OAuthClientAssertionVerifier verifier = verifier(Duration.ZERO); var other = ClientAssertionFixture.OTHER_KEY;
		String embedded = good().unsigned().headerMember("jwk", TestJwk.withFixture(other).kid("client-key").toJson()).sign(other.getPrivateKey());
		assertNotNull(assertThrows(OAuthServerAdmissionFailure.class, () -> accepted(verifier, embedded)).assertion());
		String referenced = good().unsigned().headerMember("jku", "\"https://attacker.example/keys\"").headerMember("x5u", "\"https://attacker.example/chain\"").sign(other.getPrivateKey());
		refused(KEY_OR_SIGNATURE, () -> accepted(verifier, referenced));
	}
	@Test void sharedSecretAndPostQuantumAlgorithmsCannotBeSelected() {
		for (JwsAlgorithm algorithm : JwsAlgorithm.values()) {
			boolean supported = algorithm.getWireValue().matches("(RS|PS|ES)[0-9]+|Ed25519|EdDSA");
			if (supported) assertEquals(Set.of(algorithm), OAuthClientAssertionVerifier.checkedAlgorithms(Set.of(algorithm)));
			else assertThrows(IllegalArgumentException.class, () -> OAuthClientAssertionVerifier.checkedAlgorithms(Set.of(algorithm)), algorithm.getWireValue());
		}
	}
}
