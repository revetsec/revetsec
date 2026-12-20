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

package com.revetsec.oidc;

import org.jspecify.annotations.NonNull;

import com.revetsec.*;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.jose.*;
import com.revetsec.oauth.*;
import com.revetsec.json.*;
import com.revetsec.testing.*;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws.Algorithm;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Consumer;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

final class OidcRefreshTests {
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final String SUBJECT = "TEST-ONLY-refresh-subject";
	private static final String ACCESS = "TEST-ONLY-new-access";
	private static final String OLD_REFRESH = "TEST-ONLY-old-refresh+/=";
	private static final String NEW_REFRESH = "TEST-ONLY-new-refresh";
	private static final String SID = "TEST-ONLY-session-id";
	private static final String SECRET = "TEST-ONLY-identity-secret";

	@Test
	void omittedIdTokenReleasesNoNewIdentityAndRetainsOriginalReferenceAndRefreshCredential() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).jwksSource(keys()).build(); Login login = login(server, client, CLOCK);
			OidcClient remote = builder(server).jwksSource(null).build(); respond(server, response(null, null, "bEaReR"));
			server.script("/jwks",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			OidcRefresh result = assertInstanceOf(OidcRefreshResult.Succeeded.class, remote.refreshResult(login.refresh(), login.reference())).getRefresh();
			assertTrue(result.getIdToken().isEmpty()); assertSame(login.refresh(), result.getRefreshToken()); assertSame(login.reference(), result.getSessionReference());
			assertTrue(result.getTokens().getRefreshToken().isEmpty()); assertTrue(result.getTokens().getGrantedScopes().isEmpty()); assertEquals(ACCESS, result.getTokens().getAccessToken().getValue());
			assertTrue(result.getTokens().getParameter("id_token").isEmpty()); assertEquals(1, server.getHitCount("/jwks")); assertRedacted(result.toString());
			QueryParameters form = QueryParameters.parse(server.getRequests("/token").get(1).getBodyAsString());
			assertEquals(List.of("refresh_token"), form.getValues("grant_type")); assertEquals(List.of(OLD_REFRESH), form.getValues("refresh_token"));
			for (String name : List.of("scope", "resource", "nonce", "code", "code_verifier", "redirect_uri")) assertTrue(form.getValues(name).isEmpty(), name);
			respond(server, response(null, NEW_REFRESH, "Bearer")); OidcRefresh rotated = assertInstanceOf(OidcRefreshResult.Succeeded.class, remote.refreshResult(result.getRefreshToken(), result.getSessionReference())).getRefresh();
			assertEquals(NEW_REFRESH, rotated.getRefreshToken().getValue()); assertEquals(Optional.of(rotated.getRefreshToken()), rotated.getTokens().getRefreshToken()); assertEquals(3, server.getHitCount("/token"));
			assertEquals(1, server.getHitCount("/jwks"));
		}
	}

	@Test
	void signedRefreshAndOptionsReuseOAuthWriterAndPreserveSessionAndSafeTokenView() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			List<String> events = new ArrayList<>(); OidcClient client = builder(server).observer(new OidcObserver() {
				@Override public void didRefreshTokens(@NonNull Boolean id, @NonNull Boolean refresh) { events.add("success:"+id+":"+refresh); throw new IllegalStateException(SECRET); }
			}).build(); Login login = login(server, client, CLOCK); Map<String,String> claims = claims(server); claims.put("nonce", JsonText.string(login.nonce()));
			claims.put("at_hash", JsonText.string(IdTokenHash.hash(JwsAlgorithm.RS256, ACCESS))); String compact = sign(claims, false); respond(server, response(compact, NEW_REFRESH, "Bearer"));
			OidcRefresh result = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(), login.reference(), TokenRequestOptions.builder().scopes(Set.of("email"))
					.resources(List.of(URI.create("https://api.example/resource"))).additionalParameters(Map.of("audience", "api")).build())).getRefresh();
			assertEquals(compact, result.getIdToken().orElseThrow().toCompactSerialization()); assertSame(login.reference(), result.getSessionReference());
			assertEquals(NEW_REFRESH, result.getRefreshToken().getValue()); assertTrue(result.getTokens().getParameter("id_token").isEmpty()); assertEquals(Optional.of(Set.of("email")), result.getTokens().getGrantedScopes());
			assertEquals(List.of("success:true:true"), events); assertRedacted(result.toString()+events+result.getIdToken().orElseThrow());
			QueryParameters form = QueryParameters.parse(server.getRequests("/token").get(1).getBodyAsString()); assertEquals(List.of("email"), form.getValues("scope")); assertEquals(List.of("https://api.example/resource"), form.getValues("resource")); assertEquals(List.of("api"), form.getValues("audience"));
		}
	}

	@Test
	void lateRefreshDoesNotReapplyLoginAgeOrMaxAgeAndOriginalAuthTimeSurvivesOmission() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW); OidcClient client = builder(server).clock(clock).maximumIdTokenAge(Duration.ofMinutes(1)).build(); Login login = login(server, client, clock);
			clock.advance(Duration.ofHours(1)); Map<String,String> claims = claims(server); claims.put("iat", Long.toString(NOW.plusSeconds(3000).getEpochSecond())); claims.put("exp", Long.toString(NOW.plusSeconds(7200).getEpochSecond()));
			respond(server, response(sign(claims,false), null,"Bearer")); assertTrue(assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(), login.reference())).getRefresh().getIdToken().isPresent());
			claims.remove("auth_time"); respond(server, response(sign(claims,false), null,"Bearer")); OidcRefresh result = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(),login.reference())).getRefresh();
			assertSame(login.reference(),result.getSessionReference());
		}
	}

	@Test
	void aLaterAuthTimeIsAcceptedAndDoesNotReplaceTheOriginal() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			OidcClient client = builder(server).clock(clock).clockSkew(Duration.ZERO).build();
			Login login = login(server, client, clock);
			clock.advance(Duration.ofSeconds(60));
			OidcSessionReference current = login.reference();
			// The second value is earlier than the first one but not earlier than the login, which alone counts.
			for (long later : new long[]{60, 30, 0}) {
				Instant authenticatedAt = NOW.plusSeconds(later);
				respond(server, response(sign(claimsAuthenticatedAt(server, authenticatedAt), false), null, "Bearer"));
				OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class,
						client.refreshResult(login.refresh(), current)).getRefresh();
				assertEquals(Optional.of(JsonNumber.fromValue(authenticatedAt.getEpochSecond())),
						refreshed.getIdToken().orElseThrow().getClaims().getClaim("auth_time"));
				current = refreshed.getSessionReference();
				assertSame(login.reference(), current);
				OidcLogoutHint hint = client.logoutHintFrom(refreshed).orElseThrow();
				assertInstanceOf(OidcLogoutHintParseResult.Parsed.class, OidcLogoutHint.fromSerializedFormResult(hint.toSerializedForm()));
			}
			for (Map.Entry<Long, OidcValidationException.Reason> refused : Map.of(
					-1L, OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,
					61L, OidcValidationException.Reason.AUTHENTICATION_TOO_OLD).entrySet()) {
				respond(server, response(sign(claimsAuthenticatedAt(server, NOW.plusSeconds(refused.getKey())), false), null, "Bearer"));
				assertEquals(refused.getValue(), assertInstanceOf(OidcRefreshResult.Rejected.class,
						client.refreshResult(login.refresh(), login.reference())).getReason());
			}
		}
	}

	@Test
	void anAuthTimeThatAppearsOnlyInARefreshIsRefused() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).build();
			Login original = login(server, client, CLOCK);
			OidcSessionReference withoutTime = withoutAuthTime(original.reference());
			for (long time : new long[]{-60, 0}) {
				respond(server, response(sign(claimsAuthenticatedAt(server, NOW.plusSeconds(time)), false), null, "Bearer"));
				assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH, assertInstanceOf(OidcRefreshResult.Rejected.class,
						client.refreshResult(original.refresh(), withoutTime)).getReason());
			}
			Map<String, String> omitted = claims(server);
			omitted.remove("auth_time");
			respond(server, response(sign(omitted, false), null, "Bearer"));
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(original.refresh(), withoutTime));
		}
	}

	private static @NonNull Map<@NonNull String, @NonNull String> claimsAuthenticatedAt(@NonNull TestHttpsServer server, @NonNull Instant time) {
		Map<String, String> claims = claims(server);
		claims.put("auth_time", Long.toString(time.getEpochSecond()));
		return claims;
	}

	private static @NonNull OidcSessionReference withoutAuthTime(@NonNull OidcSessionReference original) throws Exception {
		JsonObject envelope = (JsonObject) com.revetsec.internal.json.JsonCodec.parse(original.toSerializedForm().getBytes(StandardCharsets.UTF_8),
				com.revetsec.internal.json.JsonLimits.protocolDocument(64 * 1024));
		Map<String, JsonValue> claims = new LinkedHashMap<>(((JsonObject) Objects.requireNonNull(envelope.getMembers().get("claims"))).getMembers());
		claims.remove("auth_time");
		Map<String, JsonValue> storage = new LinkedHashMap<>(envelope.getMembers());
		storage.put("claims", JsonObject.fromMembers(claims));
		return assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class,
				OidcSessionReference.fromSerializedFormResult(JsonObject.fromMembers(storage).toJson())).getReference();
	}

	@Test
	void strictRegistrationKeepsOriginalSessionSelectorWhenRefreshOmitsIt() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = builder(server).requireBackChannelLogoutSessionId(true).build();
			Login login = login(server, client, CLOCK);
			var refreshedClaims = claims(server);
			refreshedClaims.remove("sid");
			respond(server, response(sign(refreshedClaims, false), null, "Bearer"));
			var refresh = assertInstanceOf(OidcRefreshResult.Succeeded.class,
					client.refreshResult(login.refresh(), login.reference())).getRefresh();
			assertTrue(refresh.getIdToken().orElseThrow().getClaims().getClaim("sid").isEmpty());
			assertEquals(Optional.of(SID), refresh.getSessionReference().getSessionId());
		}
	}

	@Test
	void refreshCannotIntroduceASelectorIntoASessionCreatedWithoutOne() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = builder(server).build();
			var login = login(server, client, CLOCK, claims -> claims.remove("sid"));
			respond(server, response(sign(claims(server), false), null, "Bearer"));
			assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,
					assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(), login.reference())).getReason());
		}
	}

	@Test
	void audiencesCompareAsExactRecipientSetsAndOptionalNonceMatchesOriginalDigest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).trustedAudiences(Set.of("trusted")).build(); Login login = login(server, client, CLOCK, c -> c.put("aud", "[\"client\",\"trusted\"]"));
			Map<String,String> claims = claims(server); claims.put("aud", "[\"trusted\",\"client\"]"); claims.put("nonce",JsonText.string(login.nonce())); respond(server,response(sign(claims,false),null,"Bearer"));
			assertTrue(assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(),login.reference())).getRefresh().getIdToken().isPresent());
		}
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client=builder(server).build(); Login login=login(server,client,CLOCK); Map<String,String> claims=claims(server); claims.put("aud","[\"client\"]"); respond(server,response(sign(claims,false),null,"Bearer"));
			assertTrue(assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(),login.reference())).getRefresh().getIdToken().isPresent());
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> signedRefreshFailuresExposeNoTokensAndNeverCallSuccessHook() {
		record Case(@NonNull String name, OidcValidationException.@NonNull Reason reason, @NonNull Consumer<@NonNull Map<@NonNull String,@NonNull String>> change) { }
		return Stream.of(
			new Case("bad signature", OidcValidationException.Reason.ID_TOKEN_SIGNATURE_INVALID,c->{}),
			new Case("issuer", OidcValidationException.Reason.ISSUER_MISMATCH,c->c.put("iss","\"https://attacker.example\"")),
			new Case("subject", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("sub","\"other\"")),
			new Case("audience", OidcValidationException.Reason.AUDIENCE_MISMATCH,c->c.put("aud","\"other\"")),
			new Case("extra trusted audience", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("aud","[\"client\",\"trusted\"]")),
			new Case("sid changed", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("sid",JsonText.string("other"))),
			new Case("malformed sid", OidcValidationException.Reason.ID_TOKEN_MALFORMED,c->c.put("sid",JsonText.string("séance"))),
			new Case("azp added", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("azp","\"client\"")),
			new Case("auth time changed", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("auth_time",Long.toString(NOW.minusSeconds(1).getEpochSecond()))),
			new Case("nonce changed", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("nonce","\"other\"")),
			new Case("nonce wrong type", OidcValidationException.Reason.ID_TOKEN_MALFORMED,c->c.put("nonce","null")),
			new Case("iat older original", OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,c->c.put("iat",Long.toString(NOW.minusSeconds(1).getEpochSecond()))),
			new Case("iat future", OidcValidationException.Reason.ISSUED_IN_FUTURE,c->c.put("iat",Long.toString(NOW.plusSeconds(1).getEpochSecond()))),
			new Case("iat absent", OidcValidationException.Reason.MISSING_CLAIM,c->c.remove("iat")),
			new Case("expired", OidcValidationException.Reason.EXPIRED,c->c.put("exp",Long.toString(NOW.getEpochSecond()))),
			new Case("exp absent", OidcValidationException.Reason.MISSING_CLAIM,c->c.remove("exp")),
			new Case("not yet", OidcValidationException.Reason.NOT_YET_VALID,c->c.put("nbf",Long.toString(NOW.plusSeconds(1).getEpochSecond()))),
			new Case("acr", OidcValidationException.Reason.INSUFFICIENT_ACR,c->c.put("acr","\"urn:weak\"")),
			new Case("access hash", OidcValidationException.Reason.ACCESS_TOKEN_HASH_MISMATCH,c->c.put("at_hash","\"wrong\"")),
			new Case("code hash", OidcValidationException.Reason.CODE_HASH_MISMATCH,c->c.put("c_hash","\"cannot-verify\"")),
			new Case("bad auth time", OidcValidationException.Reason.ID_TOKEN_MALFORMED,c->c.put("auth_time","\"date\"")),
			new Case("bad subject", OidcValidationException.Reason.INVALID_SUBJECT,c->c.put("sub","\"\"")))
		.map(test->DynamicTest.dynamicTest(test.name(),()->{
			try(TestHttpsServer server=TestHttpsServer.start()) {
				AtomicReference<OidcValidationException> observed=new AtomicReference<>(); AtomicInteger successes=new AtomicInteger();
				OidcClient client=builder(server).clockSkew(Duration.ZERO).trustedAudiences(Set.of("trusted")).observer(new OidcObserver(){
					@Override public void didRejectRefresh(@NonNull OidcValidationException failure){ observed.set(failure); throw new IllegalStateException(ACCESS); }
					@Override public void didRefreshTokens(@NonNull Boolean id,@NonNull Boolean refresh){successes.incrementAndGet();}
				}).build(); Login login=login(server,client,CLOCK); Map<String,String> claims=claims(server);test.change().accept(claims); String compact=sign(claims,test.name().equals("bad signature")); respond(server,response(compact,NEW_REFRESH,"Bearer"));
				OidcRefreshResult.Rejected failure=assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),login.reference())); assertEquals(test.reason(),failure.getReason()); assertEquals(failure.getReason(),java.util.Objects.requireNonNull(observed.get()).getReason()); assertEquals(0,successes.get()); assertSafe(failure,compact); assertEquals(NEW_REFRESH,failure.getRefreshTokenToRevoke().orElseThrow().getValue()); assertEquals(2,server.getHitCount("/token"));
			}
		}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> malformedPresentIdTokenNeverMasqueradesAsOmission() {
		return Stream.of("null","1","{}","[]","\"\"","\"malformed\"").map(value->DynamicTest.dynamicTest(value,()->{
			try(TestHttpsServer server=TestHttpsServer.start()){
				OidcClient client=builder(server).build();Login login=login(server,client,CLOCK);respond(server,"{\"access_token\":"+JsonText.string(ACCESS)+",\"token_type\":\"Bearer\",\"id_token\":"+value+"}");
				OidcRefreshResult.Rejected failure=assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),login.reference()));assertEquals(OidcValidationException.Reason.ID_TOKEN_MALFORMED,failure.getReason());assertSafe(failure,value);
				assertSame(login.refresh(),failure.getRefreshTokenToRevoke().orElseThrow());
			}
		}));
	}

	@Test
	void azpAndOriginalAuthTimePresenceCannotBeInventedAndTrustedAzpDriftStillRejects() throws Exception {
		try(TestHttpsServer server=TestHttpsServer.start()){
			OidcClient client=builder(server).trustedAuthorizedParties(Set.of("trusted-party")).build();Login login=login(server,client,CLOCK,c->c.put("azp","\"client\""));
			for(String value:List.of("absent","trusted-party")){
				Map<String,String> claims=claims(server);if(!value.equals("absent"))claims.put("azp",JsonText.string(value));respond(server,response(sign(claims,false),null,"Bearer"));
				assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),login.reference())).getReason());
			}
			OidcSessionReference withoutTime=withoutAuthTime(login.reference());
			Map<String,String> claims=claims(server);claims.put("azp","\"client\"");respond(server,response(sign(claims,false),null,"Bearer"));
			assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),withoutTime)).getReason());
		}
	}

	@Test
	void wrongIssuerOrClientReferenceRejectsBeforeDiscoveryOrTokenPost() throws Exception {
		try(TestHttpsServer server=TestHttpsServer.start()){
			Login login=login(server,builder(server).build(),CLOCK);
			for(OidcClient client:List.of(lazy(server).clientId("other").trustedAudiences(Set.of("client")).build(),OidcClient.withIssuer(server.uri("/other").toString()).clientId("client").redirectUri(CALLBACK).httpClient(TestTls.httpClient()).clock(CLOCK).build())) {
				OidcRefreshResult.Rejected failure=assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),login.reference()));
				assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH,failure.getReason());assertTrue(failure.getRefreshTokenToRevoke().isEmpty());
			}
			assertEquals(1,server.getRequests().size());
		}
	}

	@Test
	void refreshRetainsOidcDiscoveryOrderAndChecksDeadlineBeforeCredentialPost() throws Exception {
		try(TestHttpsServer server=TestHttpsServer.start()){
			Login login=login(server,builder(server).build(),CLOCK);discovery(server);respond(server,response(sign(claims(server),false),null,"Bearer"));
			OidcClient client=lazy(server).build();assertTrue(assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(login.refresh(),login.reference())).getRefresh().getIdToken().isPresent());
			assertEquals(List.of("/token","/.well-known/openid-configuration","/token"),server.getRequests().stream().map(TestHttpsServer.RecordedRequest::getPath).toList());
			OidcClient exhausted=lazy(server).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(new OidcObserver(){
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint,@NonNull URI uri,@NonNull Integer status,@NonNull Duration elapsed){if(endpoint==OAuthEndpoint.METADATA)pause();}
			}).build();assertEquals(OAuthException.Reason.NETWORK_FAILURE,assertThrows(OAuthException.class,()->exhausted.refreshResult(login.refresh(),login.reference())).getReason());assertEquals(2,server.getHitCount("/token"));
		}
	}

	@Test
	void tokenAndJwksShareDeadlineAndClockIsReadAfterKeyLookup() throws Exception {
		try(TestHttpsServer server=TestHttpsServer.start()){
			Login login=login(server,builder(server).build(),CLOCK);respond(server,response(sign(claims(server),false),null,"Bearer"));
			// The key set loaded before the refresh lacks the token's key, so verification wants to refresh it.
			server.script("/jwks",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(TestJwk.withFixture(TestJwk.Fixture.IDP_SIGNING_RSA_3072).kid("other").alg("RS256").toKeySetJson())));
			OidcClient client=builder(server).jwksSource(null).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(new OidcObserver(){
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint,@NonNull URI uri,@NonNull Integer status,@NonNull Duration elapsed){if(endpoint==OAuthEndpoint.TOKEN)pause();}
			}).build();assertEquals(OidcRefreshResult.UnverifiedReason.SIGNING_KEY_UNAVAILABLE,assertInstanceOf(OidcRefreshResult.Unverified.class,client.refreshResult(login.refresh(),login.reference())).getReason());assertEquals(1,server.getHitCount("/jwks"));
			TestClock clock=TestClock.fromInstant(NOW);server.script("/jwks",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			OidcClient slow=builder(server).clock(clock).jwksSource(null).clockSkew(Duration.ZERO).observer(new OidcObserver(){
				@Override public void didFetchJwks(@NonNull URI uri,@NonNull Integer usable,@NonNull Integer skipped,@NonNull Duration ttl,@NonNull Duration elapsed){clock.advance(Duration.ofSeconds(2));}
			}).build();Map<String,String> claims=claims(server);claims.put("exp",Long.toString(NOW.plusSeconds(1).getEpochSecond()));respond(server,response(sign(claims,false),null,"Bearer"));
			assertEquals(OidcValidationException.Reason.EXPIRED,assertInstanceOf(OidcRefreshResult.Rejected.class, slow.refreshResult(login.refresh(),login.reference())).getReason());assertEquals(2,server.getHitCount("/jwks"));
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> refreshDoesNotFollowRedirectsOrRetryHttpErrorsAndRejectsOtherTokenTypes() {
		return Stream.of("redirect","503","DPoP").map(name->DynamicTest.dynamicTest(name,()->{
			try(TestHttpsServer server=TestHttpsServer.start()){
				OidcClient client=builder(server).build();Login login=login(server,client,CLOCK);
				if(name.equals("redirect")){server.script("/token",TestHttpsServer.Script.fromRedirect(302,server.uri("/attack").toString()));assertEquals(OAuthException.Reason.REDIRECT_NOT_FOLLOWED,assertThrows(OAuthException.class,()->client.refreshResult(login.refresh(),login.reference())).getReason());assertEquals(0,server.getHitCount("/attack"));}
				else if(name.equals("503")){server.script("/token",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(503,"{\"error\":\"temporarily_unavailable\",\"error_description\":"+JsonText.string(ACCESS)+"}")));OAuthErrorResponseException failure=assertThrows(OAuthErrorResponseException.class,()->client.refreshResult(login.refresh(),login.reference()));assertEquals(503,failure.getStatus());assertRedacted(failure.toString());}
				else {respond(server,response(null,null,"DPoP"));assertEquals(OidcValidationException.Reason.TOKEN_TYPE_UNSUPPORTED,assertInstanceOf(OidcRefreshResult.Rejected.class, client.refreshResult(login.refresh(),login.reference())).getReason());}
				assertEquals(2,server.getHitCount("/token"));
			}
		}));
	}

	record Login(@NonNull OidcSessionReference reference,@NonNull RefreshToken refresh,@NonNull String nonce){}
	static @NonNull Login login(@NonNull TestHttpsServer server,@NonNull OidcClient client,@NonNull Clock clock)throws Exception{return login(server,client,clock,c->{});}
	static @NonNull Login login(@NonNull TestHttpsServer server,@NonNull OidcClient client,@NonNull Clock clock,@NonNull Consumer<@NonNull Map<@NonNull String,@NonNull String>> change)throws Exception{
		AuthorizationRedirect redirect=client.beginAuthentication(OidcAuthenticationOptions.builder().maxAge(Duration.ZERO).build());QueryParameters query=QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());String nonce=query.getValues("nonce").get(0);Map<String,String> claims=claims(server);claims.put("nonce",JsonText.string(nonce));claims.put("email",JsonText.string(SECRET));change.accept(claims);respond(server,response(sign(claims,false),OLD_REFRESH,"Bearer"));StateSealer sealer=StateSealer.withActiveKey(TestSealers.fixedKey("refresh")).clock(clock).build();
		OidcAuthentication authentication=assertInstanceOf(OidcAuthenticationResult.Succeeded.class, client.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state="+query.getValues("state").get(0)+"&code=TEST-ONLY-code")).getResponse(),PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer,"refresh-pending"),sealer,"refresh-pending"),CALLBACK)).getAuthentication();
		return new Login(authentication.getSessionReference(),authentication.getTokens().getRefreshToken().orElseThrow(),nonce);
	}
	private static @NonNull OidcProviderMetadata metadata(@NonNull TestHttpsServer server){return OidcProviderMetadata.withIssuer(server.getBaseUri().toString()).authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks")).build();}
	static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server){return OidcClient.withProviderMetadata(metadata(server)).clientId("client").redirectUri(CALLBACK).clock(CLOCK).requiredAcrValues(Set.of("urn:mfa")).jwksSource(keys()).httpClient(TestTls.httpClient());}
	private static OidcClient.@NonNull Builder lazy(@NonNull TestHttpsServer server){return OidcClient.withIssuer(server.getBaseUri().toString()).clientId("client").redirectUri(CALLBACK).clock(CLOCK).requiredAcrValues(Set.of("urn:mfa")).jwksSource(keys()).httpClient(TestTls.httpClient());}
	private static @NonNull String keyJson(){return TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson();}
	private static @NonNull StaticJwksSource keys(){return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(keyJson())).getJwks());}
	private static @NonNull Map<@NonNull String,@NonNull String> claims(@NonNull TestHttpsServer server){Map<String,String> claims=new LinkedHashMap<>();claims.put("iss",JsonText.string(server.getBaseUri().toString()));claims.put("sub",JsonText.string(SUBJECT));claims.put("aud","\"client\"");claims.put("iat",Long.toString(NOW.getEpochSecond()));claims.put("exp",Long.toString(NOW.plusSeconds(300).getEpochSecond()));claims.put("auth_time",Long.toString(NOW.getEpochSecond()));claims.put("acr","\"urn:mfa\"");claims.put("sid",JsonText.string(SID));return claims;}
	private static @NonNull String sign(@NonNull Map<@NonNull String,@NonNull String> claims,boolean forged){return TestJws.withAlgorithm(Algorithm.RS256).kid("key").payload(JsonText.object(new ArrayList<>(claims.entrySet()))).sign(forged?Fixture.NEGATIVE_ATTACKER_RSA_2048.getPrivateKey():Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());}
	private static @NonNull String response(@Nullable String id,@Nullable String refresh,@NonNull String type){return "{\"access_token\":"+JsonText.string(ACCESS)+",\"token_type\":"+JsonText.string(type)+(id==null?"":",\"id_token\":"+JsonText.string(id))+(refresh==null?"":",\"refresh_token\":"+JsonText.string(refresh))+"}";}
	private static void respond(@NonNull TestHttpsServer server,@NonNull String body){server.script("/token",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,body)));}
	private static void discovery(@NonNull TestHttpsServer server){server.script("/.well-known/openid-configuration",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,"{\"issuer\":"+JsonText.string(server.getBaseUri().toString())+",\"authorization_endpoint\":"+JsonText.string(server.uri("/authorize").toString())+",\"token_endpoint\":"+JsonText.string(server.uri("/token").toString())+",\"jwks_uri\":"+JsonText.string(server.uri("/jwks").toString())+",\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"RS256\"],\"response_types_supported\":[\"code\"]}")));}
	private static void pause(){try{new CountDownLatch(1).await(2,TimeUnit.SECONDS);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}}
	private static void assertRedacted(@NonNull String text){for(String secret:List.of(ACCESS,OLD_REFRESH,NEW_REFRESH,SUBJECT,SID,SECRET))assertFalse(text.contains(secret),"Disclosed test-only sentinel");}
	private static void assertSafe(@NonNull Object failure,@NonNull String compact)throws Exception{
		if (failure instanceof Throwable throwable) { assertNull(throwable.getCause());throwable.addSuppressed(new IllegalStateException(ACCESS));assertEquals(0,throwable.getSuppressed().length); }assertRedacted(failure.toString());if(compact.length()>10)assertFalse(failure.toString().contains(compact));
		for(Class<?> type=failure.getClass();type!=RuntimeException.class&&type!=Object.class;type=type.getSuperclass())for(var field:type.getDeclaredFields()){
			if(java.lang.reflect.Modifier.isStatic(field.getModifiers()))continue;if(field.getName().equals("refreshTokenToRevoke"))continue;field.setAccessible(true);Object value=field.get(failure);assertFalse(value instanceof OidcRefresh||value instanceof IdToken||value instanceof Jwt||value instanceof AccessToken||value instanceof RefreshToken);if(value instanceof String text)assertRedacted(text);
		}
	}
}
