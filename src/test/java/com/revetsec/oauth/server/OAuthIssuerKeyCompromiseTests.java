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
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Withdrawal of a signing key that someone else may hold, in one process; no distribution or durable-history proof. */
final class OAuthIssuerKeyCompromiseTests {
 private static final @NonNull Instant NOW=Instant.parse("2026-10-05T12:00:00Z");
 private static final @NonNull Duration PUBLICATION_WAIT=Duration.ofSeconds(60);
 private static final TestJwk.@NonNull Fixture A=TestJwk.Fixture.IDP_SIGNING_RSA_2048;
 private static final TestJwk.@NonNull Fixture B=TestJwk.Fixture.IDP_SIGNING_RSA_3072;
 private static final TestJwk.@NonNull Fixture C=TestJwk.Fixture.NEGATIVE_ATTACKER_RSA_2048;
 private static final @NonNull String ISSUER="https://issuer.example/tenant",RESOURCE="https://resource.example/mcp",REDIRECT="https://client.example/cb";
 private static final @NonNull String BROWSER="A".repeat(43),VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

 private static OAuthIssuerKeySnapshot.@NonNull Builder active(@NonNull String id,TestJwk.@NonNull Fixture key,@NonNull String generation,@NonNull Instant publishedAt) {
  return OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair(id,key.getPrivateKey(),key.getPublicKey())).generation(generation).publishedAt(publishedAt);
 }
 /** Key a signs and key b is published as its standby; a has a 30-day promise. */
 private static @NonNull OAuthIssuerKeySnapshot withStandby() {
  return active("a",A,"g1",NOW.minusSeconds(120)).verificationKeys(Map.of("b",B.getPublicKey())).retirementNotBefore(Map.of("a",NOW.plus(Duration.ofDays(30)))).build();
 }
 private static @NonNull OAuthIssuerKeySnapshot withdrawn() { return active("b",B,"g2",NOW).compromisedKeyIds(Set.of("a")).build(); }
 private static @NonNull Deadline deadline() { return Deadline.fromNow(Duration.ofSeconds(10)); }
 private static @NonNull DynamicTest test(@NonNull String name,@NonNull Executable call) { return DynamicTest.dynamicTest(name,call); }
 private static void unavailable(@NonNull Executable call) {
  assertEquals(OAuthServerAdmissionFailure.Reason.INFRASTRUCTURE,assertThrows(OAuthServerAdmissionFailure.class,call).reason());
 }
 private static void await(@NonNull CountDownLatch latch) {
  try { assertTrue(latch.await(5,TimeUnit.SECONDS)); }
  catch(InterruptedException interrupted) { Thread.currentThread().interrupt();throw new AssertionError(interrupted); }
 }
 private static @NonNull JsonObject json(byte @NonNull [] bytes) {
  try { return (JsonObject)JsonCodec.parse(bytes,JsonLimits.protocolDocument(131072)); } catch(JsonParseException failure) { throw new AssertionError(failure); }
 }
 private static @NonNull String text(@NonNull JsonObject object,@NonNull String name) { return ((JsonString)object.find(name).orElseThrow()).getValue(); }
 private static @NonNull String keyId(@NonNull String token) { return text(json(Base64.getUrlDecoder().decode(token.substring(0,token.indexOf('.')))),"kid"); }

 /** One of the lifecycle's two separate key histories, driven directly. */
 private static final class Lifecycle {
  private final @NonNull TestClock clock=TestClock.fromInstant(NOW);
  private final @NonNull AtomicReference<@NonNull OAuthIssuerKeySnapshot> current;
  private final @NonNull OAuthIssuerKeyLifecycle keys;
  private final boolean admitted;
  private Lifecycle(boolean admitted,@NonNull OAuthIssuerKeySnapshot first) {
   this.admitted=admitted;this.current=new AtomicReference<>(first);
   this.keys=new OAuthIssuerKeyLifecycle(budget->requireNonNull(this.current.get()),this.clock,PUBLICATION_WAIT,
    new OAuthGrantRetention(Duration.ofMinutes(5),Duration.ofSeconds(30),Duration.ofSeconds(10),PUBLICATION_WAIT));
  }
  private void read() { if(this.admitted) assertNotNull(this.keys.verificationKeys(deadline(),this.clock::instant));else assertNotNull(this.keys.snapshot(deadline())); }
  private void accept(@NonNull OAuthIssuerKeySnapshot next) { this.current.set(next);read(); }
  private void refuse(@NonNull OAuthIssuerKeySnapshot next) { this.current.set(next);unavailable(this::read); }
  private @NonNull String sign() {
   byte[] claims="{}".getBytes(StandardCharsets.UTF_8);Instant expiry=this.clock.instant().plusSeconds(300);
   return keyId(this.admitted ? this.keys.sign(claims,expiry,deadline(),this.clock::instant) : this.keys.sign(claims,expiry,deadline()));
  }
 }
 private static @NonNull Stream<@NonNull DynamicTest> inBothHistories(@NonNull String name,java.util.function.@NonNull Consumer<@NonNull Boolean> body) {
  return Stream.of(false,true).map(admitted->test(name+(admitted ? " (admitted)" : " (provisional)"),()->body.accept(admitted)));
 }

 @TestFactory @NonNull Stream<@NonNull DynamicTest> aPublishedStandbyTakesOverAtOnceDespiteBoundaryAndReservation() {
  return inBothHistories("standby",admitted->{
   var life=new Lifecycle(admitted,withStandby());assertEquals("a",life.sign());
   // Without the declaration the same change is still refused, whatever the boundary.
   life.refuse(active("b",B,"g2",NOW).build());
   life.accept(withdrawn());assertEquals("b",life.sign());
  });
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> aKeyWithoutBoundaryCanBeWithdrawnAndItsReplacementWaitsForPublication() {
  return inBothHistories("no standby",admitted->{
   var life=new Lifecycle(admitted,active("a",A,"g1",NOW.minusSeconds(120)).build());assertEquals("a",life.sign());
   life.accept(withdrawn());unavailable(life::sign);
   life.clock.set(NOW.plus(PUBLICATION_WAIT).minusNanos(1));life.read();unavailable(life::sign);
   life.clock.set(NOW.plus(PUBLICATION_WAIT));assertEquals("b",life.sign());
  });
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> wrongDeclarationsAreRefusedAndTheLastGoodSetKeepsWorking() {
  var initial=withStandby();Map<String,OAuthIssuerKeySnapshot> wrong=new LinkedHashMap<>();
  wrong.put("another identifier",active("b",B,"g2",NOW).compromisedKeyIds(Set.of("A")).build());
  wrong.put("another missing key",active("c",C,"g2",NOW).compromisedKeyIds(Set.of("a")).build());
  wrong.put("same key under a new active identifier",active("a2",A,"g2",NOW).verificationKeys(Map.of("b",B.getPublicKey())).compromisedKeyIds(Set.of("a")).build());
  wrong.put("same key under a new verification identifier",active("b",B,"g2",NOW).verificationKeys(Map.of("a2",A.getPublicKey())).compromisedKeyIds(Set.of("a")).build());
  wrong.put("changed material of a remaining key",active("b",C,"g2",NOW).compromisedKeyIds(Set.of("a")).build());
  wrong.put("same publication instant",active("b",B,"g2",initial.getPublishedAt()).compromisedKeyIds(Set.of("a")).build());
  wrong.put("same generation",active("b",B,"g1",NOW).compromisedKeyIds(Set.of("a")).build());
  wrong.put("future publication",active("b",B,"g2",NOW.plusNanos(1)).compromisedKeyIds(Set.of("a")).build());
  return wrong.entrySet().stream().flatMap(entry->inBothHistories(entry.getKey(),admitted->{
   var life=new Lifecycle(admitted,initial);life.read();life.refuse(entry.getValue());
   life.accept(initial);assertEquals("a",life.sign());life.accept(withdrawn());assertEquals("b",life.sign());
  }));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> remainingKeysKeepTheirPromises() {
  return inBothHistories("shortened boundary",admitted->{
   Instant day=NOW.plus(Duration.ofDays(1));
   var life=new Lifecycle(admitted,active("a",A,"g1",NOW.minusSeconds(120)).verificationKeys(Map.of("b",B.getPublicKey(),"c",C.getPublicKey())).retirementNotBefore(Map.of("c",day)).build());life.read();
   life.refuse(active("b",B,"g2",NOW).verificationKeys(Map.of("c",C.getPublicKey())).retirementNotBefore(Map.of("c",day.minusNanos(1))).compromisedKeyIds(Set.of("a")).build());
   life.accept(active("b",B,"g2",NOW).verificationKeys(Map.of("c",C.getPublicKey())).retirementNotBefore(Map.of("c",day)).compromisedKeyIds(Set.of("a")).build());
  });
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> aRepeatedDeclarationIsAcceptedAndHelpsAnIssuerThatMissedTheFirst() {
  return inBothHistories("repeated",admitted->{
   var listed=active("b",B,"g3",NOW.plusSeconds(1)).compromisedKeyIds(Set.of("a")).build();
   var omitted=active("b",B,"g3",NOW.plusSeconds(1)).build();
   var informed=new Lifecycle(admitted,withStandby());informed.read();informed.accept(withdrawn());informed.clock.advance(Duration.ofSeconds(1));informed.accept(listed);
   // A second history that never read g2 learns of the withdrawal from g3 only if g3 repeats it.
   var late=new Lifecycle(admitted,withStandby());late.read();late.clock.advance(Duration.ofSeconds(1));late.refuse(omitted);late.accept(listed);assertEquals("b",late.sign());
  });
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> aWithdrawnIdentifierCannotReturnWithOldOrNewMaterial() {
  return Stream.of(A,C).flatMap(material->inBothHistories(material.name(),admitted->{
   var life=new Lifecycle(admitted,withStandby());life.read();life.accept(withdrawn());life.clock.advance(Duration.ofSeconds(1));
   life.refuse(active("b",B,"g3",NOW.plusSeconds(1)).verificationKeys(Map.of("a",material.getPublicKey())).build());
   life.refuse(active("a",material,"g3",NOW.plusSeconds(1)).verificationKeys(Map.of("b",B.getPublicKey())).build());
   life.accept(withdrawn());
  }));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> oneGenerationCannotChangeItsCompromisedIdentifiers() {
  List<Set<String>> sets=List.of(Set.of(),Set.of("x"),Set.of("y"),Set.of("x","y"));
  return sets.stream().flatMap(first->sets.stream().flatMap(second->inBothHistories(first+" then "+second,admitted->{
   var before=active("a",A,"g1",NOW.minusSeconds(120)).compromisedKeyIds(first).build();var after=active("a",A,"g1",NOW.minusSeconds(120)).compromisedKeyIds(second).build();
   var life=new Lifecycle(admitted,before);life.read();if(first.equals(second)) life.accept(after);else life.refuse(after);
  })));
 }
 /** A provider response that began before the withdrawal finishes after it. */
 @TestFactory @NonNull Stream<@NonNull DynamicTest> aDelayedOldResponseCannotRestoreTheKey() {
  return Stream.of(false,true).flatMap(stale->inBothHistories(stale ? "provider stays stale" : "provider catches up",admitted->{
   CountDownLatch fetched=new CountDownLatch(1),release=new CountDownLatch(1);AtomicReference<Thread> delayed=new AtomicReference<>();AtomicInteger reads=new AtomicInteger();
   AtomicReference<OAuthIssuerKeySnapshot> current=new AtomicReference<>(withStandby());Clock clock=TestClock.fromInstant(NOW);
   var keys=new OAuthIssuerKeyLifecycle(budget->{
    if(!Thread.currentThread().equals(delayed.get())) return requireNonNull(current.get());
    if(reads.incrementAndGet()>1 && !stale) return requireNonNull(current.get());
    if(reads.get()==1) { fetched.countDown();await(release); }
    return withStandby();
   },clock,PUBLICATION_WAIT,new OAuthGrantRetention(Duration.ofMinutes(5),Duration.ofSeconds(30),Duration.ofSeconds(10),PUBLICATION_WAIT));
   Executable read=()->{if(admitted) assertNotNull(keys.verificationKeys(deadline(),clock::instant));else assertEquals(Set.of("b"),keys.snapshot(deadline()).getVerificationKeys().keySet());};
   ExecutorService executor=Executors.newSingleThreadExecutor();
   try {
    assertDoesNotThrow(()->{if(admitted) assertNotNull(keys.verificationKeys(deadline(),clock::instant));else assertNotNull(keys.snapshot(deadline()));});
    Future<?> late=executor.submit(()->{delayed.set(Thread.currentThread());if(stale) unavailable(read);else assertDoesNotThrow(read);});
    await(fetched);current.set(withdrawn());assertDoesNotThrow(read);release.countDown();
    assertDoesNotThrow(()->late.get(5,TimeUnit.SECONDS));assertEquals(2,reads.get());assertDoesNotThrow(read);
   } finally { release.countDown();executor.shutdownNow(); }
  }));
 }

 @Test void theBuilderSnapshotsResetsAndRedactsTheDeclaration() {
  Set<String> ids=new HashSet<>(Set.of("a","private-id"));var builder=active("b",B,"g",NOW).compromisedKeyIds(ids);ids.clear();var snapshot=builder.build();
  assertEquals(Set.of("a","private-id"),snapshot.getCompromisedKeyIds());assertThrows(UnsupportedOperationException.class,()->snapshot.getCompromisedKeyIds().clear());
  assertEquals("OAuthIssuerKeySnapshot{<redacted>}",snapshot.toString());assertEquals(Set.of("b"),snapshot.getVerificationKeys().keySet());
  assertTrue(builder.compromisedKeyIds(null).build().getCompromisedKeyIds().isEmpty());assertEquals(2,snapshot.getCompromisedKeyIds().size());
 }
 @SuppressWarnings("NullAway") // Intentional null element.
 @TestFactory @NonNull Stream<@NonNull DynamicTest> contradictoryAndOversizedDeclarationsDoNotBuild() {
  Set<String> hundred=new HashSet<>(),tooMany=new HashSet<>(),wide=new HashSet<>();for(int i=0;i<101;i++) { tooMany.add("k"+i);if(i<100) { hundred.add("k"+i);wide.add("€".repeat(253)+(100+i)); } }
  Map<String,PublicKey> retained=new LinkedHashMap<>();for(int i=0;i<99;i++) retained.put("€".repeat(253)+(300+i),A.getPublicKey());
  Map<String,Executable> invalid=new LinkedHashMap<>();
  invalid.put("active key",()->active("a",A,"g",NOW).compromisedKeyIds(Set.of("a")).build());
  invalid.put("verification key",()->active("b",B,"g",NOW).verificationKeys(Map.of("a",A.getPublicKey())).compromisedKeyIds(Set.of("a")).build());
  invalid.put("retirement boundary",()->active("b",B,"g",NOW).retirementNotBefore(Map.of("a",NOW)).compromisedKeyIds(Set.of("a")).build());
  invalid.put("101 identifiers",()->active("b",B,"g",NOW).compromisedKeyIds(tooMany));
  invalid.put("aggregate size",()->active("b",B,"g",NOW).verificationKeys(retained).compromisedKeyIds(wide).build());
  for(String id:List.of("","x".repeat(257),"bad\n","\uD800")) invalid.put("identifier "+invalid.size(),()->active("b",B,"g",NOW).compromisedKeyIds(Set.of(id)));
  assertEquals(100,active("b",B,"g",NOW).compromisedKeyIds(hundred).build().getCompromisedKeyIds().size());
  assertEquals(100,active("b",B,"g",NOW).compromisedKeyIds(wide).build().getCompromisedKeyIds().size());
  Set<String> nullElement=new HashSet<>();nullElement.add(null);assertThrows(NullPointerException.class,()->active("b",B,"g",NOW).compromisedKeyIds(nullElement));
  return invalid.entrySet().stream().map(entry->test(entry.getKey(),()->assertThrows(IllegalArgumentException.class,entry.getValue())));
 }

 private final @NonNull OAuthAtomicStoreFixture store=new OAuthAtomicStoreFixture(NOW);
 private final @NonNull TestClock clock=TestClock.fromInstant(NOW);
 private final @NonNull AtomicReference<@NonNull OAuthIssuerKeySnapshot> keys=new AtomicReference<>(withStandby());
 /** Runs once, when the provider is next asked after the given number of further reads. */
 private final @NonNull AtomicInteger readsBeforeWithdrawal=new AtomicInteger(-1);
 private final @NonNull OAuthAuthorizationServer server=server();
 OAuthIssuerKeyCompromiseTests() { }
 private @NonNull OAuthAuthorizationServer server() {
  var client=OAuthServerClientRegistration.withClientId("client").configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(Map.of(RESOURCE,Set.of("read"))).refreshTokenPermitted(true).build();
  var resource=OAuthServerClientRegistration.withClientId("resource").configurationVersion("r1").authorizationCodePermitted(false).introspectionResources(Set.of(RESOURCE))
   .authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id,secret,budget)->Arrays.equals(secret,"secret".getBytes(StandardCharsets.UTF_8)))).build();
  byte[] material=new byte[32];for(int i=0;i<material.length;i++) material[i]=(byte)i;
  return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER+"/authorize")).tokenEndpoint(URI.create(ISSUER+"/token")).jwksEndpoint(URI.create(ISSUER+"/jwks"))
   .revocationEndpoint(URI.create(ISSUER+"/revoke")).introspectionEndpoint(URI.create(ISSUER+"/introspect")).clientRepository((id,budget)->Optional.of(id.equals("resource") ? resource : client))
   .store(this.store).signingKeys(budget->{if(this.readsBeforeWithdrawal.getAndDecrement()==0) this.keys.set(withdrawn());return requireNonNull(this.keys.get());})
   .stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("k",Base64.getEncoder().encodeToString(material))).build()).resources(Map.of(RESOURCE,Set.of("read"))).clock(this.clock)
   .refreshTokensEnabled(true).grantPolicy((context,budget)->decision()).build();
 }
 private static @NonNull OAuthAuthorizationDecision decision() { return OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(Map.of(RESOURCE,Set.of("read"))).refreshTokenPermitted(true).build(); }
 private void advance(@NonNull Duration duration) { this.clock.advance(duration);this.store.authorityNow=this.clock.instant(); }
 private static byte @NonNull [] form(@NonNull Map<@NonNull String,@NonNull String> fields) { return query(fields).getBytes(StandardCharsets.UTF_8); }
 private static @NonNull String query(@NonNull Map<@NonNull String,@NonNull String> fields) {
  return String.join("&",fields.entrySet().stream().map(field->{try { return field.getKey()+"="+FormUrlEncoding.encode(field.getValue()); } catch(EncodingException failure) { throw new AssertionError(failure); }}).toList());
 }
 private void initialize() { assertEquals(OAuthStoreCommitStatus.COMMITTED,this.server.initializeFreshIssuer().getStatus());this.server.establishNewSubject("subject"); }
 private @NonNull String code() {
  var begun=assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,this.server.beginAuthorizationResult("GET",query(Map.of("client_id","client","response_type","code","redirect_uri",REDIRECT,
   "resource",RESOURCE,"code_challenge",CHALLENGE,"code_challenge_method","S256")),new byte[0],Map.of(),BROWSER));
  String location=assertInstanceOf(OAuthAuthorizationResult.Completed.class,this.server.completeAuthorizationResult(begun.getInteraction().getInteractionValue(),BROWSER,decision()))
   .getResponse().getLocationWithCredentials().orElseThrow().toString();
  String code=location.substring(location.indexOf("code=")+5);return code.contains("&") ? code.substring(0,code.indexOf('&')) : code;
 }
 private @NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers() { return Map.of("Content-Type",List.of("application/x-www-form-urlencoded")); }
 private @NonNull OAuthTokenResult redeem(@NonNull String code) {
  return this.server.tokenResult("POST",null,form(Map.of("grant_type","authorization_code","client_id","client","resource",RESOURCE,"code",code,"code_verifier",VERIFIER,"redirect_uri",REDIRECT)),headers());
 }
 private @NonNull OAuthTokenResult refresh(@NonNull String token) { return this.server.tokenResult("POST",null,form(Map.of("grant_type","refresh_token","client_id","client","resource",RESOURCE,"refresh_token",token)),headers()); }
 private static @NonNull JsonObject issued(@NonNull OAuthTokenResult result) { return json(assertInstanceOf(OAuthTokenResult.Succeeded.class,result).getResponse().toHttpBodyWithCredentials()); }
 private @NonNull OAuthIssuerAccessTokenResult validate(@NonNull String token) {
  BearerToken bearer=assertInstanceOf(BearerTokenResult.Present.class,BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer "+token))).getToken();
  return this.server.validateAccessTokenResult(bearer,RESOURCE);
 }
 private boolean active(@NonNull String token) {
  Map<String,List<String>> headers=new LinkedHashMap<>(headers());headers.put("Authorization",List.of("Basic "+Base64.getEncoder().encodeToString("resource:secret".getBytes(StandardCharsets.UTF_8))));
  JsonObject body=json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,this.server.introspectionResult("POST",null,form(Map.of("token",token)),headers)).getResponse().toHttpBodyWithCredentials());
  boolean active=((JsonBoolean)body.find("active").orElseThrow()).getValue();if(!active) assertEquals(Set.of("active"),body.getMembers().keySet());return active;
 }
 private @NonNull String published() { return new String(this.server.jwksResponse("GET").toHttpBodyWithCredentials(),StandardCharsets.UTF_8); }
 private void assertWithdrawn(@NonNull String oldToken) {
  assertEquals(OAuthServerException.Reason.TOKEN_REVOKED,assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,validate(oldToken)).getReason());assertFalse(active(oldToken));
  String modulus=OAuthIssuerPublicKeys.material(OAuthIssuerPublicKeys.snapshot(A.getPublicKey())).split("\\.",-1)[0];
  assertFalse(published().contains("\"kid\":\"a\""));assertFalse(published().contains(modulus));assertTrue(published().contains("\"kid\":\"b\""));
 }
 private void assertUsable(@NonNull JsonObject response) {
  String token=text(response,"access_token");assertEquals("b",keyId(token));assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,validate(token));assertTrue(active(token));
 }

 @Test void theIssuerRefusesOldTokensPublishesTheNewSetAndKeepsIssuingWithTheStandby() {
  initialize();JsonObject first=issued(redeem(code()));String old=text(first,"access_token");
  assertEquals("a",keyId(old));assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,validate(old));assertTrue(active(old));assertTrue(published().contains("\"kid\":\"a\""));
  this.keys.set(withdrawn());
  assertWithdrawn(old);
  // The grant does not depend on the signing key: its refresh token and new sign-ins keep working.
  assertUsable(issued(refresh(text(first,"refresh_token"))));assertUsable(issued(redeem(code())));
 }
 @Test void withoutAStandbyIssuingPausesForThePublicationWaitOnly() {
  this.keys.set(active("a",A,"g1",NOW.minusSeconds(120)).build());initialize();JsonObject first=issued(redeem(code()));String old=text(first,"access_token"),refresh=text(first,"refresh_token"),code=code();
  this.keys.set(withdrawn());assertWithdrawn(old);
  for(Duration step:List.of(Duration.ZERO,PUBLICATION_WAIT.minusNanos(1))) {
   advance(step);assertThrows(OAuthServerException.class,()->redeem(code));assertThrows(OAuthServerException.class,()->refresh(refresh));
  }
  advance(Duration.ofNanos(1));assertUsable(issued(redeem(code)));assertUsable(issued(refresh(refresh)));
 }
 /** The key is withdrawn after it was selected for a token and before the response is prepared. */
 @TestFactory @NonNull Stream<@NonNull DynamicTest> aSigningInProgressReleasesNothingAndSpendsNothing() {
  return Stream.of("code","refresh").map(grant->test(grant,()->{
   var f=new OAuthIssuerKeyCompromiseTests();f.initialize();String credential=grant.equals("code") ? f.code() : text(issued(f.redeem(f.code())),"refresh_token");
   var rows=Map.copyOf(f.store.rows);f.readsBeforeWithdrawal.set(1);
   assertEquals(OAuthServerException.Reason.SIGNING_FAILED,assertThrows(OAuthServerException.class,()->f.exchange(grant,credential)).getReason());
   assertEquals(Set.of("a"),requireNonNull(f.keys.get()).getCompromisedKeyIds());assertEquals(rows,f.store.rows);
   f.assertUsable(issued(f.exchange(grant,credential)));
  }));
 }
 private @NonNull OAuthTokenResult exchange(@NonNull String grant,@NonNull String credential) { return grant.equals("code") ? redeem(credential) : refresh(credential); }
 @Test void aWrongDeclarationStopsTheIssuerUntilACorrectGenerationArrives() {
  initialize();String old=text(issued(redeem(code())),"access_token");assertTrue(active(old));String code=code();
  this.keys.set(active("b",B,"g2",NOW).compromisedKeyIds(Set.of("A")).build());
  assertEquals(OAuthServerException.Reason.SERVICE_UNAVAILABLE,assertThrows(OAuthServerException.class,()->redeem(code)).getReason());
  // The refused set no longer holds the stolen key, so its tokens are not recognized either.
  assertFalse(active(old));
  advance(Duration.ofSeconds(1));this.keys.set(active("b",B,"g3",NOW.plusSeconds(1)).compromisedKeyIds(Set.of("a")).build());
  assertWithdrawn(old);assertUsable(issued(redeem(code)));
 }
}
