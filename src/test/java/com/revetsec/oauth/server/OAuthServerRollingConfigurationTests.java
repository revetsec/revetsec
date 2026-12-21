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
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonNumber;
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
import java.time.ZoneOffset;
import java.time.ZoneId;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Rebuilt engines share one atomic fixture: configuration contracts, not durable deployment qualification. */
final class OAuthServerRollingConfigurationTests {
 private static final @NonNull String ISSUER="https://issuer.example/tenant",RESOURCE="https://resource.example/mcp",REDIRECT="https://client.example/cb?raw=%2f";
 private static final @NonNull String BROWSER="A".repeat(43),VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
 private static final @NonNull Instant NOW=Instant.parse("2026-11-01T12:00:00Z");
 private static final @NonNull Duration SKEW=Duration.ofSeconds(30),DEADLINE=Duration.ofSeconds(10),CACHE=Duration.ofSeconds(60),ACCESS=Duration.ofMinutes(5);
 private static final @NonNull Set<@NonNull String> SCOPES=Set.of("read","write");
 private record Profile(@NonNull Duration skew,@NonNull Duration deadline,@NonNull Duration cache,@NonNull Duration access) {}
 private record Tokens(@NonNull String access,@NonNull String refresh,@NonNull String grant) {}
 private static @NonNull Profile baseline(){return new Profile(SKEW,DEADLINE,CACHE,ACCESS);}
 private static OAuthServerClientRegistration.@NonNull Builder registration(){return OAuthServerClientRegistration.withClientId("client").configurationVersion("v1")
  .redirectUris(List.of(URI.create(REDIRECT),URI.create("https://client.example/other"))).allowedScopesByResource(Map.of(RESOURCE,SCOPES)).refreshTokenPermitted(true);}
 private static @NonNull OAuthServerClientRegistration client(@NonNull String edit){
  var b=registration();return (switch(edit){
   case "version"->b.configurationVersion("v2");
   case "redirect-add"->b.redirectUris(List.of(URI.create("https://client.example/new"),URI.create(REDIRECT),URI.create("https://client.example/other")));
   case "redirect-remove-unused"->b.redirectUris(List.of(URI.create(REDIRECT)));
   case "resource-add"->b.allowedScopesByResource(Map.of(RESOURCE,SCOPES,"https://second.example/mcp",Set.of("read")));
   case "resource-remove"->b.allowedScopesByResource(Map.of("https://second.example/mcp",SCOPES));
   case "redirect"->b.redirectUris(List.of(URI.create(REDIRECT.replace("%2f","%2F")),URI.create("https://client.example/other")));
   case "scope-add"->b.allowedScopesByResource(Map.of(RESOURCE,Set.of("read","write","extra")));case "scope-remove"->b.allowedScopesByResource(Map.of(RESOURCE,Set.of("read")));
   case "refresh"->b.refreshTokenPermitted(false);case "code"->b.authorizationCodePermitted(false);
   case "authentication"->b.authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id,secret,budget)->true));
   case "display"->b.clientName("changed display");case "order"->b.redirectUris(List.of(URI.create("https://client.example/other"),URI.create(REDIRECT))).allowedScopesByResource(Map.of(RESOURCE,new LinkedHashSet<>(List.of("write","read"))));
   default->b;
  }).build();
 }
 private static final class Fixture {
  final @NonNull OAuthAtomicStoreFixture store=new OAuthAtomicStoreFixture(NOW);
  final @NonNull Clock clock=new Clock(){@Override public @NonNull ZoneId getZone(){return ZoneOffset.UTC;}@Override public @NonNull Clock withZone(@NonNull ZoneId zone){return this;}@Override public @NonNull Instant instant(){return Fixture.this.store.authorityNow;}};
  final @NonNull StateSealer sealer;final @NonNull OAuthStoreRecordCodec codec;
  @NonNull OAuthServerClientRegistration client=client("none");@Nullable String lastGrant;boolean denied;
  final @NonNull OAuthAuthorizationServer old;
  Fixture(){this(baseline());}
  Fixture(@NonNull Profile profile){
   byte[] material=new byte[32];for(int i=0;i<32;i++)material[i]=(byte)(i+1);
   this.sealer=StateSealer.withActiveKey(SealingKey.fromBase64("key",Base64.getEncoder().encodeToString(material))).build();this.codec=new OAuthStoreRecordCodec(ISSUER,this.sealer,3800);
   this.old=engine(profile);assertEquals(OAuthStoreCommitStatus.COMMITTED,this.old.initializeFreshIssuer().getStatus());this.old.establishNewSubject("subject");
  }
  @NonNull OAuthAuthorizationServer engine(@NonNull Profile p){
   var k=TestJwk.Fixture.IDP_SIGNING_RSA_2048;
   var keys=OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",k.getPrivateKey(),k.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(3600)).build();
   return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER+"/authorize")).tokenEndpoint(URI.create(ISSUER+"/token")).jwksEndpoint(URI.create(ISSUER+"/jwks")).revocationEndpoint(URI.create(ISSUER+"/revoke"))
    .clientRepository((id,budget)->id.equals("client")?Optional.of(this.client):Optional.empty()).store(this.store).stateSealer(this.sealer).signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys))
    .resources(Map.of(RESOURCE,Set.of("read","write","extra"))).clock(this.clock).grantPolicy((context,budget)->{this.lastGrant=context.getGrantValue();return this.denied?OAuthAuthorizationDecision.deniedInstance():decision(context.getAuthorizedScopesByResource().get(RESOURCE));})
    .refreshTokensEnabled(true).refreshTokenIdleLifetime(Duration.ofDays(1)).refreshTokenAbsoluteLifetime(Duration.ofDays(7)).clockSkew(p.skew()).totalDeadline(p.deadline()).publicMetadataHttpCacheMaxAge(p.cache()).accessTokenLifetime(p.access()).acknowledgeUnpatchedRuntime(true).build();
  }
  @NonNull OAuthServerInteraction begin(@NonNull OAuthAuthorizationServer s){return assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,s.beginAuthorizationResult("GET",form(Map.of("client_id","client","response_type","code","redirect_uri",REDIRECT,"resource",RESOURCE,"scope","read write","code_challenge",CHALLENGE,"code_challenge_method","S256")),new byte[0],Map.of(),BROWSER)).getInteraction();}
  @NonNull OAuthAuthorizationResult complete(@NonNull OAuthAuthorizationServer s,@NonNull OAuthServerInteraction i){return s.completeAuthorizationResult(i.getInteractionValue(),BROWSER,decision(SCOPES));}
  @NonNull String code(@NonNull OAuthAuthorizationServer s){var response=assertInstanceOf(OAuthAuthorizationResult.Completed.class,complete(s,begin(s))).getResponse();String location=response.getLocationWithCredentials().orElseThrow().toString();return location.substring(location.indexOf("code=")+5).split("&",2)[0];}
  @NonNull OAuthTokenResult redeem(@NonNull OAuthAuthorizationServer s,@NonNull String code){return s.tokenResult("POST",null,bytes(form(Map.of("grant_type","authorization_code","client_id","client","resource",RESOURCE,"code",code,"code_verifier",VERIFIER,"redirect_uri",REDIRECT))),headers());}
  /** A confidential client's token request: Basic authentication and no client ID in the body. */
  @NonNull OAuthTokenResult basic(@NonNull OAuthAuthorizationServer s,@NonNull Map<@NonNull String,@NonNull String> fields){
   var all=new java.util.LinkedHashMap<>(fields);all.put("resource",RESOURCE);
   return s.tokenResult("POST",null,bytes(form(all)),Map.of("Content-Type",List.of("application/x-www-form-urlencoded"),"Authorization",List.of("Basic "+Base64.getEncoder().encodeToString(bytes("client:secret")))));
  }
  @NonNull Tokens issue(@NonNull OAuthAuthorizationServer s){return tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(s,code(s))).getResponse());}
  @NonNull Tokens tokens(@NonNull OAuthServerResponse response){var json=json(response);return new Tokens(text(json,"access_token"),text(json,"refresh_token"),requireNonNull(this.lastGrant));}
  @NonNull OAuthTokenResult rotate(@NonNull OAuthAuthorizationServer s,@NonNull String refresh){return s.tokenResult("POST",null,bytes(form(Map.of("grant_type","refresh_token","client_id","client","resource",RESOURCE,"refresh_token",refresh))),headers());}
  @NonNull OAuthAuthorizationRecord grant(@NonNull String id){var key=this.codec.key(OAuthStoreKey.Kind.GRANT,id);var e=requireNonNull(this.store.rows.get(key));return OAuthAuthorizationRecord.decode(key.getKind(),id,IssuerTestRecords.open(this.codec,e,Clock.fixed(this.store.authorityNow,ZoneOffset.UTC)),OAuthServerIngressLimits.fromDefaults(),255);}
  @NonNull OAuthAuthorizationRecord access(@NonNull String compact){String id=text(claims(compact),"jti");var key=this.codec.key(OAuthStoreKey.Kind.ACCESS_TOKEN,id);var e=requireNonNull(this.store.rows.get(key));return OAuthAuthorizationRecord.decode(key.getKind(),id,IssuerTestRecords.open(this.codec,e,Clock.fixed(this.store.authorityNow,ZoneOffset.UTC)),OAuthServerIngressLimits.fromDefaults(),255);}
  /** Rotates daily under the original settings, then stops the given number of seconds before the grant's absolute expiry. */
  @NonNull Tokens nearFamilyEnd(@NonNull Tokens tokens,long secondsBefore){
   Instant target=grant(tokens.grant()).expires().minusSeconds(secondsBefore);Tokens current=tokens;
   while(this.store.authorityNow.plusSeconds(80_000).isBefore(target)){this.store.authorityNow=this.store.authorityNow.plusSeconds(80_000);current=tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(this.old,current.refresh())).getResponse());}
   this.store.authorityNow=target.minusSeconds(1);current=tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(this.old,current.refresh())).getResponse());this.store.authorityNow=target;return current;
  }
  void active(@NonNull OAuthAuthorizationServer s,@NonNull String access){assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,s.validateAccessTokenResult(bearer(access),RESOURCE));}
  void inactive(@NonNull OAuthAuthorizationServer s,@NonNull String access){assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,s.validateAccessTokenResult(bearer(access),RESOURCE));}
 }
 private static @NonNull OAuthAuthorizationDecision decision(@Nullable Set<@NonNull String> scopes){return OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(Map.of(RESOURCE,requireNonNull(scopes))).refreshTokenPermitted(true).build();}
 private static @NonNull String form(@NonNull Map<@NonNull String,@NonNull String> fields){return String.join("&",fields.entrySet().stream().map(e->encode(e.getKey())+"="+encode(e.getValue())).toList());}
 private static @NonNull String encode(@NonNull String s){try{return FormUrlEncoding.encode(s);}catch(com.revetsec.internal.encoding.EncodingException e){throw new AssertionError(e);}}
 private static byte @NonNull [] bytes(@NonNull String s){return s.getBytes(StandardCharsets.UTF_8);}
 private static @NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers(){return Map.of("Content-Type",List.of("application/x-www-form-urlencoded"));}
 private static @NonNull JsonObject json(@NonNull OAuthServerResponse r){try{return (JsonObject)JsonCodec.parse(r.toHttpBodyWithCredentials(),JsonLimits.protocolDocument(32768));}catch(com.revetsec.internal.json.JsonParseException e){throw new AssertionError(e);}}
 private static @NonNull String text(@NonNull JsonObject j,@NonNull String name){return ((JsonString)j.find(name).orElseThrow()).getValue();}
 private static long number(@NonNull JsonObject j,@NonNull String name){return ((JsonNumber)j.find(name).orElseThrow()).getLongValueExact().orElseThrow();}
 private static @NonNull JsonObject claims(@NonNull String compact){try{return (JsonObject)JsonCodec.parse(Base64.getUrlDecoder().decode(compact.split("\\.",-1)[1]),JsonLimits.protocolDocument(32768));}catch(com.revetsec.internal.json.JsonParseException e){throw new AssertionError(e);}}
 private static @NonNull BearerToken bearer(@NonNull String t){return assertInstanceOf(BearerTokenResult.Present.class,BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer "+t))).getToken();}
 private static void invalidGrant(@NonNull OAuthTokenResult r){assertEquals(OAuthServerException.Reason.INVALID_GRANT,assertInstanceOf(OAuthTokenResult.Rejected.class,r).getReason());refused(r);}
 private static void refused(@NonNull OAuthTokenResult r){var rejected=assertInstanceOf(OAuthTokenResult.Rejected.class,r);assertEquals(400,rejected.getResponse().getStatusCode());assertEquals("{\"error\":\"invalid_grant\"}",new String(rejected.getResponse().toHttpBodyWithCredentials(),StandardCharsets.US_ASCII));assertTrue(rejected.getResponse().getLocationWithCredentials().isEmpty());}
 private static @NonNull Profile expanded(@NonNull String mode){return switch(mode){case "skew"->new Profile(SKEW.plusNanos(1),DEADLINE,CACHE,ACCESS);case "deadline"->new Profile(SKEW,DEADLINE.plusNanos(1),CACHE,ACCESS);case "cache"->new Profile(SKEW,DEADLINE,CACHE.plusNanos(1),ACCESS);case "access"->new Profile(SKEW,DEADLINE,CACHE,ACCESS.plusSeconds(1));default->new Profile(SKEW.plusNanos(1),DEADLINE.plusNanos(1),CACHE.plusNanos(1),ACCESS.plusSeconds(1));};}
 private static @NonNull Profile maximum(){return new Profile(Duration.ofSeconds(60),Duration.ofSeconds(60),Duration.ofMinutes(5),Duration.ofMinutes(15));}
 private static @NonNull Profile raised(@NonNull String mode){return switch(mode){case "skew"->new Profile(maximum().skew(),DEADLINE,CACHE,ACCESS);case "deadline"->new Profile(SKEW,maximum().deadline(),CACHE,ACCESS);case "cache"->new Profile(SKEW,DEADLINE,maximum().cache(),ACCESS);case "access"->new Profile(SKEW,DEADLINE,CACHE,maximum().access());default->maximum();};}
 /** The response, the signed claims and the stored row state one expiry, and the row ends by the grant's stored horizon. */
 private static @NonNull Tokens agreed(@NonNull Fixture f,@NonNull OAuthTokenResult result,@NonNull Duration lifetime){
  var response=assertInstanceOf(OAuthTokenResult.Succeeded.class,result).getResponse();var tokens=f.tokens(response);var access=f.access(tokens.access());
  assertEquals(lifetime.toSeconds(),number(json(response),"expires_in"));assertEquals(f.store.authorityNow.plus(lifetime),access.expires());
  assertEquals(access.expires().getEpochSecond(),number(claims(tokens.access()),"exp"));assertEquals(f.store.authorityNow.getEpochSecond(),number(claims(tokens.access()),"iat"));
  assertTrue(access.retention().isAfter(access.expires()));assertFalse(access.retention().isAfter(f.grant(tokens.grant()).horizon()));return tokens;
 }
 private static void storedLimitsUnchanged(@NonNull OAuthAuthorizationRecord before,@NonNull OAuthAuthorizationRecord after){assertEquals("ACTIVE",after.text("status"));assertEquals(before.horizon(),after.horizon());assertEquals(before.expires(),after.expires());assertEquals(before.maximumAccessLifetime(),after.maximumAccessLifetime());}
 @TestFactory @NonNull Stream<@NonNull DynamicTest> raisedTimingSettingsKeepExistingGrantsAcrossRebuiltAndOldEngines(){return Stream.of("skew","deadline","cache","access","all").flatMap(mode->Stream.of(false,true).map(small->DynamicTest.dynamicTest(mode+" small="+small,()->{
  Fixture f=new Fixture();Tokens one=f.issue(f.old);var before=f.grant(one.grant());var next=f.engine(small?expanded(mode):raised(mode));f.active(next,one.access());
  Tokens two=agreed(f,f.rotate(next,one.refresh()),ACCESS);storedLimitsUnchanged(before,f.grant(one.grant()));
  Tokens three=agreed(f,f.rotate(f.old,two.refresh()),ACCESS),four=agreed(f,f.rotate(next,three.refresh()),ACCESS);storedLimitsUnchanged(before,f.grant(one.grant()));
  for(Tokens each:List.of(one,two,three,four))for(var server:List.of(f.old,next))f.active(server,each.access());
  Tokens fresh=f.issue(next);f.active(next,fresh.access());assertNotEquals(one.grant(),fresh.grant());assertTrue(f.grant(fresh.grant()).horizon().isAfter(before.horizon()));
  refused(f.rotate(next,one.refresh()));var after=f.grant(one.grant());assertEquals("REVOKED",after.text("status"));assertEquals(before.horizon(),after.horizon());
  for(Tokens each:List.of(one,two,three,four))for(var server:List.of(f.old,next))f.inactive(server,each.access());f.active(next,fresh.access());
 })));}
 private record LastIssue(@NonNull String mode,long secondsBeforeFamilyEnd,long lifetime) {}
 @TestFactory @NonNull Stream<@NonNull DynamicTest> raisedMarginsShortenOnlyTheLastAccessTokensOfAnExistingGrant(){return Stream.of(
   // The baseline margin is 100 seconds and the stored horizon is 400 seconds after the family end.
   new LastIssue("skew",30,300),new LastIssue("skew",29,299),new LastIssue("skew",1,271),
   new LastIssue("deadline",50,300),new LastIssue("deadline",49,299),new LastIssue("deadline",1,251),
   new LastIssue("cache",240,300),new LastIssue("cache",239,299),new LastIssue("cache",1,61),
   new LastIssue("access",1,300),
   new LastIssue("all",320,300),new LastIssue("all",319,299),new LastIssue("all",50,30)).map(c->DynamicTest.dynamicTest(c.toString(),()->{
  Fixture f=new Fixture();Tokens one=f.nearFamilyEnd(f.issue(f.old),c.secondsBeforeFamilyEnd());var before=f.grant(one.grant());var next=f.engine(raised(c.mode()));
  Tokens last=agreed(f,f.rotate(next,one.refresh()),Duration.ofSeconds(c.lifetime()));storedLimitsUnchanged(before,f.grant(one.grant()));f.active(next,last.access());f.active(f.old,last.access());
 }));}
 @TestFactory @NonNull Stream<@NonNull DynamicTest> noUsefulLifetimeLeftIsRefusedLikeAnExpiredGrantWithoutChangingIt(){return Stream.of(49L,20L,1L).map(seconds->DynamicTest.dynamicTest(seconds+" seconds left",()->{
  Fixture f=new Fixture();Tokens one=f.nearFamilyEnd(f.issue(f.old),seconds);var next=f.engine(maximum());var before=Map.copyOf(f.store.rows);
  invalidGrant(f.rotate(next,one.refresh()));assertEquals(before,f.store.rows);assertEquals("ACTIVE",f.grant(one.grant()).text("status"));f.active(next,one.access());
  Tokens restored=agreed(f,f.rotate(f.old,one.refresh()),ACCESS);f.active(next,restored.access());
 }));}
 @Test void reducedAuthorityStillEndsTheGrantWhenNoUsefulLifetimeIsLeft(){
  Fixture f=new Fixture();Tokens one=f.nearFamilyEnd(f.issue(f.old),1);var next=f.engine(maximum());f.denied=true;invalidGrant(f.rotate(next,one.refresh()));
  assertEquals("REVOKED",f.grant(one.grant()).text("status"));f.inactive(f.old,one.access());f.inactive(next,one.access());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> replayRecordsOutliveEveryTokenWhenTimingIsRaisedAndLowered(){
  var lowest=new Profile(Duration.ZERO,Duration.ofSeconds(5),Duration.ZERO,Duration.ofSeconds(30));
  return Stream.of(List.of(baseline(),maximum(),baseline()),List.of(maximum(),lowest,maximum()),List.of(lowest,maximum(),lowest),List.of(baseline(),lowest,maximum())).map(order->DynamicTest.dynamicTest(order.toString(),()->{
   Fixture f=new Fixture(order.get(0));var servers=order.stream().map(f::engine).toList();Tokens first=f.issue(servers.get(0)),current=f.nearFamilyEnd(first,60);Instant horizon=f.grant(first.grant()).horizon();
   Instant last=f.store.authorityNow;String lastToken=current.access();int lastServer=0;int issued=0;
   for(int round=0;round<2;round++)for(int index=0;index<servers.size();index++){
    f.store.authorityNow=f.store.authorityNow.plusSeconds(9);if(!(f.rotate(servers.get(index),current.refresh()) instanceof OAuthTokenResult.Succeeded succeeded))continue;
    current=f.tokens(succeeded.getResponse());issued++;var access=f.access(current.access());assertFalse(access.retention().isAfter(horizon));
    for(int verifier=0;verifier<servers.size();verifier++){Instant end=earlier(access.expires().plus(order.get(verifier).skew()),access.retention());if(end.isAfter(last)){last=end;lastToken=current.access();lastServer=verifier;}}
   }
   // Just before the last instant at which any of the three configurations still admits a token, the first used credential ends it.
   assertTrue(issued>=2);assertFalse(last.isAfter(horizon));f.store.authorityNow=last.minusSeconds(2);f.active(servers.get(lastServer),lastToken);
   refused(f.rotate(servers.get(0),first.refresh()));assertEquals("REVOKED",f.grant(first.grant()).text("status"));for(var server:servers)f.inactive(server,lastToken);
  }));
 }
 private static @NonNull Instant earlier(@NonNull Instant one,@NonNull Instant two){return one.isBefore(two)?one:two;}
 @Test void raisedSkewKeepsIssuedAccessTokensUsableOnlyWhileTheirRowIsRetained(){
  Fixture f=new Fixture(new Profile(Duration.ZERO,Duration.ofSeconds(5),Duration.ZERO,ACCESS));Tokens one=f.issue(f.old);Instant expires=f.access(one.access()).expires(),retained=f.access(one.access()).retention();assertEquals(expires.plusSeconds(5),retained);
  var next=f.engine(new Profile(Duration.ofSeconds(60),Duration.ofSeconds(5),Duration.ZERO,ACCESS));f.active(next,one.access());f.store.authorityNow=retained.minusSeconds(2);f.active(next,one.access());f.inactive(f.old,one.access());
  f.store.authorityNow=retained;f.inactive(next,one.access());f.inactive(f.old,one.access());
 }
 @Test void raisedSkewStillRevokesAnIssuedAccessToken(){
  Fixture f=new Fixture(new Profile(Duration.ZERO,Duration.ofSeconds(5),Duration.ZERO,ACCESS));Tokens one=f.issue(f.old);var next=f.engine(new Profile(Duration.ofSeconds(60),Duration.ofSeconds(5),Duration.ZERO,ACCESS));
  assertInstanceOf(OAuthRevocationResult.Succeeded.class,next.revokeResult("POST",null,bytes(form(Map.of("client_id","client","token",one.access()))),headers()));
  assertEquals("REVOKED",f.grant(one.grant()).text("status"));f.inactive(next,one.access());f.inactive(f.old,one.access());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> compatibleChangesPreservePinnedGrantAndOldNodeCanUseReplacement(){return Stream.of("same","skew-down","deadline-down","cache-down","balanced","access-down").map(mode->DynamicTest.dynamicTest(mode,()->{
  Fixture f=new Fixture();Tokens one=f.issue(f.old);var before=f.grant(one.grant());Profile p=switch(mode){case "skew-down"->new Profile(SKEW.minusSeconds(1),DEADLINE,CACHE,ACCESS);case "deadline-down"->new Profile(SKEW,DEADLINE.minusSeconds(1),CACHE,ACCESS);case "cache-down"->new Profile(SKEW,DEADLINE,CACHE.minusSeconds(1),ACCESS);case "balanced"->new Profile(SKEW.plusSeconds(1),DEADLINE,CACHE.minusSeconds(1),ACCESS);case "access-down"->new Profile(SKEW,DEADLINE,CACHE,ACCESS.minusSeconds(1));default->baseline();};
  var next=f.engine(p);Tokens two=f.tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(next,one.refresh())).getResponse());var after=f.grant(one.grant());
  assertEquals(before.horizon(),after.horizon());assertEquals(before.expires(),after.expires());assertEquals(before.maximumAccessLifetime(),after.maximumAccessLifetime());assertEquals(before.scopes(OAuthServerIngressLimits.fromDefaults()),after.scopes(OAuthServerIngressLimits.fromDefaults()));f.active(f.old,one.access());f.active(next,two.access());assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(f.old,two.refresh()));
 }));}
 /** The fractional baseline margin of 100.25 seconds rounds the stored horizon up to 401 seconds after the family end. */
 @TestFactory @NonNull Stream<@NonNull DynamicTest> fullPrecisionMarginUsesExistingRoundedHorizon(){return Stream.of(Duration.ofMillis(30_750),Duration.ofSeconds(32),Duration.ofSeconds(32).plusNanos(1)).map(skew->DynamicTest.dynamicTest(skew.toString(),()->{
  Fixture f=new Fixture(new Profile(SKEW.plusMillis(250),DEADLINE,CACHE,ACCESS));Tokens one=f.nearFamilyEnd(f.issue(f.old),1);var before=f.grant(one.grant());assertEquals(before.expires().plusSeconds(401),before.horizon());
  boolean over=skew.compareTo(Duration.ofSeconds(32))>0;agreed(f,f.rotate(f.engine(new Profile(skew,DEADLINE,CACHE,ACCESS)),one.refresh()),over?ACCESS.minusSeconds(1):ACCESS);storedLimitsUnchanged(before,f.grant(one.grant()));
 }));}
 /** An edit that still permits everything the user approved changes nothing for a pending sign-in, a code or a refresh token. */
 @TestFactory @NonNull Stream<@NonNull DynamicTest> registrationEditsThatStillPermitTheApprovalKeepEveryStep(){
  return Stream.of("redirect-add","redirect-remove-unused","scope-add","resource-add","display","order").map(edit->DynamicTest.dynamicTest(edit,()->{
   Fixture f=new Fixture();Tokens one=f.issue(f.old);var interaction=f.begin(f.old);String code=f.code(f.old);f.client=client(edit);var next=f.engine(baseline());
   assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,next.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER));
   assertInstanceOf(OAuthAuthorizationResult.Completed.class,f.complete(next,interaction));assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(next,code));
   Tokens two=f.tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(next,one.refresh())).getResponse());f.active(next,one.access());f.active(next,two.access());
   assertEquals(SCOPES,f.access(two.access()).scopes(OAuthServerIngressLimits.fromDefaults()));
  }));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> registrationEditsThatWithdrawPartOfTheApprovalRefuseRefreshWithoutEndingTheGrant(){
  return Stream.of("version","redirect","scope-remove","resource-remove","refresh").map(edit->DynamicTest.dynamicTest(edit,()->{
   Fixture f=new Fixture();Tokens one=f.issue(f.old);var before=Map.copyOf(f.store.rows);f.client=client(edit);var next=f.engine(baseline());
   invalidGrant(f.rotate(next,one.refresh()));assertEquals(before,f.store.rows);f.active(next,one.access());
   f.client=client("none");assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(f.old,one.refresh()));
  }));
 }
 /** A replay shows theft whatever the client may do now. Only a new configuration version refuses the replayed token as unknown. Revocation always works. */
 @TestFactory @NonNull Stream<@NonNull DynamicTest> replayAndRevocationStillEndTheGrantOfAnEditedClient(){
  return Stream.of("version","redirect","scope-remove","resource-remove","refresh").flatMap(edit->Stream.of("replay","revocation").map(way->DynamicTest.dynamicTest(edit+" "+way,()->{
   Fixture f=new Fixture();Tokens one=f.issue(f.old),two=f.tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(f.old,one.refresh())).getResponse());
   var before=Map.copyOf(f.store.rows);f.client=client(edit);var next=f.engine(baseline());
   // Past the grace period, the replaced token is a replay.
   if(way.equals("replay")){f.store.authorityNow=f.store.authorityNow.plusSeconds(31);refused(f.rotate(next,one.refresh()));}
   else assertInstanceOf(OAuthRevocationResult.Succeeded.class,next.revokeResult("POST",null,bytes(form(Map.of("client_id","client","token",two.refresh()))),headers()));
   if(edit.equals("version")&&way.equals("replay")){assertEquals(before,f.store.rows);f.active(next,two.access());}
   else{assertEquals("REVOKED",f.grant(one.grant()).text("status"));f.inactive(next,two.access());}
  })));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> registrationEditsThatWithdrawPartOfTheApprovalRefusePendingSignInsAndCodes(){
  return Stream.of("version","redirect","scope-remove","resource-remove").map(edit->DynamicTest.dynamicTest(edit,()->{
   Fixture f=new Fixture();var interaction=f.begin(f.old);String code=f.code(f.old);var before=Map.copyOf(f.store.rows);f.client=client(edit);var next=f.engine(baseline());
   for(var result:List.of(next.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER),f.complete(next,interaction))){
    var rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,result);
    assertEquals(edit.equals("redirect")?OAuthServerException.Reason.REDIRECT_NOT_TRUSTED:OAuthServerException.Reason.MALFORMED_REQUEST,rejected.getReason());
    assertEquals("{\"error\":\"invalid_request\"}",new String(rejected.getResponse().toHttpBodyWithCredentials(),StandardCharsets.US_ASCII));assertTrue(rejected.getResponse().getLocationWithCredentials().isEmpty());
   }
   invalidGrant(f.redeem(next,code));assertEquals(before,f.store.rows);
   f.client=client("none");assertInstanceOf(OAuthAuthorizationResult.Completed.class,f.complete(f.old,interaction));assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(f.old,code));
  }));
 }
 @Test void withdrawnRefreshPermissionStillLetsTheCodeBuyOneAccessToken(){
  Fixture f=new Fixture();String code=f.code(f.old);f.client=client("refresh");var response=assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(f.engine(baseline()),code)).getResponse();
  assertTrue(json(response).find("refresh_token").isEmpty());assertFalse(f.grant(requireNonNull(f.lastGrant)).refresh());
 }
 @Test void withdrawnCodePermissionRefusesEveryStep(){
  Fixture f=new Fixture();Tokens one=f.issue(f.old);var interaction=f.begin(f.old);String code=f.code(f.old);var before=Map.copyOf(f.store.rows);f.client=client("code");var next=f.engine(baseline());
  assertInstanceOf(OAuthAuthorizationResult.Rejected.class,f.complete(next,interaction));
  assertEquals(OAuthServerException.Reason.UNAUTHORIZED_CLIENT,assertInstanceOf(OAuthTokenResult.Rejected.class,f.redeem(next,code)).getReason());
  invalidGrant(f.rotate(next,one.refresh()));assertEquals(before,f.store.rows);
 }
 /** A new redirect URI never receives a code that was approved for another one, and the exchange must still name the approved one. */
 @Test void addedRedirectCannotTakeOverACode(){
  Fixture f=new Fixture();var interaction=f.begin(f.old);String code=f.code(f.old);f.client=client("redirect-add");var next=f.engine(baseline());
  String location=assertInstanceOf(OAuthAuthorizationResult.Completed.class,f.complete(next,interaction)).getResponse().getLocationWithCredentials().orElseThrow().toString();assertTrue(location.startsWith(REDIRECT+"&"));
  var before=Map.copyOf(f.store.rows);
  invalidGrant(next.tokenResult("POST",null,bytes(form(Map.of("grant_type","authorization_code","client_id","client","resource",RESOURCE,"code",code,"code_verifier",VERIFIER,"redirect_uri","https://client.example/new"))),headers()));
  assertEquals(before,f.store.rows);assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(next,code));
 }
 @Test void aConfidentialClientContinuesItsPublicGrantsButNeverTheReverse(){
  Fixture f=new Fixture();Tokens one=f.issue(f.old);String publicCode=f.code(f.old);f.client=client("authentication");var confidential=f.engine(baseline());
  assertEquals(OAuthServerException.Reason.INVALID_CLIENT,assertInstanceOf(OAuthTokenResult.Rejected.class,f.rotate(confidential,one.refresh())).getReason());
  Tokens two=f.tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.basic(confidential,Map.of("grant_type","refresh_token","refresh_token",one.refresh()))).getResponse());
  Tokens upgraded=f.tokens(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.basic(confidential,Map.of("grant_type","authorization_code","code",publicCode,"code_verifier",VERIFIER))).getResponse());
  String secretCode=f.code(confidential);var interaction=f.begin(confidential);var before=Map.copyOf(f.store.rows);
  // The registration is public again. Nothing that was issued to the client with its secret is usable without it.
  f.client=client("none");var next=f.engine(baseline());
  invalidGrant(f.rotate(next,two.refresh()));invalidGrant(f.rotate(next,one.refresh()));invalidGrant(f.rotate(next,upgraded.refresh()));invalidGrant(f.redeem(next,secretCode));
  assertInstanceOf(OAuthAuthorizationResult.Rejected.class,next.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER));assertInstanceOf(OAuthAuthorizationResult.Rejected.class,f.complete(next,interaction));
  assertEquals(before,f.store.rows);
  // Giving the grant up is not using it, so this needs only what the current registration asks for.
  assertInstanceOf(OAuthRevocationResult.Succeeded.class,next.revokeResult("POST",null,bytes(form(Map.of("client_id","client","token",two.refresh()))),headers()));
  assertEquals("REVOKED",f.grant(one.grant()).text("status"));assertEquals("ACTIVE",f.grant(upgraded.grant()).text("status"));
  f.client=client("authentication");var restored=f.engine(baseline());invalidGrant(f.basic(restored,Map.of("grant_type","refresh_token","refresh_token",two.refresh())));
  assertInstanceOf(OAuthTokenResult.Succeeded.class,f.basic(restored,Map.of("grant_type","refresh_token","refresh_token",upgraded.refresh())));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> clientHashNamesTheClientAndNotWhatItMayDo(){
  return Stream.of("version","authentication","redirect","redirect-add","scope-add","scope-remove","resource-add","refresh","code","display").map(edit->DynamicTest.dynamicTest(edit,()->
   assertEquals(!edit.equals("version")&&!edit.equals("authentication"),OAuthServerClientSelection.registered(client("none")).clientHash().equals(OAuthServerClientSelection.registered(client(edit)).clientHash()))));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> explicitManagementFencePreventsRegistrationRollbackResurrection(){return Stream.of("grant","subject","issuer").map(fence->DynamicTest.dynamicTest(fence,()->{
  Fixture f=new Fixture();Tokens one=f.issue(f.old);f.client=client("version");var next=f.engine(baseline());invalidGrant(f.rotate(next,one.refresh()));f.active(next,one.access());
  switch(fence){case "grant"->next.revokeGrant(one.grant());case "subject"->next.revokeSubject("subject");default->next.revokeAllGrants();}
  f.client=client("none");f.inactive(f.old,one.access());invalidGrant(f.rotate(f.old,one.refresh()));Tokens fresh=f.issue(next);assertNotEquals(one.grant(),fresh.grant());f.active(next,fresh.access());
 }));}
 @Test void lawfulExpiryCleanupCannotResurrectFamilyAfterPolicyChangeOrRollback(){
  Fixture f=new Fixture();Tokens one=f.issue(f.old);Instant horizon=f.grant(one.grant()).horizon();f.store.authorityNow=horizon;
  f.store.rows.entrySet().removeIf(e->e.getKey().getKind()!=OAuthStoreKey.Kind.ISSUER_STATE&&e.getKey().getKind()!=OAuthStoreKey.Kind.SUBJECT_STATE&&!e.getValue().getRetainUntil().isAfter(horizon));
  assertEquals(2,f.store.rows.size());var before=Map.copyOf(f.store.rows);var next=f.engine(expanded("skew"));invalidGrant(f.rotate(next,one.refresh()));invalidGrant(f.rotate(f.old,one.refresh()));f.inactive(next,one.access());assertEquals(before,f.store.rows);
 }
}
