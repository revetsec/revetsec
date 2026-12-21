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

import com.revetsec.oauth.BearerTokenResult;

import com.revetsec.jose.JwksParseResult;

import com.revetsec.StateSealer;
import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.BrowserBinding;
import com.revetsec.SealingKey;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonObject;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.jose.Jwks;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthTransportFailureFixture;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.function.Executable;
import java.net.URI;
import java.net.InetAddress;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.AbstractMap;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;

/** Public engine integration with an atomic single-process fixture; no durability/distributed claim. */
@SuppressWarnings("RethrowReflectiveOperationExceptionAsLinkageError") // Reflection failures mean the test no longer matches the implementation shape.
final class OAuthAuthorizationServerTests {
 private static final @NonNull String ISSUER="https://issuer.example/tenant",RESOURCE="https://resource.example/mcp",REDIRECT="https://client.example/cb?original=%2f";
 private static final @NonNull String BROWSER="A".repeat(43),VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
 private static final @NonNull Instant NOW=Instant.parse("2026-10-06T12:00:00Z");
 private static final TestJwk.@NonNull Fixture KEY=TestJwk.Fixture.IDP_SIGNING_RSA_2048;
 private final @NonNull OAuthAtomicStoreFixture store=new OAuthAtomicStoreFixture(NOW);
 private final @NonNull MutableClock clock=new MutableClock();
 private final @NonNull List<@NonNull OAuthGrantContext> contexts=new ArrayList<>();
 private @NonNull OAuthServerClientRegistration client=client("client");
 private @Nullable OAuthGrantPolicy override;
 private @Nullable Throwable policyFault;
 private @Nullable Runnable policyHook;
 private @NonNull OAuthAuthorizationServer server=builder().build();
 OAuthAuthorizationServerTests() { }
 private static @NonNull Map<@NonNull String,@NonNull Set<@NonNull String>> resources() {return Map.of(RESOURCE,Set.of("read","write"));}
 private static @NonNull OAuthServerClientRegistration client(@NonNull String id) {
  return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
   .allowedScopesByResource(resources()).refreshTokenPermitted(true).build();
 }
 private static @NonNull StateSealer sealer() {
  byte[] material=new byte[32];for(int i=0;i<material.length;i++)material[i]=(byte)(i+1);
  return StateSealer.withActiveKey(SealingKey.fromBase64("key",Base64.getEncoder().encodeToString(material))).build();
 }
 private static @NonNull OAuthIssuerKeySnapshot keys() {
  return OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",KEY.getPrivateKey(),KEY.getPublicKey()))
   .generation("g1").publishedAt(NOW.minusSeconds(120)).build();
 }
 private OAuthAuthorizationServer.@NonNull Builder builder() {
  return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER+"/authorize")).tokenEndpoint(URI.create(ISSUER+"/token"))
   .jwksEndpoint(URI.create(ISSUER+"/jwks")).revocationEndpoint(URI.create(ISSUER+"/revoke")).introspectionEndpoint(URI.create(ISSUER+"/introspect"))
   .clientRepository((id,b)->Optional.of(id.equals("resource") ? resourceClient() : this.client)).store(this.store)
   .signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys())).stateSealer(sealer()).resources(resources()).clock(this.clock)
   .grantPolicy((context,budget)->{this.contexts.add(context);Runnable hook=this.policyHook;this.policyHook=null;if(hook!=null) hook.run();
    if(this.policyFault!=null) raise(this.policyFault);OAuthGrantPolicy policy=this.override;
    return policy==null ? decision(context.getSubject(),requireNonNull(context.getAuthorizedScopesByResource().get(RESOURCE)),context.isRefreshTokenPermitted()) : policy.authorizeGrant(context,budget);})
   .refreshTokensEnabled(true);
 }
 private static @NonNull OAuthAuthorizationServer constructForRuntime(OAuthAuthorizationServer.@NonNull Builder builder,
   Runtime.@NonNull Version version) {
  try {
   var constructor=OAuthAuthorizationServer.class.getDeclaredConstructor(OAuthAuthorizationServer.Builder.class,Runtime.Version.class);
   constructor.setAccessible(true);
   return constructor.newInstance(builder,version);
  } catch(InvocationTargetException failure) {
   Throwable cause=requireNonNull(failure.getCause());
   if(cause instanceof RuntimeException unchecked) throw unchecked;
   if(cause instanceof Error fatal) throw fatal;
   throw new AssertionError(cause);
  } catch(ReflectiveOperationException failure) { throw new AssertionError(failure); }
 }
 private static void assertDiagnosticBuildParity(OAuthAuthorizationServer.@NonNull Builder builder,
   @NonNull ConfigurationDiagnostic diagnostic, @NonNull Class<? extends @NonNull RuntimeException> failureType) {
  List<ConfigurationDiagnostic> snapshot=builder.configurationDiagnostics();
  assertEquals(List.of(diagnostic),snapshot);
  assertThrows(failureType,builder::build);
  assertEquals(snapshot,builder.configurationDiagnostics());
 }
 static @NonNull List<@NonNull ConfigurationDiagnostic> diagnosticsForRuntime(
   OAuthAuthorizationServer.@NonNull Builder builder, Runtime.@NonNull Version version) {
  try {
   var method=OAuthAuthorizationServer.Builder.class.getDeclaredMethod("configurationDiagnostics",Runtime.Version.class);
   method.setAccessible(true);
   List<?> raw=List.class.cast(method.invoke(builder,version));
   List<ConfigurationDiagnostic> diagnostics=new ArrayList<>(raw.size());
   for(Object item:raw)diagnostics.add(ConfigurationDiagnostic.class.cast(item));
   return List.copyOf(diagnostics);
  } catch(InvocationTargetException failure) {
   Throwable cause=requireNonNull(failure.getCause());
   if(cause instanceof RuntimeException unchecked)throw unchecked;
   if(cause instanceof Error fatal)throw fatal;
   throw new AssertionError(cause);
  } catch(ReflectiveOperationException failure) { throw new AssertionError(failure); }
 }
 private static @NonNull OAuthServerClientRegistration resourceClient() {
  return OAuthServerClientRegistration.withClientId("resource").configurationVersion("r1").authorizationCodePermitted(false)
   .introspectionResources(Set.of(RESOURCE)).authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id,secret,budget)->java.util.Arrays.equals(secret,"secret".getBytes(StandardCharsets.UTF_8)))).build();
 }
 private static @NonNull OAuthAuthorizationDecision decision(@NonNull String subject,@NonNull Set<@NonNull String> scopes,boolean refresh) {
  return OAuthAuthorizationDecision.withSubject(subject).authorizedScopesByResource(Map.of(RESOURCE,scopes)).refreshTokenPermitted(refresh).build();
 }
 private static @NonNull String encode(@NonNull String value) {try{return FormUrlEncoding.encode(value);}catch(com.revetsec.internal.encoding.EncodingException e){throw new AssertionError(e);}}
 private static @NonNull String form(@NonNull Map<@NonNull String,@NonNull String> parameters) {return String.join("&",parameters.entrySet().stream().map(e->encode(e.getKey())+"="+encode(e.getValue())).toList());}
 private static byte @NonNull [] bytes(@NonNull String value) {return value.getBytes(StandardCharsets.UTF_8);}
 private static @NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers() {return Map.of("Content-Type",List.of("application/x-www-form-urlencoded"));}
 private static @NonNull JsonObject json(@NonNull OAuthServerResponse response) {try{return (JsonObject)JsonCodec.parse(response.toHttpBodyWithCredentials(),JsonLimits.protocolDocument(131072));}catch(com.revetsec.internal.json.JsonParseException e){throw new AssertionError(e);}}
 private static void excludesGrantHandle(@NonNull JsonObject response) {assertTrue(Set.of("grant","grant_id","grantId","grant_value","grantValue").stream().noneMatch(response.getMembers()::containsKey));}
 private static @NonNull BearerToken bearer(@NonNull String token) {return assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer "+token))).getToken();}
 private void initialized() {assertEquals(OAuthStoreCommitStatus.COMMITTED,this.server.initializeFreshIssuer().getStatus());this.server.establishNewSubject("subject");}
 private @NonNull String query() {return form(Map.of("client_id",this.client.getClientId(),"response_type","code","redirect_uri",REDIRECT,"resource",RESOURCE,"code_challenge",CHALLENGE,"code_challenge_method","S256","state","original-state"));}
 private @NonNull OAuthServerInteraction begin() {return assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,this.server.beginAuthorizationResult("GET",query(),new byte[0],Map.of(),BROWSER)).getInteraction();}
 private @NonNull String code() {
  OAuthServerInteraction interaction=begin();OAuthServerResponse response=assertInstanceOf(OAuthAuthorizationResult.Completed.class,
   this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read","write"),true))).getResponse();
  assertEquals(303,response.getStatusCode());String location=response.getLocationWithCredentials().orElseThrow().toString();assertTrue(location.startsWith(REDIRECT+"&code=rsc1_"));
  return location.substring(location.indexOf("code=")+5,location.indexOf("&state="));
 }
 private @NonNull OAuthTokenResult redeem(@NonNull String code) {return this.server.tokenResult("POST",null,bytes(form(Map.of("grant_type","authorization_code","client_id",this.client.getClientId(),"resource",RESOURCE,"code",code,"code_verifier",VERIFIER,"redirect_uri",REDIRECT))),headers());}
 private @NonNull JsonObject issued() {initialized();return json(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(code())).getResponse());}
 private @NonNull OAuthTokenResult rotate(@NonNull String refresh) {return this.server.tokenResult("POST",null,bytes(form(Map.of("grant_type","refresh_token","client_id",this.client.getClientId(),"resource",RESOURCE,"refresh_token",refresh))),headers());}
 private @NonNull OAuthRevocationResult revoke(@NonNull String token) {return this.server.revokeResult("POST",null,bytes(form(Map.of("client_id",this.client.getClientId(),"token",token))),headers());}
 private @NonNull OAuthIntrospectionResult introspect(@NonNull String token) {Map<String,List<String>> h=new LinkedHashMap<>(headers());h.put("Authorization",List.of("Basic "+Base64.getEncoder().encodeToString(bytes("resource:secret"))));return this.server.introspectionResult("POST",null,bytes(form(Map.of("token",token))),h);}
 private static @NonNull DynamicTest test(@NonNull String name,@NonNull Executable call) {return DynamicTest.dynamicTest(name,call);}
 @Test void maximumRegisteredClientNameCanCompleteTheInteraction() {
  String display="n".repeat(4096);
  this.client=OAuthServerClientRegistration.withClientId("client").configurationVersion("v1")
   .redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).clientName(display).build();
  initialized();OAuthServerInteraction interaction=begin();
  assertEquals(display,interaction.getClientName().orElseThrow());
  assertInstanceOf(OAuthAuthorizationResult.Completed.class,this.server.completeAuthorizationResult(
   interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false)));
 }
 @Test void typedBrowserBindingOverloadsCompleteThePublicAuthorizationFlow() {
  initialized();BrowserBinding binding=BrowserBinding.fromTrustedPersistence(BROWSER);
  var started=assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
   this.server.beginAuthorizationResult("GET",query(),new byte[0],Map.of(),binding)).getInteraction();
  assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
   this.server.resumeAuthorizationResult(started.getInteractionValue(),binding));
  assertInstanceOf(OAuthAuthorizationResult.Denied.class,
   this.server.completeAuthorizationResult(started.getInteractionValue(),binding,OAuthAuthorizationDecision.deniedInstance()));
 }
 @Test void requiredGuardAndRecognitionProviderFailureRemainFailClosed()throws Exception {
  var required=OAuthAuthorizationServer.class.getDeclaredMethod("required",Object.class);required.setAccessible(true);
  var wrapped=assertThrows(InvocationTargetException.class,()->required.invoke(null,new Object[]{null}));
  assertInstanceOf(IllegalStateException.class,wrapped.getCause());
  this.server=builder().signingKeys(budget->{throw new IllegalStateException("private provider failure");}).build();
  var failure=assertThrows(OAuthServerException.class,
   ()->this.server.validateAccessTokenResult(bearer("x.y.z"),RESOURCE));
  assertTrue(Set.of(STORE_UNAVAILABLE,SERVICE_UNAVAILABLE).contains(failure.getReason()));assertNull(failure.getCause());
 }
 @Test void publicFlowRechecksPolicyAndReleasesProofOnlyAfterAtomicStatus() {
  JsonObject one=issued();excludesGrantHandle(one);String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
  OAuthIssuerAccessTokenResult.Succeeded checked=assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  assertEquals(Optional.of("subject"),checked.getAccessToken().getSubject());assertEquals(Set.of("read","write"),checked.getAccessToken().getScopes());
  excludesGrantHandle(checked.getAccessToken().getClaims());
  assertEquals(4,requireNonNull(this.store.lastTransaction).getConditions().size());assertTrue(requireNonNull(this.store.lastTransaction).getMutations().isEmpty());
  assertEquals(2,this.contexts.size());assertEquals(this.contexts.get(0).getGrantValue(),this.contexts.get(1).getGrantValue());
  assertEquals(this.contexts.get(0).getGrantValue(),checked.getGrantValue());
  assertEquals("authorization_code",this.contexts.get(0).getGrantType());
  assertFalse(one.toJson().contains(checked.getGrantValue()));assertFalse(checked.getAccessToken().getClaims().toJson().contains(checked.getGrantValue()));
  assertFalse(json(this.server.metadataResponse("GET")).toJson().contains(checked.getGrantValue()));
  JsonObject active=json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,introspect(token)).getResponse());excludesGrantHandle(active);
  assertFalse(active.toJson().contains(checked.getGrantValue()));
  assertTrue(active.find("active").map(value -> ((com.revetsec.json.JsonBoolean) value).getValue()).orElseThrow());
  JsonObject two=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(one.find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow())).getResponse());excludesGrantHandle(two);assertEquals(3,this.contexts.size());
  assertEquals("refresh_token",this.contexts.get(2).getGrantType());assertEquals(this.contexts.get(0).getGrantValue(),this.contexts.get(2).getGrantValue());
  String refreshedToken=two.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
  var refreshed=assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(refreshedToken),RESOURCE));
  assertEquals(checked.getGrantValue(),refreshed.getGrantValue());excludesGrantHandle(refreshed.getAccessToken().getClaims());
  assertFalse(two.toJson().contains(refreshed.getGrantValue()));assertFalse(refreshed.getAccessToken().getClaims().toJson().contains(refreshed.getGrantValue()));
  assertInstanceOf(OAuthRevocationResult.Succeeded.class,revoke(refreshedToken));
  assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  JsonObject inactive=json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,introspect(token)).getResponse());excludesGrantHandle(inactive);
  assertFalse(inactive.toJson().contains(checked.getGrantValue()));
  assertFalse(inactive.find("active").map(value -> ((com.revetsec.json.JsonBoolean) value).getValue()).orElseThrow());
 }
 @Test void checkedGrantHandleUsesThePublicRevocationConvention() {
  JsonObject response=issued();String token=response.find("access_token").map(value->((com.revetsec.json.JsonString)value).getValue()).orElseThrow();
  var checked=assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  this.server.revokeGrant(checked.getGrantValue());
  assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  assertFalse(json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,introspect(token)).getResponse())
   .find("active").map(value->((com.revetsec.json.JsonBoolean)value).getValue()).orElseThrow());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> initialPolicyCannotWidenOrChangeSubjectOrRefresh() {
  return Stream.of("subject","scope","resource","extra-resource","refresh","null","fault","denied","empty","narrowed").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();OAuthServerInteraction interaction=f.begin();var before=Map.copyOf(f.store.rows);
   f.override=(context,budget)->switch(which) {
    case "subject"->decision("different",Set.of("read"),false);
    case "scope"->decision("subject",Set.of("admin"),false);
    case "resource"->OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(Map.of("urn:wrong",Set.of("read"))).build();
    case "extra-resource"->OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(Map.of(RESOURCE,Set.of("read"),"urn:wrong",Set.of("read"))).build();
    case "denied"->OAuthAuthorizationDecision.deniedInstance();
    case "empty"->decision("subject",Set.of(),false);
    case "refresh"->decision("subject",Set.of("read"),true);
    default->decision("subject",Set.of("read"),false);
   };
   if(which.equals("null"))f.override=(context,budget)->invalidNullDecision();
   if(which.equals("fault"))f.policyFault=new IllegalStateException("sensitive app text");
   Executable complete=()->f.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read","write"),!which.equals("refresh")));
   if(Set.of("subject","scope","resource","extra-resource","refresh","null","fault").contains(which)) {
    boolean unavailable=Set.of("extra-resource","null","fault").contains(which);
    OAuthServerException failure=assertThrows(OAuthServerException.class,complete);
    if(unavailable)assertInstanceOf(OAuthServerTransportException.class,failure);else assertInstanceOf(OAuthServerConfigurationException.class,failure);
    assertEquals(unavailable?SERVICE_UNAVAILABLE:CONFIGURATION_INVALID,failure.getReason());assertNull(failure.getCause());assertEquals(before,f.store.rows);
   } else {
    OAuthAuthorizationResult result=f.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read","write"),true));
    if(which.equals("narrowed")) {assertInstanceOf(OAuthAuthorizationResult.Completed.class,result);assertEquals(Set.of("read","write"),f.contexts.get(0).getAuthorizedScopesByResource().get(RESOURCE));}
    else {OAuthServerResponse response=assertInstanceOf(OAuthAuthorizationResult.Denied.class,result).getResponse();assertTrue(response.getLocationWithCredentials().orElseThrow().toString().contains("error=access_denied"));}
   }
  }));
 }
 @SuppressWarnings("NullAway") private static @NonNull OAuthAuthorizationDecision invalidNullDecision() {return null;}
 @Test void uncertainApplicationBindingPreparationCannotAuthorizeIssuerGrant() {
  initialized();OAuthServerInteraction interaction=begin();Map<OAuthStoreKey,OAuthStoreEntry> before=Map.copyOf(this.store.rows);
  Map<String,String> candidateBindings=new LinkedHashMap<>();
  this.override=(context,budget)->{
   candidateBindings.putIfAbsent(context.getGrantValue(),"organization-a");
   throw new IllegalStateException("synthetic mapping outcome unknown");
  };
  OAuthServerTransportException failure=assertThrows(OAuthServerTransportException.class,
   ()->this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false)));
  assertEquals(SERVICE_UNAVAILABLE,failure.getReason());assertNull(failure.getCause());assertEquals(before,this.store.rows);
  assertEquals(1,candidateBindings.size());assertEquals(Set.of(this.contexts.get(0).getGrantValue()),candidateBindings.keySet());
  assertTrue(this.store.rows.keySet().stream().noneMatch(key->key.getKind()==OAuthStoreKey.Kind.GRANT||key.getKind()==OAuthStoreKey.Kind.CODE));
 }
 @Test void completionConflictReloadsClientAndPolicyInsteadOfReusingApproval() {
  initialized();OAuthServerInteraction interaction=begin();AtomicInteger calls=new AtomicInteger();Map<String,String> preparedBindings=new LinkedHashMap<>();
  this.override=(context,b)->{preparedBindings.putIfAbsent(context.getGrantValue(),"organization-a");calls.incrementAndGet();if(calls.get()==1)this.store.conflicts=1;return decision("subject",Set.of("read"),false);};
  var completed=assertInstanceOf(OAuthAuthorizationResult.Completed.class,
   this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false)));
  assertEquals(2,calls.get());String abandoned=this.contexts.get(0).getGrantValue(),committed=this.contexts.get(1).getGrantValue();assertNotEquals(abandoned,committed);
  assertEquals(Set.of(abandoned,committed),preparedBindings.keySet());
  String location=completed.getResponse().getLocationWithCredentials().orElseThrow().toString();
  String code=location.substring(location.indexOf("code=")+5,location.indexOf("&state="));
  JsonObject token=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(code)).getResponse());
  var checked=assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(
   bearer(token.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow()),RESOURCE));
  assertEquals(committed,checked.getGrantValue());assertNotEquals(abandoned,checked.getGrantValue());
  assertEquals("organization-a",preparedBindings.get(checked.getGrantValue()));assertTrue(preparedBindings.containsKey(abandoned));
 }
 @Test void trustedConsentContextCreatesBindingButCodeAndRefreshOnlyValidateIt() {
  record Binding(@NonNull String subject,@NonNull String client,@NonNull String resource,@NonNull String organization) {}
  initialized();Map<String,Binding> bindings=new LinkedHashMap<>();AtomicReference<@Nullable String> trustedOrganization=new AtomicReference<>();
  AtomicInteger prepared=new AtomicInteger(),validated=new AtomicInteger();
  this.override=(context,budget)->{
   Set<String> scopes=context.getAuthorizedScopesByResource().get(RESOURCE);
   if(scopes==null||!context.getAuthorizedScopesByResource().keySet().equals(Set.of(RESOURCE)))return OAuthAuthorizationDecision.deniedInstance();
   String organization=trustedOrganization.get();
   if(organization!=null){
    assertEquals("authorization_code",context.getGrantType());Binding candidate=new Binding(context.getSubject(),context.getClientId(),RESOURCE,organization);
    Binding existing=bindings.putIfAbsent(context.getGrantValue(),candidate);if(existing!=null&&!existing.equals(candidate))return OAuthAuthorizationDecision.deniedInstance();prepared.incrementAndGet();
   }else{
    Binding existing=bindings.get(context.getGrantValue());
    if(existing==null||!existing.subject().equals(context.getSubject())||!existing.client().equals(context.getClientId())||!existing.resource().equals(RESOURCE))return OAuthAuthorizationDecision.deniedInstance();
    validated.incrementAndGet();
   }
   return decision(context.getSubject(),scopes,context.isRefreshTokenPermitted());
  };
  trustedOrganization.set("organization-a");String firstCode;try{firstCode=code();}finally{trustedOrganization.set(null);}
  assertEquals(1,prepared.get());assertEquals(1,bindings.size());String firstHandle=this.contexts.get(0).getGrantValue();assertEquals("organization-a",requireNonNull(bindings.get(firstHandle)).organization());
  JsonObject first=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(firstCode)).getResponse());assertEquals(1,validated.get());assertEquals(1,prepared.get());
  JsonObject rotated=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first.find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow())).getResponse());
  assertEquals(2,validated.get());assertEquals(1,prepared.get());assertEquals(Set.of(firstHandle),bindings.keySet());

  trustedOrganization.set("organization-b");String secondCode;try{secondCode=code();}finally{trustedOrganization.set(null);}
  String secondHandle=this.contexts.get(3).getGrantValue();assertNotEquals(firstHandle,secondHandle);assertEquals(2,prepared.get());bindings.remove(secondHandle);
  assertInstanceOf(OAuthTokenResult.Rejected.class,redeem(secondCode));assertFalse(bindings.containsKey(secondHandle));assertEquals(2,prepared.get());
  bindings.remove(firstHandle);String currentRefresh=rotated.find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
  assertInstanceOf(OAuthTokenResult.Rejected.class,rotate(currentRefresh));assertFalse(bindings.containsKey(firstHandle));assertEquals(2,prepared.get());

  trustedOrganization.set("organization-c");String reassignmentCode;try{reassignmentCode=code();}finally{trustedOrganization.set(null);}
  String reassignmentHandle=this.contexts.get(this.contexts.size()-1).getGrantValue();
  assertEquals("organization-c",requireNonNull(bindings.get(reassignmentHandle)).organization());assertEquals(3,prepared.get());
  trustedOrganization.set("organization-d");try{assertInstanceOf(OAuthTokenResult.Rejected.class,redeem(reassignmentCode));}finally{trustedOrganization.set(null);}
  assertEquals("organization-c",requireNonNull(bindings.get(reassignmentHandle)).organization());assertEquals(3,prepared.get());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> consentBindingsAndReplayRejectWithoutRedirect() {
  return Stream.of("handle","browser","expired","completed","client-change","issuer-fence").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();var interaction=f.begin();String handle=interaction.getInteractionValue(),browser=BROWSER;
   if(which.equals("handle"))handle="B".repeat(42)+"A";
   if(which.equals("browser"))browser="B".repeat(42)+"A";
   if(which.equals("expired")){f.clock.time=NOW.plusSeconds(900); f.store.authorityNow=f.clock.time;}
   if(which.equals("completed"))assertInstanceOf(OAuthAuthorizationResult.Denied.class,f.server.completeAuthorizationResult(handle,browser,OAuthAuthorizationDecision.deniedInstance()));
   if(which.equals("client-change"))f.client=OAuthServerClientRegistration.withClientId("client").configurationVersion("v2").redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).build();
   if(which.equals("issuer-fence"))f.server.revokeAllGrants();
   var rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,f.server.resumeAuthorizationResult(handle,browser));assertTrue(rejected.getResponse().getLocationWithCredentials().isEmpty());
  }));
 }
 @Test void explicitConsentDenialDoesNotCallPolicyOrCreateGrant() {
  initialized();var interaction=begin();assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,this.server.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER));
  assertInstanceOf(OAuthAuthorizationResult.Denied.class,this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,OAuthAuthorizationDecision.deniedInstance()));assertTrue(this.contexts.isEmpty());
  assertTrue(this.store.rows.keySet().stream().noneMatch(k->k.getKind()==OAuthStoreKey.Kind.GRANT));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> unknownTransitionsNeverReleaseOrAutomaticallyRetry() {
  return Stream.of("initialize","begin","complete","redeem","validate","refresh","revoke","subject","issuer","grant","reseal").flatMap(which->Stream.of(false,true).map(after->test(which+after,()->{
   var f=new OAuthAuthorizationServerTests();String handle=null,code=null,token=null,refresh=null,grant=null;OAuthStoreKey key=null;
   if(!which.equals("initialize")) {f.initialized();key=f.store.rows.keySet().iterator().next();}
   if(which.equals("complete"))handle=f.begin().getInteractionValue();
   if(which.equals("redeem"))code=f.code();
   if(Set.of("validate","refresh","revoke","grant").contains(which)) {JsonObject one=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(f.code())).getResponse());token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();refresh=one.find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();grant=f.contexts.get(0).getGrantValue();}
   String h=handle,co=code,to=token,re=refresh,gr=grant;OAuthStoreKey k=key;
   f.store.unknownBefore=!after;f.store.unknownAfter=after;int commits=f.store.commits;
   if(which.equals("initialize"))assertEquals(OAuthStoreCommitStatus.UNKNOWN,f.server.initializeFreshIssuer().getStatus());
   else if(which.equals("reseal"))assertEquals(OAuthStoreCommitStatus.UNKNOWN,f.server.resealStoreEntry(requireNonNull(k)).getStatus());
   else {
    Executable operation=switch(which) {case "begin"->f::begin;case "complete"->()->f.server.completeAuthorizationResult(requireNonNull(h),BROWSER,decision("subject",Set.of("read"),true));case "redeem"->()->f.redeem(requireNonNull(co));case "validate"->()->f.server.validateAccessTokenResult(bearer(requireNonNull(to)),RESOURCE);case "refresh"->()->f.rotate(requireNonNull(re));case "revoke"->()->f.revoke(requireNonNull(to));case "subject"->()->f.server.revokeSubject("subject");case "issuer"->f.server::revokeAllGrants;default->()->f.server.revokeGrant(requireNonNull(gr));};
    OAuthServerStoreException failure=assertThrows(OAuthServerStoreException.class,operation);assertEquals(Set.of("complete","validate").contains(which)?STORE_UNAVAILABLE:COMMIT_OUTCOME_UNKNOWN,failure.getReason());assertFalse(failure.isTemporaryCondition());assertEquals(503,f.server.responseForFailure(failure).getStatusCode());
   }
   assertEquals(commits+1,f.store.commits);
  })));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> trustedRevocationsInvalidateSubsequentProofs() {
  return Stream.of("grant","subject","issuer","refresh-replay","code-replay").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();String code=f.code();JsonObject one=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(code)).getResponse());String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
   switch(which){case "grant"->f.server.revokeGrant(f.contexts.get(0).getGrantValue());case "subject"->f.server.revokeSubject("subject");case "issuer"->f.server.revokeAllGrants();case "code-replay"->assertInstanceOf(OAuthTokenResult.Rejected.class,f.redeem(code));default->{String refresh=one.find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();assertInstanceOf(OAuthTokenResult.Succeeded.class,f.rotate(refresh));f.afterGracePeriod();assertInstanceOf(OAuthTokenResult.Rejected.class,f.rotate(refresh));}}
   assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,f.server.validateAccessTokenResult(bearer(token),RESOURCE));
  }));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> m5RejectionPrecedesBackendAndOnlineAbsenceIsNotCached() {
  return Stream.of("malformed","wrong-issuer","wrong-audience","expired","missing-jti","oversize").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();JsonObject one=f.issued();String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
   if(which.equals("malformed"))token="malformed";
   else if(which.equals("oversize"))token="A".repeat(16385);
   else if(which.equals("expired")){f.clock.time=NOW.plusSeconds(331); f.store.authorityNow=f.clock.time;}
   else {String[] parts=token.split("\\.",-1);JsonObject original;
    try{original=(JsonObject)JsonCodec.parse(Base64.getUrlDecoder().decode(parts[1]),JsonLimits.jose(65536));}catch(com.revetsec.internal.json.JsonParseException e){throw new AssertionError(e);}
    JsonObject.Builder claims=JsonObject.builder();for(var member:original.getMembers().entrySet())if(!(member.getKey().equals("jti")&&which.equals("missing-jti")) && !(member.getKey().equals("iss")&&which.equals("wrong-issuer")) && !(member.getKey().equals("aud")&&which.equals("wrong-audience")))claims.put(member.getKey(),member.getValue());
    if(which.equals("wrong-issuer"))claims.put("iss","https://wrong.example");if(which.equals("wrong-audience"))claims.put("aud","urn:wrong");
    token=com.revetsec.jose.JwsSigner.fromRsaKeyPair(KEY.getPrivateKey(),KEY.getPublicKey(),JwsAlgorithm.RS256).toCompactSerialization("at+jwt","key",null,JsonCodec.toUtf8Bytes(claims.build()),Duration.ofSeconds(1));
   }
   int reads=f.store.reads;var result=assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,f.server.validateAccessTokenResult(bearer(token),RESOURCE));if(which.equals("expired"))assertTrue(f.store.reads>reads);else assertEquals(reads,f.store.reads);
   if(!which.equals("oversize"))assertTrue(result.getAccessTokenReason().isPresent());else assertEquals(MALFORMED_REQUEST,result.getReason());
  }));
 }
 @Test void proofAbsenceRequiresBarrierAndLaterRequestsObserveRevocation() {
  JsonObject one=issued();String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();OAuthStoreKey issuance=this.store.rows.keySet().stream().filter(k->k.getKind()==OAuthStoreKey.Kind.ACCESS_TOKEN).findFirst().orElseThrow();this.store.rows.remove(issuance);
  assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));assertEquals(2,requireNonNull(this.store.lastTransaction).getConditions().size());
 }
 @Test void originalBudgetIsSharedAcrossM5AndAuthoritativeCallbacks() {
  this.server=builder().totalDeadline(Duration.ofSeconds(1)).requestTimeout(Duration.ofSeconds(1)).build();JsonObject one=issued();String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
  this.clock.hook=()->{long end=System.nanoTime()+1_050_000_000L;while(System.nanoTime()<end)Thread.onSpinWait();};int reads=this.store.reads;
  OAuthServerException failure=assertThrows(OAuthServerException.class,()->this.server.validateAccessTokenResult(bearer(token),RESOURCE));assertEquals(reads,this.store.reads);assertTrue(Set.of(STORE_UNAVAILABLE,SERVICE_UNAVAILABLE).contains(failure.getReason()));
 }
 @Test void resealPreservesAuthorityRetentionAndUsesCAS() {
  JsonObject one=issued();String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();for(OAuthStoreKey key:List.copyOf(this.store.rows.keySet())) {OAuthStoreEntry old=requireNonNull(this.store.rows.get(key));assertEquals(OAuthStoreCommitStatus.COMMITTED,this.server.resealStoreEntry(key).getStatus());OAuthStoreEntry next=requireNonNull(this.store.rows.get(key));assertNotEquals(old.getVersion(),next.getVersion());assertEquals(old.getRetainUntil(),next.getRetainUntil());}
  assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));this.store.conflicts=1;assertEquals(OAuthStoreCommitStatus.CONFLICT,this.server.resealStoreEntry(this.store.rows.keySet().iterator().next()).getStatus());
  OAuthStoreKey absent=OAuthStoreFormat.key(OAuthStoreFormat.namespace(this.store.rows.keySet().iterator().next()),OAuthStoreKey.Kind.GRANT,"A".repeat(43));assertEquals(OAuthStoreCommitStatus.CONFLICT,this.server.resealStoreEntry(absent).getStatus());
 }
 @Test void ordinaryK64ResealPreservesCompleteAuthenticatedFactsForAllSevenGenuineKinds() {
  JsonObject tokens=issued();String token=tokens.find("access_token").map(value->((com.revetsec.json.JsonString)value).getValue()).orElseThrow();
  Set<OAuthStoreKey.Kind> expected=Set.of(OAuthStoreKey.Kind.ISSUER_STATE,OAuthStoreKey.Kind.SUBJECT_STATE,OAuthStoreKey.Kind.INTERACTION,OAuthStoreKey.Kind.CODE,OAuthStoreKey.Kind.GRANT,OAuthStoreKey.Kind.ACCESS_TOKEN,OAuthStoreKey.Kind.REFRESH_TOKEN);
  assertTrue(this.store.rows.size()==7&&this.store.rows.keySet().stream().map(OAuthStoreKey::getKind).collect(java.util.stream.Collectors.toSet()).equals(expected),"SC-MIG-08 complete seven-kind genuine inventory");
  byte[] oldMaterial=new byte[32],newMaterial=new byte[32];for(int i=0;i<32;i++){oldMaterial[i]=(byte)(i+1);newMaterial[i]=(byte)(i+33);}
  try {
   SealingKey oldKey=SealingKey.fromBase64("key",Base64.getEncoder().encodeToString(oldMaterial)),newKey=SealingKey.fromBase64("r".repeat(64),Base64.getEncoder().encodeToString(newMaterial));
   StateSealer retired=StateSealer.withActiveKey(newKey).build();
   this.server=builder().stateSealer(retired).build();Map<OAuthStoreKey,OAuthStoreEntry> original=Map.copyOf(this.store.rows);int commits=this.store.commits;
   assertThrows(OAuthServerStoreException.class,()->this.server.resealStoreEntry(original.keySet().iterator().next()));
   assertTrue(this.store.rows.equals(original)&&this.store.commits==commits,"SC-MIG-08 premature opening-key retirement preserves complete inventory");
   StateSealer overlap=StateSealer.withActiveKey(newKey).verificationKeys(List.of(oldKey)).build();
   OAuthStoreRecordCodecV2 oldCodec=new OAuthStoreRecordCodecV2(ISSUER,sealer(),3800,OAuthServerIngressLimits.fromDefaults(),255),newCodec=new OAuthStoreRecordCodecV2(ISSUER,overlap,3800,OAuthServerIngressLimits.fromDefaults(),255);
   this.server=builder().stateSealer(overlap).build();this.store.authorityNow=NOW.plusSeconds(2);this.clock.time=this.store.authorityNow;
   Set<OAuthStoreKey.Kind> seen=new java.util.HashSet<>();
   for(OAuthStoreKey key:List.copyOf(this.store.rows.keySet())) {
    Map<OAuthStoreKey,OAuthStoreEntry> before=Map.copyOf(this.store.rows);OAuthStoreEntry old=requireNonNull(before.get(key));var opened=oldCodec.open(old,this.clock);
    byte[] payload=opened.payload().toJson().getBytes(StandardCharsets.UTF_8),afterPayload=null,wire=null;
    try {
     assertTrue(this.server.resealStoreEntry(key).getStatus()==OAuthStoreCommitStatus.COMMITTED,"SC-MIG-08 ordinary K64 maintenance commits");
     OAuthStoreEntry next=requireNonNull(this.store.rows.get(key));var actual=newCodec.open(next,this.clock);afterPayload=actual.payload().toJson().getBytes(StandardCharsets.UTF_8);
     assertTrue(java.security.MessageDigest.isEqual(payload,afterPayload),"SC-MIG-08 complete authenticated payload bytes preserved");
     assertTrue(opened.floor().equals(actual.floor()),"SC-MIG-08 exact authenticated floor preserved");
     assertTrue(old.getKey().equals(next.getKey())&&old.getRetainUntil().equals(next.getRetainUntil()),"SC-MIG-08 exact address kind and retention preserved");
     assertTrue(!old.getVersion().equals(next.getVersion())&&next.getVersion().length()==43&&Base64.getUrlDecoder().decode(next.getVersion()).length==32,"SC-MIG-08 replacement version is fresh canonical nonce");
     OAuthStoreTransaction transaction=requireNonNull(this.store.lastTransaction);
     assertTrue(transaction.getConditions().stream().anyMatch(c->c.getKey().equals(key)&&c.getExpectedVersion().equals(Optional.of(old.getVersion()))),"SC-MIG-08 exact prior version predicate submitted");
     assertTrue(transaction.getMutations().size()==1&&transaction.getMutations().get(0).getKey().equals(key)&&transaction.getMutations().get(0).getEntry().orElseThrow()==next,"SC-MIG-08 exactly one prepared replacement submitted");
     assertTrue(before.keySet().equals(this.store.rows.keySet())&&before.entrySet().stream().allMatch(e->e.getKey().equals(key)||this.store.rows.get(e.getKey())==e.getValue()),"SC-MIG-08 every unselected retained row stays exact");
     wire=Base64.getUrlDecoder().decode(next.toSealedForm());assertTrue(wire.length>66&&(wire[0]&255)==1&&(wire[1]&255)==64&&new String(wire,2,64,StandardCharsets.US_ASCII).equals("r".repeat(64)),"SC-MIG-08 actual output uses K64 within complete cap");
     assertTrue(next.toSealedForm().getBytes(StandardCharsets.UTF_8).length<=3800,"SC-MIG-08 actual whole-byte output respects declared cap");seen.add(key.getKind());
    } finally {java.util.Arrays.fill(payload,(byte)0);if(afterPayload!=null)java.util.Arrays.fill(afterPayload,(byte)0);if(wire!=null)java.util.Arrays.fill(wire,(byte)0);}
   }
   assertTrue(seen.equals(expected),"SC-MIG-08 every retained issuer kind receives ordinary maintenance");
   this.server=builder().stateSealer(retired).build();assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  } finally {java.util.Arrays.fill(oldMaterial,(byte)0);java.util.Arrays.fill(newMaterial,(byte)0);}
 }
 @Test void resealCannotCommitAcrossAnIssuerFenceAdvance() {
  issued();OAuthStoreKey access=this.store.rows.keySet().stream()
   .filter(key->key.getKind()==OAuthStoreKey.Kind.ACCESS_TOKEN).findFirst().orElseThrow();
  OAuthStoreEntry original=requireNonNull(this.store.rows.get(access));
  this.store.beforeCommit=this.server::revokeAllGrants;
  assertEquals(OAuthStoreCommitStatus.CONFLICT,this.server.resealStoreEntry(access).getStatus());
  assertSame(original,this.store.rows.get(access));
 }
 @Test void resealRejectsAuthenticatedButMalformedPermanentFencePayload() {
  issued();OAuthStoreKey subject=this.store.rows.keySet().stream()
   .filter(key->key.getKind()==OAuthStoreKey.Kind.SUBJECT_STATE).findFirst().orElseThrow();
  OAuthStoreEntry old=requireNonNull(this.store.rows.get(subject));
  OAuthStoreRecordCodec codec=new OAuthStoreRecordCodec(ISSUER,sealer(),3800);
  this.store.rows.put(subject,IssuerTestRecords.seal(codec,subject,old.getRetainUntil(),"{}"));
  OAuthServerStoreException failure=assertThrows(OAuthServerStoreException.class,
   ()->this.server.resealStoreEntry(subject).getStatus());
  assertEquals(STORE_CORRUPT,failure.getReason());
 }
 @Test void authorizationBeginCannotReleaseAnInteractionAfterItsCommitExpiry() {
  initialized();int size=this.store.rows.size();this.store.beforeCommit=()->{this.clock.time=NOW.plusSeconds(900);this.store.authorityNow=this.clock.time;};
  var rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,this.server.beginAuthorizationResult("GET",query(),new byte[0],Map.of(),BROWSER));
  assertEquals(INTERACTION_EXPIRED,rejected.getReason());assertEquals(size,this.store.rows.size());
 }
 @Test void malformedBrowserBindingDoesNotCallTheApplicationClientRepository() {
  AtomicInteger lookups=new AtomicInteger();
  this.server=builder().clientRepository((id,budget)->{lookups.incrementAndGet();return Optional.of(this.client);}).build();
  OAuthAuthorizationResult.Rejected rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,
   this.server.beginAuthorizationResult("GET",query(),new byte[0],Map.of(),"invalid"));
  assertEquals(MALFORMED_REQUEST,rejected.getReason());
  assertEquals(0,lookups.get());
  assertTrue(this.store.rows.isEmpty());
 }
 @Test void authorizationClientLookupBarrierRetainsTheInteractionExpiry() {
  initialized();OAuthServerInteraction interaction=begin();
  this.store.beforeCommit=()->{this.clock.time=NOW.plusSeconds(900); this.store.authorityNow=this.clock.time;};
  OAuthAuthorizationResult.Rejected rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,
   this.server.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER));
  assertEquals(INTERACTION_EXPIRED,rejected.getReason());
 }
 @Test void authorizationResumeBarrierRetainsTheInteractionExpiry() {
  initialized();OAuthServerInteraction interaction=begin();
  this.server=builder().clientRepository((id,budget)->{
   this.store.beforeCommit=()->{this.clock.time=NOW.plusSeconds(900); this.store.authorityNow=this.clock.time;};
   return Optional.of(this.client);
  }).build();
  OAuthAuthorizationResult.Rejected rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,
   this.server.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER));
  assertEquals(INTERACTION_EXPIRED,rejected.getReason());
 }
 @Test void authorizationDenialCannotCommitAfterItsInteractionExpiry() {
  initialized();OAuthServerInteraction interaction=begin();
  this.server=builder().clientRepository((id,budget)->{
   this.store.beforeCommit=()->{this.clock.time=NOW.plusSeconds(900); this.store.authorityNow=this.clock.time;};
   return Optional.of(this.client);
  }).build();
  OAuthAuthorizationResult.Rejected rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,
   this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,
    OAuthAuthorizationDecision.deniedInstance()));
  assertEquals(INTERACTION_EXPIRED,rejected.getReason());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> missingOrCorruptPermanentStateNeverInitializesOnTraffic() {
  return Stream.of("issuer","subject","corrupt","warm-up").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();JsonObject one=f.issued();String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();int size=f.store.rows.size();
   OAuthStoreKey key=f.store.rows.keySet().stream().filter(k->k.getKind()==(which.equals("subject")?OAuthStoreKey.Kind.SUBJECT_STATE:OAuthStoreKey.Kind.ISSUER_STATE)).findFirst().orElseThrow();
   if(which.equals("corrupt")){OAuthStoreEntry old=requireNonNull(f.store.rows.get(key));f.store.rows.put(key,OAuthStoreEntry.fromStoredForm(key,old.getVersion(),old.getRetainUntil(),"corrupt"));}else f.store.rows.remove(key);
   Executable operation=which.equals("warm-up")?f.server::warmUp:()->f.server.validateAccessTokenResult(bearer(token),RESOURCE);
   OAuthServerStoreException failure=assertThrows(OAuthServerStoreException.class,operation);assertEquals(which.equals("subject")||which.equals("corrupt")?STORE_CORRUPT:STORE_UNAVAILABLE,failure.getReason());assertEquals(size-(which.equals("corrupt")?0:1),f.store.rows.size());
  }));
 }
 @Test void metadataJwksAndWarmUpUseConfiguredAuthorityAndDoNotFetchClients() {
  initialized();this.server.warmUp();JsonObject metadata=json(this.server.metadataResponse("GET"));assertEquals(ISSUER,metadata.find("issuer").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow());assertTrue(metadata.getMembers().containsKey("revocation_endpoint"));
  assertEquals(0,this.server.metadataResponse("HEAD").toHttpBodyWithCredentials().length);assertEquals(405,this.server.metadataResponse("POST").getStatusCode());
  assertTrue(json(this.server.jwksResponse("GET")).getMembers().containsKey("keys"));assertEquals(0,this.server.jwksResponse("HEAD").toHttpBodyWithCredentials().length);assertEquals(405,this.server.jwksResponse("DELETE").getStatusCode());
  assertEquals(ISSUER,this.server.getIssuer());assertEquals(URI.create(ISSUER+"/authorize"),this.server.getAuthorizationEndpoint().orElseThrow());assertEquals(URI.create(ISSUER+"/token"),this.server.getTokenEndpoint());assertEquals(URI.create(ISSUER+"/jwks"),this.server.getJwksEndpoint());assertEquals(URI.create(ISSUER+"/revoke"),this.server.getRevocationEndpoint().orElseThrow());assertEquals(URI.create(ISSUER+"/introspect"),this.server.getIntrospectionEndpoint().orElseThrow());
  assertEquals("OAuthAuthorizationServer{<redacted>}",this.server.toString());assertEquals("OAuthAuthorizationServer.Builder{<redacted>}",builder().toString());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> publicIngressRejectsBeforeAnyApplicationLookup() {
  return Stream.of("method","body","query","duplicate","encoding","mime","charset","query-credential","unknown-grant","basic","unknown-client").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();String method=which.equals("method")?"GET":"POST",query=which.equals("query")?"a".repeat(16385):which.equals("query-credential")?"client_id=client":null;
   String form=which.equals("unknown-grant")?"grant_type=password":which.equals("duplicate")?"client_id=x&client_id=x":"grant_type=authorization_code&client_id=unknown&resource="+encode(RESOURCE)+"&code=bad&code_verifier="+VERIFIER;
   Map<String,List<String>> h=new LinkedHashMap<>(headers());if(which.equals("encoding"))h.put("Content-Encoding",List.of("gzip"));if(which.equals("mime"))h.put("Content-Type",List.of("text/plain"));if(which.equals("charset"))h.put("Content-Type",List.of("application/x-www-form-urlencoded;charset=iso-8859-1"));if(which.equals("basic"))h.put("Authorization",List.of("Basic malformed"));
   byte[] body=which.equals("body")?new byte[16385]:bytes(form);var rejected=assertInstanceOf(OAuthTokenResult.Rejected.class,f.server.tokenResult(method,query,body,h));assertTrue(rejected.getResponse().getLocationWithCredentials().isEmpty());assertEquals(which.equals("method")?405:400,rejected.getResponse().getStatusCode());assertEquals(0,f.store.reads);
  }));
 }
 @Test @SuppressWarnings("NullAway") // Deliberate null trusted plumbing contract cases.
 void headerBoundsAndNullPlumbingHaveDifferentContracts() {
  var rejected=assertInstanceOf(OAuthAuthorizationResult.Rejected.class,this.server.beginAuthorizationResult("GET",query(),new byte[0],Map.of("X-Large",List.of("a".repeat(16385))),BROWSER));assertEquals(MALFORMED_REQUEST,rejected.getReason());
  assertThrows(NullPointerException.class,()->this.server.tokenResult(null,null,new byte[0],Map.of()));assertThrows(NullPointerException.class,()->this.server.resumeAuthorizationResult(null,BROWSER));assertThrows(NullPointerException.class,()->this.server.completeAuthorizationResult(BROWSER,BROWSER,null));assertThrows(NullPointerException.class,()->this.server.validateAccessTokenResult(null,RESOURCE));assertThrows(IllegalArgumentException.class,()->this.server.validateAccessTokenResult(bearer("malformed"),"urn:unknown"));
 }
 @Test void refreshDisabledAndOptionalRoutesAreConcreteConfigurationChoices() {
  this.server=builder().refreshTokensEnabled(null).revocationEndpoint(null).introspectionEndpoint(null).build();assertTrue(this.server.getRevocationEndpoint().isEmpty());assertTrue(this.server.getIntrospectionEndpoint().isEmpty());
  assertThrows(IllegalStateException.class,()->revoke("unknown"));assertThrows(IllegalStateException.class,()->introspect("unknown"));
  assertEquals(UNSUPPORTED_GRANT_TYPE,assertInstanceOf(OAuthTokenResult.Rejected.class,rotate("rsr1_"+BROWSER)).getReason());
  assertThrows(IllegalStateException.class,()->builder().revocationEndpoint(null).build());
 }
 @Test void optionalRoutesMustShareTheIssuerAuthority() {
  assertThrows(IllegalArgumentException.class,()->builder()
   .revocationEndpoint(URI.create("https://other.example/revoke")).build());
  assertThrows(IllegalArgumentException.class,()->builder()
   .introspectionEndpoint(URI.create("https://other.example/introspect")).build());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> builderRequiredNullsAreMissingRatherThanFallbacks() {
  Map<String,Function<OAuthAuthorizationServer.@NonNull Builder,OAuthAuthorizationServer.@NonNull Builder>> clear=Map.of("authorization",b->b.authorizationEndpoint(null),"token",b->b.tokenEndpoint(null),"jwks",b->b.jwksEndpoint(null),"clients",b->b.clientRepository(null),"store",b->b.store(null),"keys",b->b.signingKeys(null),"sealer",b->b.stateSealer(null),"resources",b->b.resources(null),"policy",b->b.grantPolicy(null));
  return clear.entrySet().stream().map(e->test(e.getKey(),()->{var f=new OAuthAuthorizationServerTests();var b=f.builder();b=e.getValue().apply(b);assertThrows(IllegalStateException.class,b::build);}));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> issuerDiagnosticNamesEachMissingRequiredSetting() {
  Map<ConfigurationDiagnostic,Function<OAuthAuthorizationServer.@NonNull Builder,OAuthAuthorizationServer.@NonNull Builder>> clear=Map.of(
   ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED,b->b.authorizationEndpoint(null),
   ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_REQUIRED,b->b.tokenEndpoint(null),
   ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_REQUIRED,b->b.jwksEndpoint(null),
   ConfigurationDiagnostic.OAUTH_CLIENT_REPOSITORY_REQUIRED,b->b.clientRepository(null),
   ConfigurationDiagnostic.OAUTH_STORE_REQUIRED,b->b.store(null),
   ConfigurationDiagnostic.OAUTH_SIGNING_KEYS_REQUIRED,b->b.signingKeys(null),
   ConfigurationDiagnostic.OAUTH_STATE_SEALER_REQUIRED,b->b.stateSealer(null),
   ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED,b->b.grantPolicy(null),
   ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED,b->b.resources(null));
  return clear.entrySet().stream().map(e->test(e.getKey().name(),()->{
   var fixture=new OAuthAuthorizationServerTests();var configured=e.getValue().apply(fixture.builder());
   assertEquals(List.of(e.getKey()),configured.configurationDiagnostics());
   assertThrows(IllegalStateException.class,configured::build);
  }));
 }
 @Test void issuerConfigurationDiagnosticsAggregateMissingFieldsWithoutCallbacks() {
  var empty=OAuthAuthorizationServer.withIssuer(ISSUER);
  assertEquals(List.of(
   ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED,
   ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_REQUIRED,
   ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_REQUIRED,
   ConfigurationDiagnostic.OAUTH_CLIENT_REPOSITORY_REQUIRED,
   ConfigurationDiagnostic.OAUTH_STORE_REQUIRED,
   ConfigurationDiagnostic.OAUTH_SIGNING_KEYS_REQUIRED,
   ConfigurationDiagnostic.OAUTH_STATE_SEALER_REQUIRED,
   ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED,
   ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED),empty.configurationDiagnostics());
  assertThrows(UnsupportedOperationException.class,()->empty.configurationDiagnostics().clear());
  assertThrows(IllegalStateException.class,empty::build);
  var configured=builder().allowLocalhostAnyPortRedirects(true).observer(new OAuthServerObserver(){
   @Override public void didEnableLocalhostAnyPortRedirects(){throw new AssertionError("observer called during inspection");}
  });
  assertTrue(configured.configurationDiagnostics().isEmpty());
  assertTrue(configured.configurationDiagnostics().isEmpty());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> issuerDiagnosticNamesEachInvalidNumericSetting() {
  return Stream.of("authorizationInteractionLifetime","authorizationCodeLifetime","accessTokenLifetime","refreshTokenIdleLifetime","refreshTokenAbsoluteLifetime","clockSkew","totalDeadline","requestTimeout","publicMetadataHttpCacheMaxAge","maximumRequestBodyBytes","maximumRawQueryLength","maximumHeaderBytes","maximumResponseBodyBytes","maximumStoreRecordBytes","maximumStoreCommitAttempts","maximumResources","maximumRedirectUris","maximumScopesPerResource","maximumScopeLength","maximumStateLength","maximumClientIdLength","maximumSubjectLength").flatMap(name->Stream.of("below","above").map(bound->test("diagnostic-"+name+'-'+bound,()->{
   var fixture=new OAuthAuthorizationServerTests();var configured=fixture.builder();boolean duration=!name.startsWith("maximum");
   Object invalid=duration?(bound.equals("below")?Duration.ofNanos(-1):Duration.ofDays(366)):(bound.equals("below")?Integer.MIN_VALUE:Integer.MAX_VALUE);
   var setter=OAuthAuthorizationServer.Builder.class.getMethod(name,duration?Duration.class:Integer.class);
   assertSame(configured,setter.invoke(configured,invalid));
   String code="OAUTH_"+name.replaceAll("([a-z])([A-Z])","$1_$2").toUpperCase(java.util.Locale.ROOT)+"_INVALID";
   assertEquals(List.of(ConfigurationDiagnostic.valueOf(code)),configured.configurationDiagnostics());
   assertThrows(IllegalArgumentException.class,configured::build);
   assertSame(configured,setter.invoke(configured,new Object[]{null}));
   assertTrue(configured.configurationDiagnostics().isEmpty());
   assertNotNull(configured.build());
  })));
 }
 @Test void issuerDiagnosticsCollectIndependentConflictsAndRedactValues() {
  var configured=builder().revocationEndpoint(null)
   .tokenEndpoint(URI.create("https://secret-other.example/token"))
   .authorizationInteractionLifetime(Duration.ofMinutes(1))
   .authorizationCodeLifetime(Duration.ofMinutes(10))
   .totalDeadline(Duration.ofSeconds(1)).requestTimeout(Duration.ofSeconds(30))
   .accessTokenLifetime(Duration.ofMinutes(1)).clockSkew(Duration.ofMinutes(1))
   .maximumStoreRecordBytes(3801).maximumScopesPerResource(1);
  List<ConfigurationDiagnostic> issues=configured.configurationDiagnostics();
  assertEquals(List.of(
   ConfigurationDiagnostic.OAUTH_REFRESH_REQUIRES_REVOCATION_ENDPOINT,
   ConfigurationDiagnostic.OAUTH_REQUEST_TIMEOUT_EXCEEDS_DEADLINE,
   ConfigurationDiagnostic.OAUTH_CODE_LIFETIME_EXCEEDS_INTERACTION,
   ConfigurationDiagnostic.OAUTH_CLOCK_SKEW_EXCEEDS_HALF_ACCESS,
   ConfigurationDiagnostic.OAUTH_STORE_RECORD_EXCEEDS_SEALER,
   ConfigurationDiagnostic.OAUTH_RESOURCES_INVALID,
   ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID),issues);
  assertEquals(issues,configured.configurationDiagnostics());
  for(ConfigurationDiagnostic issue:issues){
   String text=issue+issue.getFieldCode()+issue.getReasonCode()+issue.getMessage()+issue.getDocumentationReference();
   assertFalse(text.contains("secret-other.example"));assertFalse(text.contains(ISSUER));
  }
  assertThrows(IllegalStateException.class,configured::build);
 }
 @Test void issuerDiagnosticsGiveSingletonConstructionParityForRemainingCombinationRules() {
  assertDiagnosticBuildParity(builder().revocationEndpoint(null),
   ConfigurationDiagnostic.OAUTH_REFRESH_REQUIRES_REVOCATION_ENDPOINT,IllegalStateException.class);
  assertDiagnosticBuildParity(builder().totalDeadline(Duration.ofSeconds(1)).requestTimeout(Duration.ofSeconds(2)),
   ConfigurationDiagnostic.OAUTH_REQUEST_TIMEOUT_EXCEEDS_DEADLINE,IllegalArgumentException.class);
  assertDiagnosticBuildParity(builder().authorizationInteractionLifetime(Duration.ofMinutes(1))
   .authorizationCodeLifetime(Duration.ofMinutes(2)),
   ConfigurationDiagnostic.OAUTH_CODE_LIFETIME_EXCEEDS_INTERACTION,IllegalArgumentException.class);
  assertDiagnosticBuildParity(builder().accessTokenLifetime(Duration.ofSeconds(30)).clockSkew(Duration.ofSeconds(16)),
   ConfigurationDiagnostic.OAUTH_CLOCK_SKEW_EXCEEDS_HALF_ACCESS,IllegalArgumentException.class);
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> issuerDiagnosticsCoverEveryConfiguredRoute() {
  Map<ConfigurationDiagnostic,Function<OAuthAuthorizationServer.@NonNull Builder,OAuthAuthorizationServer.@NonNull Builder>> invalid=Map.of(
   ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_INVALID,b->b.authorizationEndpoint(URI.create("https://other.example/authorize")),
   ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID,b->b.tokenEndpoint(URI.create("https://other.example/token")),
   ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_INVALID,b->b.jwksEndpoint(URI.create("https://other.example/jwks")),
   ConfigurationDiagnostic.OAUTH_REVOCATION_ENDPOINT_INVALID,b->b.revocationEndpoint(URI.create("https://other.example/revoke")),
   ConfigurationDiagnostic.OAUTH_INTROSPECTION_ENDPOINT_INVALID,b->b.introspectionEndpoint(URI.create("https://other.example/introspect")));
  return invalid.entrySet().stream().map(e->test(e.getKey().name(),()->{
   var fixture=new OAuthAuthorizationServerTests();var configured=e.getValue().apply(fixture.builder());
   assertEquals(List.of(e.getKey()),configured.configurationDiagnostics());
   assertEquals(List.of(e.getKey()),configured.configurationDiagnostics());
   assertThrows(IllegalArgumentException.class,configured::build);
  }));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> issuerDiagnosticsAttributeEveryDuplicateRouteToCanonicalLaterRoute() {
  List<Map.Entry<ConfigurationDiagnostic,BiFunction<OAuthAuthorizationServer.Builder,URI,OAuthAuthorizationServer.Builder>>> routes=List.of(
   Map.entry(ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_INVALID,(b,u)->b.authorizationEndpoint(u)),
   Map.entry(ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID,(b,u)->b.tokenEndpoint(u)),
   Map.entry(ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_INVALID,(b,u)->b.jwksEndpoint(u)),
   Map.entry(ConfigurationDiagnostic.OAUTH_REVOCATION_ENDPOINT_INVALID,(b,u)->b.revocationEndpoint(u)),
   Map.entry(ConfigurationDiagnostic.OAUTH_INTROSPECTION_ENDPOINT_INVALID,(b,u)->b.introspectionEndpoint(u)));
  return java.util.stream.IntStream.range(0,routes.size()).boxed().flatMap(first->
   java.util.stream.IntStream.range(first+1,routes.size()).mapToObj(second->test(
    routes.get(first).getKey().name()+"-then-"+routes.get(second).getKey().name(),()->{
     URI collision=URI.create(ISSUER+"/collision");var fixture=new OAuthAuthorizationServerTests();
     var configured=routes.get(second).getValue().apply(routes.get(first).getValue().apply(fixture.builder(),collision),collision);
     assertEquals(List.of(routes.get(second).getKey()),configured.configurationDiagnostics());
     assertThrows(IllegalArgumentException.class,configured::build);
     var reverse=routes.get(first).getValue().apply(routes.get(second).getValue().apply(fixture.builder(),collision),collision);
     assertEquals(List.of(routes.get(second).getKey()),reverse.configurationDiagnostics());
     assertSame(configured,routes.get(second).getValue().apply(configured,URI.create(ISSUER+"/fixed-"+second)));
     assertTrue(configured.configurationDiagnostics().isEmpty());
     assertNotNull(configured.build());
    })));
 }
 @Test void issuerDiagnosticsCoverRefreshLifetimeDependenciesAndConstructionParity() {
  var accessExceedsIdle=builder().accessTokenLifetime(Duration.ofMinutes(15))
   .refreshTokenIdleLifetime(Duration.ofMinutes(5));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_ACCESS_LIFETIME_EXCEEDS_IDLE),
   accessExceedsIdle.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,accessExceedsIdle::build);

  var idleExceedsAbsolute=builder().refreshTokenIdleLifetime(Duration.ofDays(7))
   .refreshTokenAbsoluteLifetime(Duration.ofHours(1));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_IDLE_LIFETIME_EXCEEDS_ABSOLUTE),
   idleExceedsAbsolute.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,idleExceedsAbsolute::build);

  var disabledAccessConflict=builder().refreshTokensEnabled(false).revocationEndpoint(null)
   .accessTokenLifetime(Duration.ofMinutes(15)).refreshTokenIdleLifetime(Duration.ofMinutes(5));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_ACCESS_LIFETIME_EXCEEDS_IDLE),
   disabledAccessConflict.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,disabledAccessConflict::build);

  var disabledAbsoluteConflict=builder().refreshTokensEnabled(false).revocationEndpoint(null)
   .refreshTokenIdleLifetime(Duration.ofDays(7)).refreshTokenAbsoluteLifetime(Duration.ofHours(1));
  assertTrue(disabledAbsoluteConflict.configurationDiagnostics().isEmpty());
  assertNotNull(disabledAbsoluteConflict.build());
 }
 @Test void issuerDiagnosticsSuppressOnlyChecksDependentOnInvalidParentSettings() {
  var timing=builder().authorizationInteractionLifetime(Duration.ofNanos(-1))
   .authorizationCodeLifetime(Duration.ofMinutes(10)).accessTokenLifetime(Duration.ofNanos(-1))
   .refreshTokenIdleLifetime(Duration.ofMinutes(5)).clockSkew(Duration.ofSeconds(60))
   .totalDeadline(Duration.ofNanos(-1)).requestTimeout(Duration.ofSeconds(30));
  assertEquals(List.of(
   ConfigurationDiagnostic.OAUTH_AUTHORIZATION_INTERACTION_LIFETIME_INVALID,
   ConfigurationDiagnostic.OAUTH_ACCESS_TOKEN_LIFETIME_INVALID,
   ConfigurationDiagnostic.OAUTH_TOTAL_DEADLINE_INVALID),timing.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,timing::build);

  var resourceParent=builder().maximumScopesPerResource(Integer.MIN_VALUE);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_MAXIMUM_SCOPES_PER_RESOURCE_INVALID),
   resourceParent.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,resourceParent::build);

  var sealerParent=builder().maximumStoreRecordBytes(Integer.MIN_VALUE);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_MAXIMUM_STORE_RECORD_BYTES_INVALID),
   sealerParent.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,sealerParent::build);
 }
 @Test void issuerDiagnosticsDeferDependentChecksUntilRequiredParentsAreRepaired() {
  var resourcesParent=builder().resources(null).maximumScopesPerResource(1);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED),resourcesParent.configurationDiagnostics());
  assertThrows(IllegalStateException.class,resourcesParent::build);
  assertSame(resourcesParent,resourcesParent.resources(resources()));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_RESOURCES_INVALID),resourcesParent.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,resourcesParent::build);

  var sealerParent=builder().stateSealer(null).maximumStoreRecordBytes(3801);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_STATE_SEALER_REQUIRED),sealerParent.configurationDiagnostics());
  assertThrows(IllegalStateException.class,sealerParent::build);
  assertSame(sealerParent,sealerParent.stateSealer(sealer()));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_STORE_RECORD_EXCEEDS_SEALER),
   sealerParent.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,sealerParent::build);
 }
 @Test void issuerDiagnosticSnapshotsAndCrossFamilyPrecedenceSurviveOrderedRepair() {
  AtomicInteger callbacks=new AtomicInteger();
  OAuthClientMetadataPolicy enabled=OAuthClientMetadataPolicy.fromAddressResolverAndCache((host,budget)->{
   callbacks.incrementAndGet();throw new AssertionError("resolver called during inspection");
  },new OAuthClientMetadataCache(){
   @Override public @NonNull Optional<@NonNull OAuthClientMetadataCacheEntry> read(
     @NonNull OAuthClientMetadataCacheKey key,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("cache read during inspection");}
   @Override public @NonNull Boolean compareAndSet(@NonNull OAuthClientMetadataCacheKey key,@Nullable String expectedVersion,
     @Nullable OAuthClientMetadataCacheEntry replacement,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("cache write during inspection");}
  });
  Runtime.Version old=Runtime.Version.parse("17.0.2");
  var configured=builder().clientRepository(null).revocationEndpoint(null)
   .requestTimeout(Duration.ofNanos(-1)).maximumScopesPerResource(1)
   .tokenEndpoint(URI.create("https://other.example/token")).clientMetadataPolicy(enabled);
  List<ConfigurationDiagnostic> publicSnapshot=configured.configurationDiagnostics();
  assertEquals(5,publicSnapshot.size());
  List<ConfigurationDiagnostic> initial=diagnosticsForRuntime(configured,old);
  assertEquals(List.of(
   ConfigurationDiagnostic.OAUTH_CLIENT_REPOSITORY_REQUIRED,
   ConfigurationDiagnostic.OAUTH_REFRESH_REQUIRES_REVOCATION_ENDPOINT,
   ConfigurationDiagnostic.OAUTH_REQUEST_TIMEOUT_INVALID,
   ConfigurationDiagnostic.OAUTH_RESOURCES_INVALID,
   ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID,
   ConfigurationDiagnostic.OAUTH_CLIENT_METADATA_RUNTIME_INCOMPATIBLE),initial);
  assertThrows(UnsupportedOperationException.class,initial::clear);
  assertThrows(IllegalStateException.class,()->constructForRuntime(configured,old));

  assertSame(configured,configured.clientRepository((id,budget)->Optional.empty()));
  List<ConfigurationDiagnostic> afterRequired=diagnosticsForRuntime(configured,old);
  assertEquals(initial.subList(1,initial.size()),afterRequired);
  assertThrows(IllegalStateException.class,()->constructForRuntime(configured,old));
  assertSame(configured,configured.revocationEndpoint(URI.create(ISSUER+"/revoke")));
  assertThrows(IllegalArgumentException.class,()->constructForRuntime(configured,old));
  assertSame(configured,configured.requestTimeout(null));
  assertThrows(IllegalArgumentException.class,()->constructForRuntime(configured,old));
  assertSame(configured,configured.maximumScopesPerResource(null));
  assertThrows(IllegalArgumentException.class,()->constructForRuntime(configured,old));
  assertSame(configured,configured.tokenEndpoint(URI.create(ISSUER+"/token")));
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_CLIENT_METADATA_RUNTIME_INCOMPATIBLE),
   diagnosticsForRuntime(configured,old));
  assertThrows(IllegalStateException.class,()->constructForRuntime(configured,old));
  assertSame(configured,configured.acknowledgeUnpatchedRuntime(true));
  assertTrue(diagnosticsForRuntime(configured,old).isEmpty());
  assertNotNull(constructForRuntime(configured,old));
  assertEquals(5,publicSnapshot.size());
  assertEquals(6,initial.size());
  assertEquals(5,afterRequired.size());
  assertEquals(0,callbacks.get());
 }
 @Test void issuerDiagnosticsCoverCimdRuntimeFloorWithoutResolverOrCacheCallbacks() {
  AtomicInteger callbacks=new AtomicInteger();
  OAuthClientMetadataPolicy enabled=OAuthClientMetadataPolicy.fromAddressResolverAndCache((host,budget)->{
   callbacks.incrementAndGet();throw new AssertionError("resolver called during inspection");
  },new OAuthClientMetadataCache(){
   @Override public @NonNull Optional<@NonNull OAuthClientMetadataCacheEntry> read(
     @NonNull OAuthClientMetadataCacheKey key,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("cache read during inspection");}
   @Override public @NonNull Boolean compareAndSet(@NonNull OAuthClientMetadataCacheKey key,@Nullable String expectedVersion,
     @Nullable OAuthClientMetadataCacheEntry replacement,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("cache write during inspection");}
  });
  Runtime.Version old=Runtime.Version.parse("17.0.2");
  var configured=builder().clientMetadataPolicy(enabled);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_CLIENT_METADATA_RUNTIME_INCOMPATIBLE),
   diagnosticsForRuntime(configured,old));
  assertThrows(IllegalStateException.class,()->constructForRuntime(configured,old));
  assertTrue(diagnosticsForRuntime(configured.acknowledgeUnpatchedRuntime(true),old).isEmpty());
  assertTrue(diagnosticsForRuntime(configured.acknowledgeUnpatchedRuntime(false),Runtime.Version.parse("17.0.3")).isEmpty());
  assertEquals(0,callbacks.get());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> builderEndpointAuthorityIsNeverInferredOrRelaxed() {
  return Stream.of("https://wrong.example/token","http://issuer.example/token","https://issuer.example/token?x=1","https://issuer.example/token#x","https://u@issuer.example/token","https://issuer.example:0/token",ISSUER+"/authorize").map(uri->test(uri,()->{
   var configured=builder().tokenEndpoint(URI.create(uri));
   assertTrue(configured.configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_INVALID));
   assertThrows(IllegalArgumentException.class,configured::build);
  }));
 }
 @Test @SuppressWarnings("NullAway") // Deliberate null factory argument and resource element.
 void primaryIssuerAndConfiguredResourceSnapshotsArePure() {
  assertThrows(NullPointerException.class,()->OAuthAuthorizationServer.withIssuer(null));for(String issuer:List.of("relative","https://user@issuer.example","https://issuer.example?q=1","https://issuer.example#x","http://localhost/issuer"))assertThrows(IllegalArgumentException.class,()->OAuthAuthorizationServer.withIssuer(issuer));
  assertThrows(IllegalArgumentException.class,()->builder().resources(Map.of()));
  Map<String,Set<String>> mutable=new LinkedHashMap<>(resources());var resourceBuilder=builder().resources(mutable);mutable.clear();
  Map<String,Set<String>> nullScopes=new LinkedHashMap<>();Set<String> scopesWithNull=new java.util.LinkedHashSet<>();scopesWithNull.add(null);nullScopes.put(RESOURCE,scopesWithNull);
  assertThrows(IllegalArgumentException.class,()->resourceBuilder.resources(Map.of()));
  assertThrows(NullPointerException.class,()->resourceBuilder.resources(nullScopes));
  assertTrue(resourceBuilder.configurationDiagnostics().isEmpty());assertNotNull(resourceBuilder.build());
  AtomicInteger callbacks=new AtomicInteger();var b=builder().store(new OAuthAuthorizationServerStore(){
   @Override public @NonNull OAuthStoreReadResult read(@NonNull OAuthStoreKey key,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("store read during construction");}
   @Override public @NonNull OAuthStoreCommitReceipt commit(@NonNull OAuthStoreTransaction transaction,@NonNull Duration budget){callbacks.incrementAndGet();throw new AssertionError("store commit during construction");}
  }).clientRepository((id,budget)->{callbacks.incrementAndGet();throw new AssertionError();}).signingKeys(budget->{callbacks.incrementAndGet();throw new AssertionError();}).grantPolicy((context,budget)->{callbacks.incrementAndGet();throw new AssertionError();}).clock(new Clock(){@Override public @NonNull ZoneId getZone(){throw new AssertionError();}@Override public @NonNull Clock withZone(@NonNull ZoneId z){throw new AssertionError();}@Override public @NonNull Instant instant(){callbacks.incrementAndGet();throw new AssertionError();}});
  assertTrue(b.configurationDiagnostics().isEmpty());assertNotNull(b.build());assertEquals(0,callbacks.get());
 }
 @Test void allDefaultResetSettersRemainUsableAndBuildSnapshotsDoNotAliasBuilder() {
  var b=builder().clock(null).observer(null).clientMetadataPolicy(null).outboundUriPolicy(null).refreshTokensEnabled(null).allowNativeLoopbackRedirects(null).allowLocalhostRedirects(null).allowInsecureLoopback(null).acknowledgeUnpatchedRuntime(null);
  assertSame(b,b.authorizationInteractionLifetime(null));
  assertSame(b,b.authorizationCodeLifetime(null));
  assertSame(b,b.accessTokenLifetime(null));
  assertSame(b,b.refreshTokenIdleLifetime(null));
  assertSame(b,b.refreshTokenAbsoluteLifetime(null));
  assertSame(b,b.clockSkew(null));
  assertSame(b,b.totalDeadline(null));
  assertSame(b,b.requestTimeout(null));
  assertSame(b,b.publicMetadataHttpCacheMaxAge(null));
  assertSame(b,b.maximumRequestBodyBytes(null));
  assertSame(b,b.maximumRawQueryLength(null));
  assertSame(b,b.maximumHeaderBytes(null));
  assertSame(b,b.maximumResponseBodyBytes(null));
  assertSame(b,b.maximumStoreRecordBytes(null));
  assertSame(b,b.maximumStoreCommitAttempts(null));
  assertSame(b,b.maximumResources(null));
  assertSame(b,b.maximumRedirectUris(null));
  assertSame(b,b.maximumScopesPerResource(null));
  assertSame(b,b.maximumScopeLength(null));
  assertSame(b,b.maximumStateLength(null));
  assertSame(b,b.maximumClientIdLength(null));
  assertSame(b,b.maximumSubjectLength(null));
  OAuthAuthorizationServer first=b.build();assertSame(b,b.tokenEndpoint(URI.create(ISSUER+"/different")));assertEquals(URI.create(ISSUER+"/token"),first.getTokenEndpoint());assertEquals(URI.create(ISSUER+"/different"),b.build().getTokenEndpoint());
 }
 @Test void cimdOptInBuildDoesNotResolveAndPublicMetadataAdvertisesOnlyEnabledSupport() {
  AtomicInteger lookups=new AtomicInteger();OAuthClientMetadataPolicy policy=OAuthClientMetadataPolicy.fromAddressResolverAndCache((host,budget)->{lookups.incrementAndGet();return List.of(InetAddress.getLoopbackAddress());}, InMemoryOAuthClientMetadataCache.fromMaximumEntries(128));
  this.server=builder().clientMetadataPolicy(policy).outboundUriPolicy(null).clientRepository((id,b)->Optional.empty()).build();assertEquals(0,lookups.get());assertTrue(json(this.server.metadataResponse("GET")).find("client_id_metadata_document_supported").map(value -> ((com.revetsec.json.JsonBoolean) value).getValue()).orElseThrow());assertEquals(0,lookups.get());
  this.client=client("https://client.example.com/metadata");OAuthServerTransportException failure=assertThrows(OAuthServerTransportException.class,()->begin());assertEquals(CLIENT_METADATA_UNAVAILABLE,failure.getReason());assertFalse(failure.isTemporaryCondition());assertEquals(1,lookups.get());
 }
 @Test void enabledClientMetadataConstructionRequiresAcknowledgmentOnUnpatchedRuntime() {
  OAuthClientMetadataPolicy enabled=OAuthClientMetadataPolicy.fromAddressResolverAndCache((host,budget)->List.of(), InMemoryOAuthClientMetadataCache.fromMaximumEntries(128));
  Runtime.Version old=Runtime.Version.parse("17.0.2");
  assertNotNull(constructForRuntime(builder(),old));
  assertThrows(IllegalStateException.class,()->constructForRuntime(builder().clientMetadataPolicy(enabled),old));
  assertNotNull(constructForRuntime(builder().clientMetadataPolicy(enabled).acknowledgeUnpatchedRuntime(true),old));
  assertNotNull(constructForRuntime(builder().clientMetadataPolicy(enabled),Runtime.Version.parse("17.0.3")));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> callbacksPreserveInterruptionAndFatalVmErrors() {
  return Stream.of(false,true).map(fatal->test("policy"+fatal,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();var interaction=f.begin();Throwable error=fatal?new TestFatal():new InterruptedException("secret");f.policyFault=error;
   Executable operation=()->f.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false));
   try{if(fatal)assertSame(error,assertThrows(TestFatal.class,operation));else{assertThrows(OAuthServerTransportException.class,operation);assertTrue(Thread.currentThread().isInterrupted());}}finally{Thread.interrupted();}
  }));
 }
 @Test void publicObserverPairsAreOutsideStoreCommitAndFixedKindsOnly() {
  List<String> events=new ArrayList<>();Thread caller=Thread.currentThread();OAuthServerObserver observer=new OAuthServerObserver(){
   @Override public void willHandleEndpoint(@NonNull Endpoint kind){assertSame(caller,Thread.currentThread());events.add("will:"+kind);}
   @Override public void didHandleEndpoint(@NonNull Endpoint kind,@Nullable Integer status,@NonNull Duration elapsed){assertSame(caller,Thread.currentThread());events.add("handled:"+kind);}
   @Override public void didRejectEndpoint(@NonNull Endpoint kind,OAuthServerException.@NonNull Reason reason,@Nullable Integer status,@NonNull Duration elapsed){events.add("rejected:"+kind);}
   @Override public void didFailToHandleEndpoint(@NonNull Endpoint kind,@NonNull OAuthServerException failure,@NonNull Duration elapsed){events.add("failed:"+kind);}
  };
  this.server=builder().observer(observer).build();JsonObject one=issued();assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow()),RESOURCE));assertEquals(405,this.server.metadataResponse("POST").getStatusCode());assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("GET",null,new byte[0],Map.of()));
  this.store.unknownAfter=true;assertThrows(OAuthServerStoreException.class,()->this.server.revokeSubject("subject"));
  assertEquals(0,events.size()%2);for(int i=0;i<events.size();i+=2){assertTrue(events.get(i).startsWith("will:"));assertFalse(events.get(i+1).startsWith("will:"));assertEquals(events.get(i).substring(5),events.get(i+1).substring(events.get(i+1).indexOf(':')+1));}
  assertTrue(events.contains("failed:SUBJECT_REVOCATION"));assertTrue(events.contains("rejected:METADATA"));
 }
 @Test void observerReportsEachPublicRejectionReason() {
  List<String> rejections=new ArrayList<>();
  OAuthServerObserver observer=new OAuthServerObserver(){
   @Override public void didRejectEndpoint(@NonNull Endpoint kind,OAuthServerException.@NonNull Reason reason,
      @Nullable Integer status,@NonNull Duration elapsed){rejections.add(kind+":"+reason);}
  };
  this.server=builder().observer(observer).build();
  initialized();
  assertInstanceOf(OAuthAuthorizationResult.Rejected.class,
   this.server.beginAuthorizationResult("GET","invalid=1",new byte[0],Map.of(),BROWSER));
  OAuthServerInteraction interaction=begin();
  assertInstanceOf(OAuthAuthorizationResult.Denied.class,this.server.completeAuthorizationResult(
   interaction.getInteractionValue(),BROWSER,OAuthAuthorizationDecision.deniedInstance()));
  assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("GET",null,new byte[0],Map.of()));
  assertInstanceOf(OAuthRevocationResult.Rejected.class,this.server.revokeResult("GET",null,new byte[0],Map.of()));
  assertInstanceOf(OAuthIntrospectionResult.Rejected.class,this.server.introspectionResult("GET",null,new byte[0],Map.of()));
  assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,
   this.server.validateAccessTokenResult(bearer("malformed"),RESOURCE));
  assertEquals(405,this.server.metadataResponse("POST").getStatusCode());
  assertEquals(List.of("AUTHORIZATION:MALFORMED_REQUEST","AUTHORIZATION:ACCESS_DENIED",
   "TOKEN:METHOD_NOT_ALLOWED","REVOCATION:METHOD_NOT_ALLOWED","INTROSPECTION:METHOD_NOT_ALLOWED",
   "ACCESS_TOKEN_VALIDATION:TOKEN_REVOKED","METADATA:METHOD_NOT_ALLOWED"),rejections);
 }
 /** Everything a client can see of a refused token request. */
 private static @NonNull List<@NonNull Object> seen(@NonNull OAuthTokenResult result) {
  OAuthServerResponse response=assertInstanceOf(OAuthTokenResult.Rejected.class,result).getResponse();
  return List.of(response.getStatusCode(),response.getHeaders(),new String(response.toHttpBodyWithCredentials(),StandardCharsets.UTF_8),response.getLocationWithCredentials());
 }
 private @NonNull OAuthTokenResult redeem(@NonNull String code,@NonNull String verifier,@NonNull String redirect) {
  return this.server.tokenResult("POST",null,bytes(form(Map.of("grant_type","authorization_code","client_id","client","resource",RESOURCE,"code",code,"code_verifier",verifier,"redirect_uri",redirect))),headers());
 }
 private @NonNull List<@NonNull String> observeTokenEndpoint() {
  List<String> events=new ArrayList<>();this.server=builder().observer(new OAuthServerObserver(){
   @Override public void didHandleEndpoint(@NonNull Endpoint kind,@Nullable Integer status,@NonNull Duration elapsed){if(kind==Endpoint.TOKEN)events.add("handled");}
   @Override public void didRejectEndpoint(@NonNull Endpoint kind,OAuthServerException.@NonNull Reason reason,@Nullable Integer status,@NonNull Duration elapsed){if(kind==Endpoint.TOKEN)events.add(reason+":"+status);}
   @Override public void didFailToHandleEndpoint(@NonNull Endpoint kind,@NonNull OAuthServerException failure,@NonNull Duration elapsed){if(kind==Endpoint.TOKEN)events.add("failed:"+failure.getReason());}
  }).build();return events;
 }
 /** Moves the clock past the default refresh-token grace period, so that a replaced token is a replay. */
 private void afterGracePeriod(){this.clock.time=this.clock.time.plusSeconds(31);this.store.authorityNow=this.clock.time;}
 @Test void refreshReuseIsReportedOnceWithTheOrdinaryInvalidGrantAnswer() {
  List<String> events=observeTokenEndpoint();String first=text(issued(),"refresh_token");
  String second=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first)).getResponse()),"refresh_token");
  OAuthTokenResult unknown=rotate("rsr1_"+BROWSER);events.clear();this.store.conflicts=1;afterGracePeriod();
  OAuthTokenResult reuse=rotate(first);assertEquals(REFRESH_REUSE,assertInstanceOf(OAuthTokenResult.Rejected.class,reuse).getReason());
  assertEquals(INVALID_GRANT,assertInstanceOf(OAuthTokenResult.Rejected.class,unknown).getReason());assertEquals(seen(unknown),seen(reuse));
  assertEquals("{\"error\":\"invalid_grant\"}",seen(reuse).get(2));assertEquals(List.of("REFRESH_REUSE:400"),events);
  // The reuse ended the grant. The token that was never used is refused without being called a reuse.
  events.clear();assertEquals(seen(unknown),seen(rotate(second)));assertEquals(seen(unknown),seen(rotate(first)));
  assertEquals(List.of("INVALID_GRANT:400","REFRESH_REUSE:400"),events);
 }
 @Test void refreshGracePeriodLetsALostResponseBeRetriedThroughTheIssuer() {
  // The default grace period, 30 seconds.
  String first=text(issued(),"refresh_token");
  String second=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first)).getResponse()),"refresh_token");
  // The client never saw the second token and retries with the first one.
  String third=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first)).getResponse()),"refresh_token");
  assertNotEquals(second,third);
  String fourth=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(third)).getResponse()),"refresh_token");
  assertNotNull(fourth);
  // The first token's replacement is no longer current, so presenting it again is a replay.
  assertEquals(REFRESH_REUSE,assertInstanceOf(OAuthTokenResult.Rejected.class,rotate(first)).getReason());
  assertEquals(INVALID_GRANT,assertInstanceOf(OAuthTokenResult.Rejected.class,rotate(fourth)).getReason());
 }
 @Test void refreshGracePeriodIsThirtySecondsByDefaultAndZeroTurnsItOff() {
  String first=text(issued(),"refresh_token");assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first));
  String other=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(code())).getResponse()),"refresh_token");
  assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(other));
  this.clock.time=this.clock.time.plusSeconds(29);this.store.authorityNow=this.clock.time;
  assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first));
  this.clock.time=this.clock.time.plusSeconds(1);this.store.authorityNow=this.clock.time;
  assertEquals(REFRESH_REUSE,assertInstanceOf(OAuthTokenResult.Rejected.class,rotate(other)).getReason());
  // Without a grace period, an immediate retry ends the grant.
  this.server=builder().refreshTokenGracePeriod(Duration.ZERO).build();
  String strict=text(json(assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(code())).getResponse()),"refresh_token");
  assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(strict));
  assertEquals(REFRESH_REUSE,assertInstanceOf(OAuthTokenResult.Rejected.class,rotate(strict)).getReason());
 }
 @Test void refreshGracePeriodIsCheckedByTheBuilder() {
  for (Duration bad : List.of(Duration.ofSeconds(61),Duration.ofSeconds(-1))) {
   var configured=builder().refreshTokenGracePeriod(bad);
   assertEquals(List.of(ConfigurationDiagnostic.OAUTH_REFRESH_TOKEN_GRACE_PERIOD_INVALID),configured.configurationDiagnostics());
   assertThrows(IllegalArgumentException.class,configured::build);
  }
  for (Duration good : java.util.Arrays.asList(Duration.ZERO,Duration.ofSeconds(60),null)) {
   var configured=builder().refreshTokenGracePeriod(good);
   assertTrue(configured.configurationDiagnostics().isEmpty());assertNotNull(configured.build());
  }
 }
 @Test void refreshReuseNeedsTheBoundClientAndResourceAndAKnownCommit() {
  List<String> events=observeTokenEndpoint();String first=text(issued(),"refresh_token");assertInstanceOf(OAuthTokenResult.Succeeded.class,rotate(first));
  events.clear();var before=Map.copyOf(this.store.rows);
  for(Map<String,String> changed:List.of(Map.of("client_id","other"),Map.of("resource","https://resource.example/other"))) {
   Map<String,String> fields=new LinkedHashMap<>(Map.of("grant_type","refresh_token","client_id","client","resource",RESOURCE,"refresh_token",first));fields.putAll(changed);
   OAuthServerClientRegistration original=this.client;this.client=client(requireNonNull(fields.get("client_id")));
   assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("POST",null,bytes(form(fields)),headers()));this.client=original;
  }
  assertEquals(List.of("INVALID_GRANT:400","INVALID_GRANT:400"),events);assertEquals(before,this.store.rows);
  events.clear();this.store.unknownBefore=true;assertEquals(COMMIT_OUTCOME_UNKNOWN,assertThrows(OAuthServerStoreException.class,()->rotate(first)).getReason());
  this.store.unknownBefore=false;assertEquals(List.of("failed:COMMIT_OUTCOME_UNKNOWN"),events);
 }
 @Test void pkceMismatchIsReportedOnceWithTheOrdinaryAnswerAndNoExtraStoreWork() {
  List<String> events=observeTokenEndpoint();initialized();String code=code(),wrong="Z".repeat(43),other="https://client.example/other";var before=Map.copyOf(this.store.rows);
  int reads=this.store.reads,commits=this.store.commits;OAuthTokenResult binding=redeem(code,VERIFIER,other);int bindingReads=this.store.reads-reads;
  reads=this.store.reads;OAuthTokenResult mismatch=redeem(code,wrong,REDIRECT);assertEquals(bindingReads,this.store.reads-reads);assertEquals(commits,this.store.commits);
  assertEquals(PKCE_MISMATCH,assertInstanceOf(OAuthTokenResult.Rejected.class,mismatch).getReason());assertEquals(seen(binding),seen(mismatch));
  assertInstanceOf(OAuthTokenResult.Rejected.class,redeem(code,wrong,other));
  assertEquals(List.of("INVALID_GRANT:400","PKCE_MISMATCH:400","INVALID_GRANT:400"),events);assertEquals(before,this.store.rows);
  assertInstanceOf(OAuthTokenResult.Succeeded.class,redeem(code));
  // A second, correct presentation of the code ends the grant but keeps the general reason.
  events.clear();assertEquals(seen(binding),seen(redeem(code)));assertEquals(List.of("INVALID_GRANT:400"),events);
 }
 @Test void raisedClockSkewKeepsAnIssuedTokenActiveForIntrospection() {
  this.server=builder().clockSkew(Duration.ZERO).totalDeadline(Duration.ofSeconds(5)).publicMetadataHttpCacheMaxAge(Duration.ZERO).build();String token=text(issued(),"access_token");
  this.server=builder().clockSkew(Duration.ofSeconds(60)).totalDeadline(Duration.ofSeconds(5)).publicMetadataHttpCacheMaxAge(Duration.ZERO).build();
  JsonObject active=json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,introspect(token)).getResponse());
  assertEquals(com.revetsec.json.JsonBoolean.fromValue(true),active.find("active").orElseThrow());
  assertInstanceOf(OAuthRevocationResult.Succeeded.class,revoke(token));
  assertEquals("{\"active\":false}",json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,introspect(token)).getResponse()).toJson());
 }
 @Test void transportFaultFromCallerHeadersStillCompletesTheObserverEvent() {
  List<String> events=new ArrayList<>();
  OAuthServerObserver observer=new OAuthServerObserver(){
   @Override public void willHandleEndpoint(@NonNull Endpoint kind){events.add("will:"+kind);}
   @Override public void didFailToHandleEndpoint(@NonNull Endpoint kind,@NonNull OAuthServerException failure,
     @NonNull Duration elapsed){events.add("failed:"+kind+":"+failure.getReason());}
  };
  this.server=builder().observer(observer).build();
  Map<String,List<String>> headers=new AbstractMap<>(){
   @Override public @NonNull Set<Map.@NonNull Entry<@NonNull String,@NonNull List<@NonNull String>>> entrySet(){
    throw OAuthTransportFailureFixture.networkFailure();
   }
  };
  OAuthServerStoreException failure=assertThrows(OAuthServerStoreException.class,
   ()->this.server.tokenResult("POST",null,new byte[0],headers));
  assertEquals(STORE_UNAVAILABLE,failure.getReason());
  assertEquals(List.of("will:TOKEN","failed:TOKEN:STORE_UNAVAILABLE"),events);
 }
 @Test void invalidBasicTokenClientReceivesAnHttpAuthenticationChallenge() {
  this.server=builder().clientRepository((id,budget)->Optional.empty()).build();
  Map<String,List<String>> headers=new LinkedHashMap<>(headers());
  headers.put("Authorization",List.of("Basic "+Base64.getEncoder().encodeToString(bytes("unknown:secret"))));
  byte[] body=bytes(form(Map.of("grant_type","authorization_code","resource",RESOURCE,
   "code","rsc1_"+BROWSER,"code_verifier",VERIFIER)));
  OAuthTokenResult.Rejected rejected=assertInstanceOf(OAuthTokenResult.Rejected.class,
   this.server.tokenResult("POST",null,body,headers));
  assertEquals(UNKNOWN_CLIENT,rejected.getReason());
  assertEquals(401,rejected.getResponse().getStatusCode());
  assertEquals(List.of("Basic realm=\"oauth\""),
   rejected.getResponse().getHeaders().get("WWW-Authenticate"));
 }
 private static @NonNull Map<@NonNull String,@NonNull List<@NonNull String>> basicHeaders(@NonNull String credentials) {
  Map<String,List<String>> headers=new LinkedHashMap<>(headers());
  headers.put("Authorization",List.of("Basic "+Base64.getEncoder().encodeToString(bytes(credentials))));return headers;
 }
 private static @NonNull String text(@NonNull JsonObject object,@NonNull String name) {
  return object.find(name).map(value->((com.revetsec.json.JsonString)value).getValue()).orElseThrow();
 }
 private static void refusedAsInvalidRequest(@NonNull OAuthServerResponse response) {
  assertEquals(400,response.getStatusCode());assertEquals("{\"error\":\"invalid_request\"}",json(response).toJson());
  assertEquals(List.of("no-store"),response.getHeaders().get("Cache-Control"));assertEquals(List.of("no-cache"),response.getHeaders().get("Pragma"));
  assertEquals(List.of("no-referrer"),response.getHeaders().get("Referrer-Policy"));assertEquals(List.of("application/json"),response.getHeaders().get("Content-Type"));
  assertFalse(response.getHeaders().containsKey("WWW-Authenticate"));assertTrue(response.getLocationWithCredentials().isEmpty());
 }
 @Test void confidentialClientMayRepeatItsBasicClientIdInTheBody() {
  AtomicInteger verified=new AtomicInteger();
  this.client=OAuthServerClientRegistration.withClientId("client").configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
   .allowedScopesByResource(resources()).refreshTokenPermitted(true).authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id,secret,budget)->{
    verified.incrementAndGet();return java.util.Arrays.equals(secret,bytes("client-secret"));})).build();
  List<String> events=new ArrayList<>();int[] lookups={0};
  this.server=builder().clientRepository((id,budget)->{lookups[0]++;return Optional.of(id.equals("resource")?resourceClient():this.client);})
   .observer(new OAuthServerObserver(){
    @Override public void didRejectEndpoint(@NonNull Endpoint kind,OAuthServerException.@NonNull Reason reason,
      @Nullable Integer status,@NonNull Duration elapsed){events.add(kind+":"+reason+":"+status);}
   }).build();
  initialized();Map<String,List<String>> authenticated=basicHeaders("client:client-secret");
  Map<String,String> exchange=new LinkedHashMap<>(Map.of("grant_type","authorization_code","client_id","client","resource",RESOURCE,
   "code",code(),"code_verifier",VERIFIER,"redirect_uri",REDIRECT));
  // A refused request reaches neither the registry, the verifier nor the store, so the code stays usable.
  int reads=this.store.reads,commits=this.store.commits;lookups[0]=0;
  for(String different:List.of("","other","Client")) {
   Map<String,String> changed=new LinkedHashMap<>(exchange);changed.put("client_id",different);
   var rejected=assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("POST",null,bytes(form(changed)),authenticated));
   assertEquals(MALFORMED_REQUEST,rejected.getReason());refusedAsInvalidRequest(rejected.getResponse());
  }
  for(String body:List.of("&client_id=client","&client_secret=client-secret"))
   refusedAsInvalidRequest(assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("POST",null,bytes(form(exchange)+body),authenticated)).getResponse());
  assertEquals(0,lookups[0]);assertEquals(0,verified.get());assertEquals(reads,this.store.reads);assertEquals(commits,this.store.commits);
  var wrong=assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("POST",null,bytes(form(exchange)),basicHeaders("client:wrong")));
  assertEquals(INVALID_CLIENT,wrong.getReason());assertEquals(401,wrong.getResponse().getStatusCode());
  var malformed=assertInstanceOf(OAuthTokenResult.Rejected.class,this.server.tokenResult("POST",null,bytes(form(exchange)),basicHeaders("client")));
  assertEquals(INVALID_CLIENT,malformed.getReason());assertEquals(401,malformed.getResponse().getStatusCode());
  JsonObject first=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,this.server.tokenResult("POST",null,bytes(form(exchange)),authenticated)).getResponse());
  JsonObject second=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,this.server.tokenResult("POST",null,bytes(form(Map.of(
   "grant_type","refresh_token","client_id","client","resource",RESOURCE,"refresh_token",text(first,"refresh_token")))),authenticated)).getResponse());
  String token=text(second,"access_token");
  var inspected=assertInstanceOf(OAuthIntrospectionResult.Succeeded.class,this.server.introspectionResult("POST",null,
   bytes(form(Map.of("token",token,"client_id","resource"))),basicHeaders("resource:secret")));
  assertTrue(json(inspected.getResponse()).toJson().contains("\"active\":true"));
  var introspection=assertInstanceOf(OAuthIntrospectionResult.Rejected.class,this.server.introspectionResult("POST",null,
   bytes(form(Map.of("token",token,"client_id","client"))),basicHeaders("resource:secret")));
  assertEquals(MALFORMED_REQUEST,introspection.getReason());refusedAsInvalidRequest(introspection.getResponse());
  var revocation=assertInstanceOf(OAuthRevocationResult.Rejected.class,this.server.revokeResult("POST",null,
   bytes(form(Map.of("token",token,"client_id","resource"))),authenticated));
  assertEquals(MALFORMED_REQUEST,revocation.getReason());refusedAsInvalidRequest(revocation.getResponse());
  assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  assertInstanceOf(OAuthRevocationResult.Succeeded.class,this.server.revokeResult("POST",null,bytes(form(Map.of("token",token,"client_id","client"))),authenticated));
  assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,this.server.validateAccessTokenResult(bearer(token),RESOURCE));
  assertEquals(List.of("TOKEN:MALFORMED_REQUEST:400","TOKEN:MALFORMED_REQUEST:400","TOKEN:MALFORMED_REQUEST:400","TOKEN:MALFORMED_REQUEST:400",
   "TOKEN:MALFORMED_REQUEST:400","TOKEN:INVALID_CLIENT:401","TOKEN:INVALID_CLIENT:401","INTROSPECTION:MALFORMED_REQUEST:400",
   "REVOCATION:MALFORMED_REQUEST:400","ACCESS_TOKEN_VALIDATION:TOKEN_REVOKED:null"),events);
 }
 @Test void accessTokenAtTheExactIngressLengthReachesValidation() {
  this.server=builder().maximumRequestBodyBytes(4096).build();
  initialized();
  OAuthIssuerAccessTokenResult.Rejected rejected=assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,
   this.server.validateAccessTokenResult(bearer("a".repeat(4096)),RESOURCE));
  assertEquals(TOKEN_REVOKED,rejected.getReason());
 }
 @Test @SuppressWarnings("NullAway") // Deliberately invalid caller input must fail before an observer event.
 void nullHttpMethodNeverStartsAnEndpointObservation() {
  AtomicInteger events=new AtomicInteger();
  OAuthServerObserver observer=new OAuthServerObserver(){
   @Override public void willHandleEndpoint(@NonNull Endpoint kind){events.incrementAndGet();}
  };
  this.server=builder().observer(observer).build();
  assertThrows(NullPointerException.class,()->this.server.beginAuthorizationResult(null,null,new byte[0],Map.of(),BROWSER));
  assertThrows(NullPointerException.class,()->this.server.tokenResult(null,null,new byte[0],Map.of()));
  assertThrows(NullPointerException.class,()->this.server.revokeResult(null,null,new byte[0],Map.of()));
  assertThrows(NullPointerException.class,()->this.server.introspectionResult(null,null,new byte[0],Map.of()));
  assertThrows(IllegalArgumentException.class,()->this.server.revokeGrant("bad"));
  assertEquals(0,events.get());
 }
 @Test void infrastructureAndSigningFailuresFinishTheirObserverEvents() {
  List<String> failures=new ArrayList<>();
  OAuthServerObserver observer=new OAuthServerObserver(){
   @Override public void didFailToHandleEndpoint(@NonNull Endpoint kind,@NonNull OAuthServerException failure,
      @NonNull Duration elapsed){failures.add(kind+":"+failure.getReason());}
  };
  this.server=builder().observer(observer).build();
  initialized();
  OAuthServerInteraction interaction=begin();
  this.policyFault=new IllegalStateException("fixture");
  assertThrows(OAuthServerTransportException.class,()->this.server.completeAuthorizationResult(
   interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false)));
  this.policyFault=null;
  assertEquals(List.of("AUTHORIZATION:SERVICE_UNAVAILABLE"),failures);

  String code=code();
  OAuthIssuerSigningKey opaque=OAuthIssuerSigningKey.fromRsaKeyPair("key",new OpaquePrivate(),KEY.getPublicKey());
  OAuthIssuerKeySnapshot snapshot=OAuthIssuerKeySnapshot.withActiveKey(opaque)
   .generation("g1").publishedAt(NOW.minusSeconds(120)).build();
  this.server=builder().signingKeys(OAuthIssuerKeyProvider.fromSnapshot(snapshot)).observer(observer).build();
  assertThrows(OAuthServerSigningException.class,()->redeem(code));
  assertEquals(List.of("AUTHORIZATION:SERVICE_UNAVAILABLE","TOKEN:SIGNING_FAILED"),failures);
 }
 @Test void localM5BridgeNeverResetsAnExpiredParentBudget() {
  var snapshot=keys();StaticJwksSource source=StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(OAuthIssuerPublicKeys.jwks(snapshot.getVerificationKeys()).toJson())).getJwks());
  String compact=issued().find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
  var validator=JwtAccessTokenValidator.withIssuer(ISSUER).jwksSource(source).expectedAudiences(Set.of(RESOURCE)).clock(this.clock).build();
  assertThrows(RuntimeException.class,()->OidcTransactionAccess.get().validateAccessToken(validator,bearer(compact),Deadline.fromNow(Duration.ZERO)));
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> eachPublicNumericSetterChecksItsRegistryBounds() {
  return Stream.of("authorizationInteractionLifetime","authorizationCodeLifetime","accessTokenLifetime","refreshTokenIdleLifetime","refreshTokenAbsoluteLifetime","clockSkew","totalDeadline","requestTimeout","publicMetadataHttpCacheMaxAge","maximumRequestBodyBytes","maximumRawQueryLength","maximumHeaderBytes","maximumResponseBodyBytes","maximumStoreRecordBytes","maximumStoreCommitAttempts","maximumResources","maximumRedirectUris","maximumScopesPerResource","maximumScopeLength","maximumStateLength","maximumClientIdLength","maximumSubjectLength").map(name->test(name,()->{
   var f=new OAuthAuthorizationServerTests();var b=f.builder();boolean duration=!name.startsWith("maximum");Object value=duration?Duration.ofDays(366):Integer.MAX_VALUE;
   var method=OAuthAuthorizationServer.Builder.class.getMethod(name,duration?Duration.class:Integer.class);assertSame(b,method.invoke(b,value));assertThrows(IllegalArgumentException.class,b::build);
   assertSame(b,method.invoke(b,new Object[]{null}));assertNotNull(b.build());
  }));
 }
 @Test void insecureNumericLoopbackRequiresExplicitBuilderFlagAndOtherFlagsAreResettable() {
  var b=OAuthAuthorizationServer.withIssuer("http://127.0.0.1:1234/tenant").authorizationEndpoint(URI.create("http://127.0.0.1:1234/authorize"))
   .tokenEndpoint(URI.create("http://127.0.0.1:1234/token")).jwksEndpoint(URI.create("http://127.0.0.1:1234/jwks"))
   .clientRepository((id,budget)->Optional.empty()).store(this.store).signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys())).stateSealer(sealer()).resources(resources()).grantPolicy((context,budget)->OAuthAuthorizationDecision.deniedInstance());
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_ISSUER_SCHEME_INCOMPATIBLE),b.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,b::build);
  assertTrue(b.allowInsecureLoopback(true).allowLocalhostRedirects(true).allowNativeLoopbackRedirects(true).acknowledgeUnpatchedRuntime(true).configurationDiagnostics().isEmpty());
  assertNotNull(b.build());
 }
 @Test void sealerCapAndScopeLimitsAreCheckedBeforeBuilderCallbacks() {
  var cap=builder().maximumStoreRecordBytes(3801);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_STORE_RECORD_EXCEEDS_SEALER),cap.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,cap::build);
  var scopes=builder().maximumScopesPerResource(1);
  assertEquals(List.of(ConfigurationDiagnostic.OAUTH_RESOURCES_INVALID),scopes.configurationDiagnostics());
  assertThrows(IllegalArgumentException.class,scopes::build);
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> signingFailureKeepsCredentialUnusedAndNeverLeaksExternalCause() {
  return Stream.of(false,true).map(refresh->test("signing"+refresh,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();String code=f.code(),credential=code;
   if(refresh)credential=json(assertInstanceOf(OAuthTokenResult.Succeeded.class,f.redeem(code)).getResponse()).find("refresh_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
   f.server=f.builder().signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",new OpaquePrivate(),KEY.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(120)).build())).build();
   String supplied=credential;var before=Map.copyOf(f.store.rows);var failure=assertThrows(OAuthServerSigningException.class,()->{if(refresh)f.rotate(supplied);else f.redeem(supplied);});
   assertEquals(SIGNING_FAILED,failure.getReason());assertNull(failure.getCause());assertEquals(before,f.store.rows);
  }));
 }
 @Test void interruptedM5SharedBudgetRemainsInfrastructureAndPreservesFlag() {
  String compact=issued().find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();var snapshot=keys();StaticJwksSource source=StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(OAuthIssuerPublicKeys.jwks(snapshot.getVerificationKeys()).toJson())).getJwks());
  var validator=JwtAccessTokenValidator.withIssuer(ISSUER).jwksSource(source).expectedAudiences(Set.of(RESOURCE)).clock(this.clock).build();
  try {Thread.currentThread().interrupt();assertThrows(com.revetsec.oauth.OAuthTransportException.class,()->OidcTransactionAccess.get().validateAccessToken(validator,bearer(compact),Deadline.fromNow(Duration.ofSeconds(1))));assertTrue(Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
 }
 private static final class OpaquePrivate implements PrivateKey {
  private static final long serialVersionUID=1L;private OpaquePrivate(){}
  @Override public @NonNull String getAlgorithm(){return "RSA";}
  @Override public @Nullable String getFormat(){return null;}
  @Override public byte @Nullable [] getEncoded(){return null;}
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> maintenanceFailuresDoNotRepairOrLaunderState() {
  return Stream.of("namespace","missing-issuer","clock-backward","expired","retention","fault","null-read","null-commit","initialization-fault").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();assertNotNull(f.issued());OAuthStoreKey key=f.store.rows.keySet().stream().filter(k->k.getKind()==OAuthStoreKey.Kind.ACCESS_TOKEN).findFirst().orElseThrow();
   OAuthStoreRecordCodec codec=new OAuthStoreRecordCodec(ISSUER,sealer(),3800);OAuthStoreCoordinator coordinator=new OAuthStoreCoordinator(f.store,codec,f.clock,3,255);
   if(which.equals("namespace")){OAuthStoreKey foreign=OAuthStoreFormat.key("A".repeat(43),OAuthStoreKey.Kind.GRANT,BROWSER);assertThrows(IllegalArgumentException.class,()->coordinator.reseal(foreign,Deadline.fromNow(Duration.ofSeconds(1))).getStatus());return;}
   if(which.equals("missing-issuer"))f.store.rows.remove(codec.issuerKey());
   if(which.equals("clock-backward")){f.clock.time=NOW.minusSeconds(31); f.store.authorityNow=f.clock.time;}
   if(which.equals("expired")){f.clock.time=requireNonNull(f.store.rows.get(key)).getRetainUntil(); f.store.authorityNow=f.clock.time;assertEquals(OAuthStoreCommitStatus.CONFLICT,f.server.resealStoreEntry(key).getStatus());return;}
   if(which.equals("retention")){OAuthStoreEntry old=requireNonNull(f.store.rows.get(key));JsonObject payload=IssuerTestRecords.open(codec,old,f.clock);f.store.rows.put(key,IssuerTestRecords.seal(codec,key,old.getRetainUntil().plusSeconds(1),payload.toJson()));}
   if(which.equals("fault")||which.equals("initialization-fault"))f.store.fault=new IllegalStateException("backend-sensitive");
   if(which.equals("null-read"))f.store.nullRead=true;if(which.equals("null-commit")){f.store.nullCommit=true;assertEquals(OAuthStoreCommitStatus.UNKNOWN,f.server.resealStoreEntry(key).getStatus());return;}
   Executable operation=which.equals("initialization-fault")?f.server::initializeFreshIssuer:()->f.server.resealStoreEntry(key).getStatus();
   var failure=assertThrows(OAuthServerStoreException.class,operation);assertEquals(which.equals("retention")?STORE_CORRUPT:STORE_UNAVAILABLE,failure.getReason());
  }));
 }
 @Test void clientLookupBarrierConflictExhaustionAndPolicyDenialConflictsAreBounded() {
  initialized();var interaction=begin();int commits=this.store.commits;this.store.conflicts=8;assertEquals(STORE_UNAVAILABLE,assertThrows(OAuthServerStoreException.class,()->this.server.resumeAuthorizationResult(interaction.getInteractionValue(),BROWSER)).getReason());assertEquals(commits+3,this.store.commits);
  this.store.conflicts=0;AtomicInteger calls=new AtomicInteger();this.override=(context,budget)->{if(calls.incrementAndGet()==1)this.store.conflicts=1;return OAuthAuthorizationDecision.deniedInstance();};
  assertInstanceOf(OAuthAuthorizationResult.Denied.class,this.server.completeAuthorizationResult(interaction.getInteractionValue(),BROWSER,decision("subject",Set.of("read"),false)));assertEquals(2,calls.get());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> optionalEndpointRejectionsRetainTheirFixedHttpBoundary() {
  return Stream.of("revocation-method","revocation-basic","introspection-method","introspection-public","introspection-basic","introspection-resource","introspection-ambiguous").map(which->test(which,()->{
   var f=new OAuthAuthorizationServerTests();Map<String,List<String>> h=new LinkedHashMap<>(headers());if(which.endsWith("basic"))h.put("Authorization",List.of("Basic invalid"));
   String method=which.endsWith("method")?"GET":"POST";Map<String,String> parameters=new LinkedHashMap<>(Map.of("token","unknown","client_id","client"));
   if(which.equals("introspection-resource"))parameters.put("resource","urn:unknown");
   if(which.equals("introspection-ambiguous")){
    // Only an authenticated caller learns that it has to name one of its resources.
    f.server=f.builder().resources(Map.of(RESOURCE,Set.of("read"),"urn:second",Set.of("read"))).clientRepository((id,budget)->Optional.of(OAuthServerClientRegistration.withClientId(id).configurationVersion("r1")
     .authorizationCodePermitted(false).introspectionResources(Set.of(RESOURCE,"urn:second")).authentication(resourceClient().getAuthentication()).build())).build();
    h.put("Authorization",List.of("Basic "+Base64.getEncoder().encodeToString(bytes("client:secret"))));
   }
   if(which.startsWith("revocation")){var rejected=assertInstanceOf(OAuthRevocationResult.Rejected.class,f.server.revokeResult(method,null,bytes(form(parameters)),h));assertEquals(which.endsWith("method")?405:401,rejected.getResponse().getStatusCode());}
   else{var rejected=assertInstanceOf(OAuthIntrospectionResult.Rejected.class,f.server.introspectionResult(method,null,bytes(form(parameters)),h));assertEquals(which.endsWith("method")?405:which.endsWith("resource")||which.endsWith("ambiguous")?400:401,rejected.getResponse().getStatusCode());}
  }));
 }
 @Test void warmUpExhaustionAndKeyFaultsAreInfrastructureAndMalformedContinuationsAreResults() {
  initialized();this.store.conflicts=3;assertEquals(STORE_UNAVAILABLE,assertThrows(OAuthServerStoreException.class,this.server::warmUp).getReason());this.store.conflicts=0;
  this.server=builder().signingKeys(budget->{throw new IllegalStateException("key provider sensitive");}).build();assertEquals(SERVICE_UNAVAILABLE,assertThrows(OAuthServerTransportException.class,this.server::warmUp).getReason());
  assertEquals(MALFORMED_REQUEST,assertInstanceOf(OAuthAuthorizationResult.Rejected.class,this.server.completeAuthorizationResult("bad",BROWSER,OAuthAuthorizationDecision.deniedInstance())).getReason());
 }
 @TestFactory @NonNull Stream<@NonNull DynamicTest> dynamicOwnerRevocationNeedsNoMetadataFetch() {
  return Stream.of(false,true).map(refresh->test("dynamic-owner"+refresh,()->{
   var f=new OAuthAuthorizationServerTests();f.initialized();f.client=client("https://client.example.com/metadata");
   OAuthServerIngressLimits limits=OAuthServerIngressLimits.fromDefaults();OAuthStoreRecordCodec codec=new OAuthStoreRecordCodec(ISSUER,sealer(),3800);
   OAuthStoreCoordinator coordinator=new OAuthStoreCoordinator(f.store,codec,f.clock,Duration.ofSeconds(30),3,255);AtomicInteger fetches=new AtomicInteger();
   JsonObject document=JsonObject.builder().put("client_id",f.client.getClientId()).put("client_name","reviewed client").put("redirect_uris",com.revetsec.json.JsonArray.fromElements(List.of(com.revetsec.json.JsonString.fromValue(REDIRECT))))
    .put("token_endpoint_auth_method","none").put("grant_types",com.revetsec.json.JsonArray.fromElements(List.of(com.revetsec.json.JsonString.fromValue("authorization_code"),com.revetsec.json.JsonString.fromValue("refresh_token"))))
    .put("response_types",com.revetsec.json.JsonArray.fromElements(List.of(com.revetsec.json.JsonString.fromValue("code")))).build();
   OAuthClientMetadataPolicy policy=OAuthClientMetadataPolicy.fromAddressResolverAndCache((host,budget)->List.of(InetAddress.getLoopbackAddress()), InMemoryOAuthClientMetadataCache.fromMaximumEntries(128));
   OAuthClientMetadataFetcher fetcher=new OAuthClientMetadataFetcher(ISSUER,sealer(),policy,limits,false,false,OutboundUriPolicy.defaultInstance(),f.clock,(uri,deadline)->{
    fetches.incrementAndGet();return new com.revetsec.internal.http.RawResponse(200,java.net.http.HttpHeaders.of(Map.of("Cache-Control",List.of("max-age=300")),(a,b)->true),JsonCodec.toUtf8Bytes(document),null,false,Duration.ZERO);
   });
   OAuthServerClientSelection selection=new OAuthServerClientSelection((id,budget)->Optional.empty(),limits,fetcher,null,true);
   Deadline deadline=Deadline.fromNow(Duration.ofSeconds(10));OAuthAuthorizationLedger ledger=new OAuthAuthorizationLedger(coordinator,codec,limits,Duration.ofMinutes(15),Duration.ofMinutes(2),3,255,true);
   var request=OAuthServerRequest.parse(OAuthServerRequest.Endpoint.AUTHORIZATION,"GET",f.query(),new byte[0],Map.of(),limits);
   var admission=OAuthServerAuthorizationAdmission.admit(request,selection,deadline,resources(),limits,false,false);String handle=ledger.begin(admission,BROWSER,deadline);
   String code=ledger.complete(handle,BROWSER,selection.authorization(f.client.getClientId(),resources(),deadline),resources(),decision("subject",Set.of("read","write"),true),deadline).orElseThrow();
   var retention=new OAuthGrantRetention(Duration.ofMinutes(5),Duration.ofSeconds(30),Duration.ofSeconds(10),Duration.ofSeconds(60));
   var signer=com.revetsec.jose.JwsSigner.fromRsaKeyPair(KEY.getPrivateKey(),KEY.getPublicKey(),JwsAlgorithm.RS256);
   var redemption=new OAuthCodeRedemption(coordinator,codec,limits,retention,new OAuthTokenResponse.Encoder(ISSUER,"key",signer,32768,16384),Duration.ofMinutes(5),true,Duration.ofDays(1),Duration.ofDays(7),3,255);
   var exchange=OAuthServerRequest.parse(OAuthServerRequest.Endpoint.TOKEN,"POST",null,bytes(form(Map.of("client_id",f.client.getClientId(),"grant_type","authorization_code","code",code,"code_verifier",VERIFIER,"resource",RESOURCE))),headers(),limits);
   JsonObject one=json(redemption.redeem(exchange,selection,resources(),(context,budget)->decision(context.getSubject(),Set.of("read","write"),true),deadline).response());
   String token=one.find("access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow(),credential=one.find(refresh?"refresh_token":"access_token").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow();
   var revocationRequest=OAuthServerRequest.parse(OAuthServerRequest.Endpoint.REVOCATION,"POST",null,bytes(form(Map.of("client_id",f.client.getClientId(),"token",credential))),headers(),limits);
   var status=new OAuthIssuerTokenStatus(coordinator,codec,limits,f.clock,Duration.ofSeconds(30),3,255,65536);
   var revoker=new OAuthGrantRevocation(coordinator,codec,status,limits,3,255,32768,16384);
   var snapshot=StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(OAuthIssuerPublicKeys.jwks(keys().getVerificationKeys()).toJson())).getJwks());
   assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class,f.server.validateAccessTokenResult(bearer(token),RESOURCE));int before=fetches.get();
   assertEquals(200,revoker.revoke(revocationRequest,selection,snapshot,null,deadline).response().getStatusCode());assertEquals(before,fetches.get());
   assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,f.server.validateAccessTokenResult(bearer(token),RESOURCE));
  }));
 }
 @SuppressWarnings("unchecked") private static <T extends Throwable> void raise(@NonNull Throwable error)throws T{throw(T)error;}
 private static final class TestFatal extends VirtualMachineError {private static final long serialVersionUID=1L;private TestFatal(){super("fixture");}}
 private static final class MutableClock extends Clock {
  private @NonNull Instant time=NOW;private @Nullable Runnable hook;
  private MutableClock(){}
  @Override public @NonNull ZoneId getZone(){return ZoneOffset.UTC;}
  @Override public @NonNull Clock withZone(@NonNull ZoneId zone){requireNonNull(zone);return this;}
  @Override public @NonNull Instant instant(){Runnable action=this.hook;this.hook=null;if(action!=null)action.run();return this.time;}
 }
}
