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
package example.issuer;

import com.soklet.Soklet;
import com.soklet.McpRateLimitDecision;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** Actual numeric-loopback sockets, JDK client, pinned framework; no external browser/client qualification. */
final class IssuerSocketTests {
 private static int port() throws Exception {
  try(var socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {return socket.getLocalPort();}
 }
 @Test void localHttpClientPerformsBrowserCodeExchangeMcpAdmissionAndRevocation() throws Exception {
  int hp=port(),mp=port();while(mp==hp)mp=port();var config=IssuerApplicationTests.config(hp,mp);var app=new IssuerResources(config,Clock.systemUTC());
  var acquired=new AtomicInteger();
  var client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
  Soklet.run(IssuerPlayground.sokletConfig(app,context -> {
   acquired.incrementAndGet();return McpRateLimitDecision.allowed();
  }), () -> {
   var metadata=send(client,config.origin.resolve("/.well-known/oauth-authorization-server"),"GET",null,null,null);
   assertEquals(200,metadata.statusCode());assertTrue(metadata.body().contains(config.origin.toString()));
   var anonymousTool=IssuerApplicationTests.mcpRequest(app,null,"tools/call","whoami","{}");
   var probe=HttpRequest.newBuilder(config.resource).timeout(Duration.ofSeconds(5))
           .POST(HttpRequest.BodyPublishers.ofByteArray(anonymousTool.getBody().orElseThrow()));
   anonymousTool.getHeaders().forEach((name,values)->{if(!name.equalsIgnoreCase("Host"))values.forEach(value->probe.header(name,value));});
   var challenge=client.send(probe.build(),HttpResponse.BodyHandlers.discarding());
   var discovery=new ResourceDiscovery(config.resource,java.util.Set.of(config.origin+"/.well-known/oauth-protected-resource/mcp"),
           config.origin.toString(),null,com.revetsec.oauth.ResourceChallenge.Scheme.BEARER,true);
   var selection=discovery.discover(challenge.uri(),challenge.statusCode(),challenge.headers().allValues("WWW-Authenticate"),
           ResourceDiscovery.loopbackReader());
   assertEquals(config.resource,selection.resource());
   assertEquals(config.origin.toString(),selection.issuer());
   assertEquals(java.util.List.of("mcp:discover","mcp:whoami"),selection.scopes());
   String query=IssuerApplicationTests.query(app,"demo-public",String.join(" ",selection.scopes()));
   String location=approve(client,config,query);
   String code=location.substring(location.indexOf("code=")+5,location.indexOf("&state="));
   String exchange=IssuerApplicationTests.form(Map.of("grant_type","authorization_code","client_id","demo-public","code",code,"code_verifier",IssuerApplicationTests.VERIFIER,"redirect_uri",config.redirect.toString(),"resource",config.resource.toString()));
   var tokens=send(client,config.origin.resolve("/token"),"POST",exchange,null,null);assertEquals(200,tokens.statusCode());assertEquals("no-store",tokens.headers().firstValue("Cache-Control").orElseThrow());
   String access=IssuerApplicationTests.scalar(tokens.body(),"access_token");
   var request=IssuerApplicationTests.mcpRequest(app,access,"tools/call","whoami","{}");
   var builder=HttpRequest.newBuilder(config.resource).timeout(Duration.ofSeconds(5)).POST(HttpRequest.BodyPublishers.ofByteArray(request.getBody().orElseThrow()));
   request.getHeaders().forEach((name,values)->{if(!name.equalsIgnoreCase("Host"))values.forEach(value->builder.header(name,value));});
   var call=client.send(builder.build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));assertEquals(200,call.statusCode());assertTrue(call.body().contains("Checked identity partition"));assertFalse(call.body().contains(access));assertFalse(call.body().contains(IssuerConfig.SUBJECT));
   assertTrue(acquired.get()>0);
   assertEquals(200,send(client,config.origin.resolve("/revoke"),"POST",IssuerApplicationTests.form(Map.of("client_id","demo-public","token",access)),null,null).statusCode());
   assertEquals(401,client.send(builder.build(),HttpResponse.BodyHandlers.discarding()).statusCode());
  });
 }
 @Test void discoveryLeadsToBoundMachineAndUserCallsOverTheSameCarrier() throws Exception {
  boolean tls=Boolean.getBoolean("revetsec.issuerTlsTest");
  int hp=tls?Integer.getInteger("revetsec.issuerTlsHttp"):port();
  int mp=tls?Integer.getInteger("revetsec.issuerTlsMcp"):port();
  if(tls)assertNotEquals(hp,mp);else while(mp==hp)mp=port();
  var base=IssuerApplicationTests.config(hp,mp);
  String secret="Z".repeat(43);
  var config=new IssuerConfig(tls?URI.create("https://localhost:"+hp):base.origin,
          URI.create((tls?"https://localhost:":"https://issuer.example:")+mp+"/mcp"),base.redirect,base.browserOrigin,hp,mp,
          base.loginKey,base.clientKey,base.resourceKey,!tls,false,base.metadataPolicy,base.identityAssertionPolicy,secret,null,true);
  var app=new IssuerResources(config,Clock.systemUTC());
  Soklet.run(IssuerPlayground.sokletConfig(app), () -> {
   String authority=config.resource.getRawAuthority();
   String response=rawMcp(config.mcpPort,authority,null);
   var fields=response.lines().filter(line->line.regionMatches(true,0,"www-authenticate:",0,17))
           .map(line->line.substring(17).trim()).toList();
   var parsed=assertInstanceOf(com.revetsec.oauth.ResourceChallengeParseResult.Succeeded.class,
           com.revetsec.oauth.ResourceChallenge.fromHeaderValuesResult(fields,com.revetsec.oauth.ResourceDiscoveryOptions.builder()
                   .allowInsecureLoopback(!tls).build())).getChallenges();
   assertEquals(2,parsed.size());
   assertEquals(parsed.getFirst().getResourceMetadata(),parsed.getLast().getResourceMetadata());
   assertTrue(parsed.stream().allMatch(challenge->challenge.getStepUpRequirements().isEmpty() && challenge.getError().isEmpty()));
   var discovery=new ResourceDiscovery(config.resource,java.util.Set.of(config.origin+"/.well-known/oauth-protected-resource/mcp"),
           config.origin.toString(),null,com.revetsec.oauth.ResourceChallenge.Scheme.DPOP,!tls);
   ResourceDiscovery.Fetch read=tls?(uri,end)->{
    assertEquals(config.origin+"/.well-known/oauth-protected-resource/mcp",uri.toString());
    var request=HttpRequest.newBuilder(uri).timeout(Duration.ofNanos(end-System.nanoTime())).build();
    var answer=HttpClient.newHttpClient().send(request,HttpResponse.BodyHandlers.ofString());
    assertEquals(200,answer.statusCode());
    return java.util.Optional.of(answer.body());
   }:ResourceDiscovery.loopbackReader();
   var selected=discovery.discover(config.resource,401,fields,read);
   var client=com.revetsec.oauth.OAuthClient.withIssuer(selected.issuer()).clientId("demo-machine").requireDpop(true)
           .clientAuthentication(com.revetsec.oauth.ClientAuthentication.fromClientSecretBasic(secret)).allowInsecureLoopback(!tls).build();
   var tokens=assertInstanceOf(com.revetsec.oauth.OAuthTokenRequestResult.Succeeded.class,client.requestClientCredentialsResult(
           com.revetsec.oauth.TokenRequestOptions.builder().resources(java.util.List.of(selected.resource()))
                   .scopes(java.util.Set.copyOf(selected.scopes())).build())).getTokens();
   var signed=com.revetsec.oauth.DpopRequestSigner.fromDefaults().sign(tokens.getAccessToken(),"POST",config.resource);
   String auth="Authorization: "+signed.getAuthorizationHeaderValue()+"\r\n";
   String proof="Dpop: "+signed.getDpopHeaderValue()+"\r\n";
   assertTrue(rawFields(config.mcpPort,authority,auth).startsWith("HTTP/1.1 401 "));
   assertTrue(rawFields(config.mcpPort,authority,proof).startsWith("HTTP/1.1 400 "));
   String duplicate=rawFields(config.mcpPort,authority,auth+proof+proof).toLowerCase(java.util.Locale.ROOT);
   assertTrue(duplicate.startsWith("http/1.1 400 "));
   assertTrue(duplicate.contains("www-authenticate: dpop "));
   assertFalse(duplicate.contains("www-authenticate: bearer "));
   assertTrue(rawFields(config.mcpPort,authority,auth+auth+proof).startsWith("HTTP/1.1 400 "));
   assertTrue(rawFields(config.mcpPort,authority,auth+"Authorization: Bearer example\r\n"+proof).startsWith("HTTP/1.1 400 "));
   for(String compact:List.of(signed.getDpopHeaderValue().substring(0,128),"a".repeat(8192),"a".repeat(8193))) {
    String denied=rawFields(config.mcpPort,authority,auth+"DPoP: "+compact+"\r\n").toLowerCase(java.util.Locale.ROOT);
    assertTrue(denied.startsWith("http/1.1 401 "));
    assertTrue(denied.contains("www-authenticate: dpop "));
    assertTrue(denied.contains("invalid_dpop_proof"));
    assertFalse(denied.contains("www-authenticate: bearer "));
   }
   var limited=assertInstanceOf(com.revetsec.oauth.OAuthTokenRequestResult.Succeeded.class,
           client.requestClientCredentialsResult(com.revetsec.oauth.TokenRequestOptions.builder()
                   .resources(List.of(selected.resource())).scopes(java.util.Set.of("mcp:discover")).build()))
           .getTokens().getAccessToken();
   String scopeDenied=boundCall(config,limited).toLowerCase(java.util.Locale.ROOT);
   assertTrue(scopeDenied.startsWith("http/1.1 403 "));
   assertTrue(scopeDenied.contains("www-authenticate: dpop ") && scopeDenied.contains("insufficient_scope"));
   assertFalse(scopeDenied.contains("insufficient_user_authentication") || scopeDenied.contains("acr_values")
           || scopeDenied.contains("max_age") || scopeDenied.contains("location: "));
   assertTrue(rawFields(config.mcpPort,authority,auth+proof).startsWith("HTTP/1.1 200 "));
   assertTrue(rawFields(config.mcpPort,authority,auth+proof).startsWith("HTTP/1.1 401 "));
   assertTrue(rawMcp(config.mcpPort,authority,tokens.getAccessToken().getValue()).startsWith("HTTP/1.1 401 "));

   var sealer=com.revetsec.StateSealer.withActiveKey(com.revetsec.SealingKey.fromBase64("client",
           java.util.Base64.getEncoder().encodeToString(LocalInputs.randomBytes()))).build();
   var user=com.revetsec.oauth.OAuthClient.withIssuer(selected.issuer()).clientId("demo-public")
           .clientAuthentication(com.revetsec.oauth.ClientAuthentication.noneInstance()).allowInsecureLoopback(!tls)
           .redirectUri(config.redirect).resources(java.util.List.of(selected.resource())).scopes(java.util.Set.copyOf(selected.scopes()))
           .requireDpop(true).dpopKeySealer(sealer).build();
   var start=user.beginAuthorization();
   assertTrue(start.getAuthorizationUri().getRawQuery().contains("dpop_jkt="));
   String pending=start.getPendingAuthorization().toSealedForm(sealer,"login");
   var browser=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
   String location=approve(browser,config,start.getAuthorizationUri().getRawQuery());
   String query=location.substring(config.redirect.toString().length()+1);
   var redirect=assertInstanceOf(com.revetsec.oauth.AuthorizationResponseParseResult.Succeeded.class,
           com.revetsec.oauth.AuthorizationResponse.fromQueryStringResult(query)).getResponse();
   var login=assertInstanceOf(com.revetsec.oauth.AuthorizationCompletionResult.Succeeded.class,user.completeAuthorizationResult(
           redirect,com.revetsec.oauth.PendingAuthorizationSource.fromSealedForm(pending,sealer,"login"),config.redirect)).getTokens();
   assertTrue(boundCall(config,login.getAccessToken()).startsWith("HTTP/1.1 200 "));
   var family=new CoordinatedUser(config);
   var rotated=family.rotate(login);
   family.compareDecisions(rotated,false);
   assertTrue(boundCall(config,rotated).startsWith("HTTP/1.1 200 "));
   assertInstanceOf(com.revetsec.oauth.OAuthRevocationResult.Succeeded.class,
           user.revokeResult(rotated.getValue(),com.revetsec.oauth.TokenTypeHint.ACCESS_TOKEN));
   assertTrue(boundCall(config,rotated).startsWith("HTTP/1.1 401 "));
   family.compareDecisions(rotated,true);
   assertTrue(boundCall(config,tokens.getAccessToken()).startsWith("HTTP/1.1 200 "));
  });
 }

 @Test void proxyAuthorityReachesAdmissionWhileOtherAuthoritiesRemainRejected() throws Exception {
  int hp=port(),mp=port();while(mp==hp)mp=port();var base=IssuerApplicationTests.config(hp,mp);
  var config=new IssuerConfig(URI.create("https://localhost:"+hp),URI.create("https://issuer.example:"+mp+"/mcp"),base.redirect,hp,mp,base.loginKey,base.clientKey,base.resourceKey,false);
  var app=new IssuerResources(config,Clock.systemUTC());
  Soklet.run(IssuerPlayground.sokletConfig(app), () -> {
   String authority=config.resource.getRawAuthority();
   String missing=rawMcp(config.mcpPort,authority,null);assertTrue(missing.startsWith("HTTP/1.1 401 "),missing.split("\r\n",2)[0]);assertTrue(missing.toLowerCase(java.util.Locale.ROOT).contains("www-authenticate:"));
   String access=IssuerApplicationTests.scalar(IssuerApplicationTests.issued(app,"mcp:discover mcp:whoami"),"access_token");
   assertTrue(rawMcp(config.mcpPort,authority,access).startsWith("HTTP/1.1 200 "));
   assertTrue(rawMcp(config.mcpPort,"localhost:"+config.mcpPort,access).startsWith("HTTP/1.1 403 "));
   assertTrue(rawMcp(config.mcpPort,"127.0.0.1:"+config.mcpPort,access).startsWith("HTTP/1.1 403 "));
   // Explicit public hosts may use a proxy port; app admission still requires the exact resource authority.
   String wrongPort=rawMcp(config.mcpPort,"issuer.example:"+hp,access);
   assertTrue(wrongPort.startsWith("HTTP/1.1 403 "),wrongPort.split("\r\n",2)[0]);
   assertTrue(rawMcp(config.mcpPort,"unregistered.example:"+config.mcpPort,access).startsWith("HTTP/1.1 421 "));
  });
 }
 private static @NonNull String boundCall(@NonNull IssuerConfig config,com.revetsec.oauth.@NonNull AccessToken token) throws Exception {
  var proof=com.revetsec.oauth.DpopRequestSigner.fromDefaults().sign(token,"POST",config.resource);
  return rawFields(config.mcpPort,config.resource.getRawAuthority(),"Authorization: "+proof.getAuthorizationHeaderValue()
          +"\r\nDPoP: "+proof.getDpopHeaderValue()+"\r\n");
 }
 private static @NonNull String rawMcp(int port,@NonNull String authority,@Nullable String access) throws Exception {
  return rawFields(port,authority,access==null?"":"Authorization: Bearer "+access+"\r\n");
 }
 private static @NonNull String rawFields(int port,@NonNull String authority,@NonNull String fields) throws Exception {
  String body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}";
  boolean tls=Boolean.getBoolean("revetsec.issuerTlsTest") && port==Integer.getInteger("revetsec.issuerTlsMcp");
  try(var socket=tls?javax.net.ssl.SSLSocketFactory.getDefault().createSocket("localhost",port):
          new java.net.Socket(InetAddress.getByName("127.0.0.1"),port)) {
   socket.setSoTimeout(5000);
   if(socket instanceof javax.net.ssl.SSLSocket secure) {
    var options=secure.getSSLParameters();
    options.setEndpointIdentificationAlgorithm("HTTPS");
    secure.setSSLParameters(options);
    secure.startHandshake();
   }
   String request="POST /mcp HTTP/1.1\r\nHost: "+authority+"\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nConnection: close\r\nContent-Length: "+body.getBytes(StandardCharsets.UTF_8).length+"\r\n"+fields+"\r\n"+body;
   socket.getOutputStream().write(request.getBytes(StandardCharsets.UTF_8));socket.getOutputStream().flush();
   byte[] response=socket.getInputStream().readNBytes(16_384);assertTrue(response.length<16_384);
   return new String(response,StandardCharsets.UTF_8);
  }
 }
 private static @NonNull String approve(@NonNull HttpClient client,@NonNull IssuerConfig config,@NonNull String query) throws Exception {
   var anonymous=send(client,URI.create(config.origin+"/authorize?"+query),"GET",null,null,null);
   assertEquals(200,anonymous.statusCode());assertTrue(anonymous.headers().allValues("Set-Cookie").isEmpty());
   var admitted=send(client,URI.create(config.origin+"/session?"+query),"POST","begin=1",null,config.origin.toString());
   assertEquals(303,admitted.statusCode());String initial=admitted.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];
   var login=send(client,URI.create(config.origin+"/authorize?"+query),"GET",null,initial,null);
   assertEquals(200,login.statusCode());String csrf=csrf(login.body());
   var signedIn=send(client,config.origin.resolve("/login"),"POST",IssuerApplicationTests.form(Map.of("csrf",csrf,"flow",flow(login.body()),"key",config.loginKey)),initial,config.origin.toString());
   assertEquals(303,signedIn.statusCode());String cookie=signedIn.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];assertNotEquals(initial,cookie);
   var consent=send(client,config.origin.resolve("/consent"),"GET",null,cookie,null);assertEquals(200,consent.statusCode());
   var complete=send(client,config.origin.resolve("/consent"),"POST",IssuerApplicationTests.form(Map.of("csrf",csrf(consent.body()),"flow",flow(consent.body()),"decision","approve")),cookie,config.origin.toString());
   assertEquals(303,complete.statusCode());String location=complete.headers().firstValue("Location").orElseThrow();assertTrue(location.startsWith(config.redirect+"&code="));
   return location;
 }
 private static @NonNull String flow(@NonNull String html) {
  var match=Pattern.compile("name='flow' value='([A-Za-z0-9_-]{43})'").matcher(html);assertTrue(match.find());return match.group(1);
 }
 private static @NonNull String csrf(@NonNull String html) {
  var match=Pattern.compile("name='csrf' value='([A-Za-z0-9_-]{43})'").matcher(html);assertTrue(match.find());return match.group(1);
 }
 private static @NonNull HttpResponse<@NonNull String> send(@NonNull HttpClient client,@NonNull URI uri,@NonNull String method,@Nullable String body,@Nullable String cookie,@Nullable String origin) throws Exception {
  var builder=HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5));
  if(body==null)builder.method(method,HttpRequest.BodyPublishers.noBody());else builder.header("Content-Type","application/x-www-form-urlencoded").method(method,HttpRequest.BodyPublishers.ofString(body,StandardCharsets.UTF_8));
  if(cookie!=null)builder.header("Cookie",cookie);if(origin!=null)builder.header("Origin",origin);
  return client.send(builder.build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
 }
}
