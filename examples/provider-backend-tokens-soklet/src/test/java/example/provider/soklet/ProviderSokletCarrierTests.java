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

package example.provider.soklet;

import example.provider.ProviderFixture;
import com.soklet.*;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.net.URLEncoder;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/** Real signed provider validation through actual Soklet request/cookie types; socket matrix is separate. */
final class ProviderSokletCarrierTests {
 private static @NonNull Request request(@NonNull String path,@NonNull String body,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> extra){var headers=new HashMap<String,List<String>>();headers.put("Host",List.of("app.example"));headers.put("Content-Type",List.of("application/x-www-form-urlencoded"));headers.putAll(extra);return Request.withRawUrl(HttpMethod.POST,path).headers(headers).remoteAddress(new InetSocketAddress("127.0.0.1",12345)).body(body.getBytes(StandardCharsets.UTF_8)).build();}
 private static @NonNull String field(@NonNull Response response,@NonNull String field){String body=new String((byte[])response.getBody().orElseThrow(),StandardCharsets.UTF_8);var matcher=java.util.regex.Pattern.compile("\""+field+"\":\"([A-Za-z0-9_-]{43})\"").matcher(body);assertTrue(matcher.find());String value=matcher.group(1);assertFalse(matcher.find());return value;}
 @Test void realGoogleValidationPreservesBothSecurityCookies()throws Exception{
  try(var fixture=new ProviderFixture()){var recipe=new SokletProviderTokensRecipe(fixture.application(),true);var begin=recipe.handle(request("/google/begin","begin=1",Map.of("Origin",List.of("https://app.example"))));assertEquals(200,begin.getStatusCode());String nonce=field(begin,"nonce");String pending=begin.getCookies().get(0).getName()+"="+begin.getCookies().get(0).getValue().orElseThrow();String token=((JsonString)fixture.token("google",nonce,"valid").getMembers().get("token")).getValue();var done=recipe.handle(request("/google/complete","credential="+URLEncoder.encode(token,StandardCharsets.UTF_8)+"&g_csrf_token=TEST-ONLY-csrf",Map.of("Cookie",List.of(pending+"; g_csrf_token=TEST-ONLY-csrf"))));assertEquals(200,done.getStatusCode());assertEquals(2,done.getCookies().size());assertTrue(done.getCookies().stream().anyMatch(cookie->cookie.getName().equals("__Host-provider-session")&&cookie.getSecure()&&cookie.getHttpOnly()&&cookie.getPath().orElseThrow().equals("/")));assertTrue(done.getCookies().stream().anyMatch(cookie->cookie.getName().equals("__Host-provider-login")&&cookie.getMaxAge().orElseThrow().isZero()));}
 }
 @Test void discardedBodiesNeverBecomeSuccessfulPrefixes()throws Exception{try(var fixture=new ProviderFixture()){var recipe=new SokletProviderTokensRecipe(fixture.application(),true);var input=request("/google/begin","begin=1",Map.of("Origin",List.of("https://app.example"))).copy().contentTooLarge(true).finish();assertEquals(413,recipe.handle(input).getStatusCode());assertEquals(0L,((com.revetsec.json.JsonNumber)fixture.control("state").getMembers().get("attempts")).getLongValueExact().orElseThrow());}}
 @Test void trustedTransportDecisionIsIndependentOfForwardedHeaders()throws Exception{try(var fixture=new ProviderFixture()){var recipe=new SokletProviderTokensRecipe(fixture.application(),false);var input=request("/google/begin","begin=1",Map.of("Origin",List.of("https://app.example"),"X-Forwarded-Proto",List.of("https")));assertEquals(400,recipe.handle(input).getStatusCode());}}
 @Test void rawAliasesAndNonemptyQueriesDoNotSelectSuccessfulRoutes()throws Exception{try(var fixture=new ProviderFixture()){var recipe=new SokletProviderTokensRecipe(fixture.application(),true);for(String path:List.of("/google/%62egin","/google/begin?x=1"))assertEquals(400,recipe.handle(request(path,"begin=1",Map.of("Origin",List.of("https://app.example")))).getStatusCode());}}
 @Test void pinnedFrameworkKeepsAnEmptyQueryThatTheApplicationRejects()throws Exception{var input=request("/google/begin?","begin=1",Map.of("Origin",List.of("https://app.example")));assertEquals(Optional.of(""),input.getRawQuery());assertEquals("/google/begin?",input.getRawPathAndQuery());try(var fixture=new ProviderFixture()){assertEquals(400,new SokletProviderTokensRecipe(fixture.application(),true).handle(input).getStatusCode());assertEquals(400,new SokletProviderTokensRecipe(fixture.application(),false).handle(input).getStatusCode());}}
 @Test void duplicateOriginValuesAreNotCollapsed()throws Exception{try(var fixture=new ProviderFixture()){var recipe=new SokletProviderTokensRecipe(fixture.application(),true);assertEquals(403,recipe.handle(request("/google/begin","begin=1",Map.of("Origin",List.of("https://app.example","https://app.example")))).getStatusCode());}}
 @Test void unrelatedAndLongCookiesReachTheHandlerThroughTheRealListener()throws Exception{try(var fixture=new ProviderFixture()){
  var recipe=new SokletProviderTokensRecipe(fixture.application(),true);int port;try(var available=new java.net.ServerSocket(0,1,java.net.InetAddress.getByName("127.0.0.1"))){port=available.getLocalPort();}
  Soklet.run(recipe.configuration(port),()->{
   for(String cookies:List.of("g_state={\"i_l\":0,\"i_ll\":1765843200000}","bad=%FF%ZZ","long="+"x".repeat(16000)))assertEquals(200,session(port,cookies));
   assertEquals(400,session(port,"long="+"x".repeat(16384)));int oversized=session(port,"long="+"x".repeat(32768));assertTrue(oversized>=400&&oversized<500);
  });}}
 private static int session(int port,@NonNull String cookies)throws Exception{try(var socket=new java.net.Socket(java.net.InetAddress.getByName("127.0.0.1"),port)){socket.setSoTimeout(5000);
  socket.getOutputStream().write(("GET /session HTTP/1.1\r\nHost: app.example\r\nCookie: "+cookies+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));socket.getOutputStream().flush();
  String status=new String(socket.getInputStream().readNBytes(12),StandardCharsets.US_ASCII);assertTrue(status.matches("HTTP/1\\.1 [0-9]{3}"),status);return Integer.parseInt(status.substring(9));}}

	@Test void appleUsesOneNativeRequestBindingAndNoBrowserCookies() throws Exception {
		try (var fixture = new ProviderFixture()) {
			var recipe = new SokletProviderTokensRecipe(fixture.application(), true);
			assertEquals(403, recipe.handle(request("/apple/begin", "begin=1", Map.of("Origin", List.of("https://app.example")))).getStatusCode());
			var begin = recipe.handle(request("/apple/begin", "begin=1", Map.of()));
			assertEquals(200, begin.getStatusCode());
			assertTrue(begin.getCookies().isEmpty());
			var token = (JsonString) fixture.token("apple", field(begin, "nonce"), "valid").getMembers().get("token");
			String body = "request_id=" + field(begin, "request_id") + "&request_binding=" + field(begin, "request_binding")
					+ "&identity_token=" + URLEncoder.encode(token.getValue(), StandardCharsets.UTF_8);
			assertEquals(403, recipe.handle(request("/apple/complete", body, Map.of("Cookie", List.of("a=b")))).getStatusCode());
			var done = recipe.handle(request("/apple/complete", body, Map.of()));
			assertEquals(200, done.getStatusCode());
			assertTrue(done.getCookies().isEmpty());
			assertEquals(401, recipe.handle(request("/apple/complete", body, Map.of())).getStatusCode());
		}
	}
}
