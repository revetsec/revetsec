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

import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.oauth.server.OAuthClientMetadataPolicy;
import com.revetsec.oauth.server.OAuthIdentityAssertionPolicy;
import com.revetsec.testkit.FakeOidcProvider;
import com.soklet.HttpMethod;
import com.soklet.MarshaledResponse;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** The grant without a browser, with a synthetic identity provider. */
final class IdentityAssertionTests {
 private final SyntheticIdentityProvider provider=new SyntheticIdentityProvider();
 private final IssuerResources app;
 IdentityAssertionTests() throws Exception {
  var base=IssuerApplicationTests.config(8089,8090);
  this.app=new IssuerResources(new IssuerConfig(base.origin,base.resource,base.redirect,URI.create("https://client.example"),8089,8090,base.loginKey,base.clientKey,base.resourceKey,true,false,
    OAuthClientMetadataPolicy.disabledInstance(),OAuthIdentityAssertionPolicy.withAuthorizer(new EnterpriseConnections(provider.publishedKeys())).build()),Clock.systemUTC());
 }
 private @NonNull String assertion(@NonNull SyntheticIdentityProvider from,@NonNull String user,@NonNull String client,@NonNull String audience) throws Exception {
  return from.assertion(user,client,audience,app.config.resource.toString(),"mcp:whoami",Instant.now());
 }
 private @NonNull MarshaledResponse exchange(@NonNull IssuerResources target,@NonNull String assertion) {
  return target.token(IssuerApplicationTests.request(target,HttpMethod.POST,"/token",IssuerApplicationTests.form(Map.of("grant_type","urn:ietf:params:oauth:grant-type:jwt-bearer",
    "assertion",assertion,"client_id","demo-confidential","client_secret",target.config.clientKey)),null));
 }
 private void refused(@NonNull String error,@NonNull String assertion) {
  var response=exchange(app,assertion);assertEquals(400,response.getStatusCode());assertEquals(error,IssuerApplicationTests.scalar(IssuerApplicationTests.text(response),"error"));
 }
 @Test void demoRunsFromAssertionToToolCall() throws Exception {
  List<String> lines=new ArrayList<>();IdentityAssertionDemo.run(lines::add);
  assertEquals(List.of("Exchange: 200, scope mcp:discover mcp:whoami","MCP tool call: 200","Same assertion again: 400 invalid_grant, The identity assertion was already used.",
    "MCP tool call after the account was disabled: 401","New assertion for the disabled account: 400 access_denied, The user or the client may not use this resource."),lines);
 }
 @Test void onlyTheKnownEmployeeOfTheTrustedProviderGetsAToken() throws Exception {
  String issuer=app.config.origin.toString();
  refused("invalid_grant",assertion(new SyntheticIdentityProvider(),"employee-7","demo-confidential",issuer));
  refused("invalid_grant",assertion(provider,"employee-7","demo-public",issuer));refused("invalid_grant",assertion(provider,"employee-7","demo-confidential","https://other.example"));
  refused("access_denied",assertion(provider,"employee-8","demo-confidential",issuer));
  var issued=exchange(app,assertion(provider,"employee-7","demo-confidential",issuer));assertEquals(200,issued.getStatusCode());assertFalse(IssuerApplicationTests.text(issued).contains("refresh_token"));
 }
 /** The test kit's provider plays the customer's identity provider, as in a test of your own application. */
 @Test void testKitCanPlayTheIdentityProvider() throws Exception {
  var customer=FakeOidcProvider.fromIssuer(SyntheticIdentityProvider.ISSUER);var base=app.config;
  var keys=RemoteJwksSource.withUri(URI.create(customer.getIssuer()+"/jwks")).httpClient(customer.getHttpClient()).build();
  var target=new IssuerResources(new IssuerConfig(base.origin,base.resource,base.redirect,URI.create("https://client.example"),8089,8090,base.loginKey,base.clientKey,base.resourceKey,true,false,
    OAuthClientMetadataPolicy.disabledInstance(),OAuthIdentityAssertionPolicy.withAuthorizer(new EnterpriseConnections(keys)).build()),Clock.systemUTC());
  var claims=JwtClaimsSet.builder().subject("employee-7").audiences(List.of(base.origin.toString())).claim("client_id","demo-confidential").claim("resource",base.resource.toString()).claim("scope","mcp:whoami");
  assertEquals(200,exchange(target,customer.issueIdentityAssertion(claims.build())).getStatusCode());
  assertEquals(400,exchange(target,customer.issueIdentityAssertion(claims.audiences(List.of("https://other.example")).build())).getStatusCode());
  // Another token of the same provider, signed with the same key, is no identity assertion.
  assertEquals(400,exchange(target,customer.issueAccessToken(claims.audiences(List.of(base.origin.toString())).build())).getStatusCode());
 }
 @Test void grantIsOffInTheOrdinaryExample() throws Exception {
  var ordinary=IssuerApplicationTests.app();var response=exchange(ordinary,assertion(provider,"employee-7","demo-confidential",ordinary.config.origin.toString()));
  assertEquals(400,response.getStatusCode());assertEquals("unsupported_grant_type",IssuerApplicationTests.scalar(IssuerApplicationTests.text(response),"error"));
 }
}
