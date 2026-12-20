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

import com.revetsec.oauth.server.OAuthClientMetadataPolicy;
import com.revetsec.oauth.server.OAuthIdentityAssertionPolicy;
import com.soklet.Soklet;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.jspecify.annotations.NonNull;

/**
 * Access without a browser (ID-JAG): an employee's client exchanges an assertion of the customer's identity provider for an
 * access token and calls the MCP tool. Issuer, provider and client all run in this process, on loopback ports, with new keys.
 */
public final class IdentityAssertionDemo {
    private IdentityAssertionDemo() {}
    public static void main(java.lang.@NonNull String @NonNull [] args) throws Exception {run(System.out::println);}
    /** Reports only what happened. Assertions, tokens and secrets never belong into a log. */
    static void run(@NonNull Consumer<@NonNull String> report) throws Exception {
        int http=port(),mcp=port();while(mcp==http) mcp=port();
        URI origin=URI.create("http://127.0.0.1:"+http),resource=URI.create("http://127.0.0.1:"+mcp+"/mcp"),redirect=URI.create("https://client.example/callback");
        SyntheticIdentityProvider provider=new SyntheticIdentityProvider();
        EnterpriseConnections connections=new EnterpriseConnections(provider.publishedKeys());
        IssuerConfig config=new IssuerConfig(origin,resource,redirect,URI.create("https://client.example"),http,mcp,LocalInputs.randomId(),LocalInputs.randomId(),LocalInputs.randomId(),
                true,false,OAuthClientMetadataPolicy.disabledInstance(),OAuthIdentityAssertionPolicy.withAuthorizer(connections).build());
        IssuerResources app=new IssuerResources(config,Clock.systemUTC());
        Soklet.run(IssuerPlayground.sokletConfig(app),() -> {
            HttpClient client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
            String assertion=assertion(provider,config);
            HttpResponse<String> issued=exchange(client,config,assertion);report.accept("Exchange: "+issued.statusCode()+", scope "+member(issued.body(),"scope"));
            String token=member(issued.body(),"access_token");
            report.accept("MCP tool call: "+whoami(client,config,token));
            report.accept("Same assertion again: "+refusal(exchange(client,config,assertion)));
            // The account leaves the customer. First no new access, then no old access.
            connections.disable(IssuerConfig.SUBJECT);app.server.revokeSubject(IssuerConfig.SUBJECT);
            report.accept("MCP tool call after the account was disabled: "+whoami(client,config,token));
            report.accept("New assertion for the disabled account: "+refusal(exchange(client,config,assertion(provider,config))));
        });
    }
    private static @NonNull String assertion(@NonNull SyntheticIdentityProvider provider,@NonNull IssuerConfig config) throws java.security.GeneralSecurityException {
        return provider.assertion("employee-7","demo-confidential",config.origin.toString(),config.resource.toString(),"mcp:discover mcp:whoami",Clock.systemUTC().instant());
    }
    private static @NonNull HttpResponse<@NonNull String> exchange(@NonNull HttpClient client,@NonNull IssuerConfig config,@NonNull String assertion) throws Exception {
        String form=Map.of("grant_type","urn:ietf:params:oauth:grant-type:jwt-bearer","assertion",assertion,"client_id","demo-confidential","client_secret",config.clientKey).entrySet().stream()
                .map(field -> field.getKey()+"="+URLEncoder.encode(field.getValue(),StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        return client.send(HttpRequest.newBuilder(config.origin.resolve("/token")).timeout(Duration.ofSeconds(5)).header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(),HttpResponse.BodyHandlers.ofString());
    }
    private static int whoami(@NonNull HttpClient client,@NonNull IssuerConfig config,@NonNull String token) throws Exception {
        return client.send(HttpRequest.newBuilder(config.resource).timeout(Duration.ofSeconds(5)).header("Content-Type","application/json").header("Accept","application/json, text/event-stream")
                .header("MCP-Protocol-Version","2025-11-25").header("Authorization","Bearer "+token)
                .POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}")).build(),HttpResponse.BodyHandlers.discarding()).statusCode();
    }
    private static @NonNull String refusal(@NonNull HttpResponse<@NonNull String> response) {
        return response.statusCode()+" "+member(response.body(),"error")+", "+member(response.body(),"error_description");
    }
    private static @NonNull String member(@NonNull String json,@NonNull String name) {
        Matcher match=Pattern.compile("\""+name+"\":\"([^\"]*)\"").matcher(json);if(!match.find()) throw new IllegalStateException("Unexpected response.");return match.group(1);
    }
    private static int port() throws java.io.IOException {try(ServerSocket socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) {return socket.getLocalPort();}}
}
