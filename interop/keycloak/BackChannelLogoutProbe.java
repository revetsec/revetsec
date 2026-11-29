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

import com.revetsec.BrowserBinding;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcClient;
import com.sun.net.httpserver.HttpServer;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.jspecify.annotations.NonNull;

/** Runs in a private loopback namespace with the imported test realm and its test CA. */
final class BackChannelLogoutProbe {
    private static final String ISSUER = "https://localhost:8444/realms/revetsec-test";
    private static final URI CALLBACK = URI.create("http://localhost:8080/callback");
    private static final String LOCAL_SESSION = "fixture-session";

    // Each RP registration has its own session store. No refresh token is retained in this fixture.
    private record Session(@NonNull String issuer, @NonNull String subject, @NonNull Optional<@NonNull String> sid) {
        boolean matches(OidcBackChannelLogoutResult.@NonNull Verified token) {
            return issuer.equals(token.getIssuer())
                    && token.getSubject().map(subject::equals).orElse(true)
                    && (token.getSessionId().isEmpty() || token.getSessionId().equals(sid));
        }
        @Override public @NonNull String toString() { return "Session{<redacted>}"; }
    }

    public static void main(@NonNull String @NonNull [] args) throws Exception {
        var browser = HttpClient.newBuilder().cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                .connectTimeout(Duration.ofSeconds(3)).build();
        var ready = HttpRequest.newBuilder(URI.create(ISSUER + "/.well-known/openid-configuration"))
                .timeout(Duration.ofSeconds(3)).GET().build();
        long deadline = System.nanoTime() + Duration.ofMinutes(2).toNanos();
        while (true) {
            try {
                if (browser.send(ready, HttpResponse.BodyHandlers.discarding()).statusCode() == 200) break;
            } catch (java.io.IOException starting) { /* provider is still starting */ }
            if (System.nanoTime() - deadline >= 0) throw new IllegalStateException("Keycloak did not start");
            Thread.sleep(500);
        }
        OidcClient client = OidcClient.withIssuer(ISSUER).clientId("revetsec-test-client")
                .clientAuthentication(ClientAuthentication.fromClientSecretBasic("test-only-client-secret-not-a-real-secret"))
                .redirectUri(CALLBACK).allowInsecureLoopback(true).build();
        var sessions = new ConcurrentHashMap<String, Session>();
        var delivered = new CountDownLatch(1);
        var acknowledged = new java.util.concurrent.atomic.AtomicBoolean();
        var receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 8787), 0);
        receiver.createContext("/backchannel", exchange -> {
            try (exchange) {
                int status = 400;
                if ("POST".equals(exchange.getRequestMethod())) {
                    byte[] body = exchange.getRequestBody().readNBytes(65_537);
                    var result = client.verifyBackChannelLogoutResult(
                            exchange.getRequestHeaders().getOrDefault("Content-Type", List.of()), body);
                    if (result instanceof OidcBackChannelLogoutResult.Verified verified) {
                        sessions.values().removeIf(session -> session.matches(verified));
                        status = 200;
                    }
                }
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                exchange.sendResponseHeaders(status, -1);
                acknowledged.set(status == 200);
            } finally {
                delivered.countDown();
            }
        });
        receiver.start();
        try {
            OidcAuthentication auth = login(client, browser);
            sessions.put(LOCAL_SESSION, new Session(auth.getIssuer(), auth.getSubject(), auth.getSessionReference().getSessionId()));
            System.out.println("LOCAL_SESSION_ACTIVE");
            if (!delivered.await(90, TimeUnit.SECONDS)) throw new IllegalStateException("Provider logout did not arrive");
            if (!acknowledged.get()) throw new IllegalStateException("The provider logout was not acknowledged");
            if (sessions.containsKey(LOCAL_SESSION)) throw new IllegalStateException("The registered session is still active");
            System.out.println("KEYCLOAK_BACKCHANNEL_LOGOUT_PASSED");
        } finally { receiver.stop(0); }
    }

    private static @NonNull OidcAuthentication login(@NonNull OidcClient client, @NonNull HttpClient browser) throws Exception {
        var redirect = client.beginAuthentication();
        var store = InMemoryPendingAuthorizationStore.builder().build();
        var binding = BrowserBinding.fresh();
        if (redirect.getPendingAuthorization().saveToResult(store, binding) != PendingAuthorizationSaveResult.SAVED)
            throw new IllegalStateException("Pending state unavailable");
        var page = browser.send(HttpRequest.newBuilder(redirect.getAuthorizationUri()).timeout(Duration.ofSeconds(10))
                .GET().build(), HttpResponse.BodyHandlers.ofString());
        var loginForm = Pattern.compile("<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"", Pattern.DOTALL).matcher(page.body());
        if (page.statusCode() != 200 || !loginForm.find()) throw new IllegalStateException("Login form unavailable");
        var action = URI.create(loginForm.group(1).replace("&amp;", "&"));
        if (!"https".equals(action.getScheme()) || !"localhost:8444".equals(action.getRawAuthority()))
            throw new IllegalStateException("Unexpected login target");
        var login = browser.send(HttpRequest.newBuilder(action).timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("username=test-user&password=test-only-password-not-a-secret&credentialId="))
                .build(), HttpResponse.BodyHandlers.discarding());
        if (login.statusCode() != 302) throw new IllegalStateException("Login failed");
        URI location = URI.create(login.headers().firstValue("Location").orElseThrow());
        if (!CALLBACK.getScheme().equals(location.getScheme()) || !CALLBACK.getRawAuthority().equals(location.getRawAuthority())
                || !CALLBACK.getRawPath().equals(location.getRawPath()) || location.getRawFragment() != null)
            throw new IllegalStateException("Unexpected callback");
        var parsed = AuthorizationResponse.fromQueryStringResult(location.getRawQuery());
        if (!(parsed instanceof AuthorizationResponseParseResult.Succeeded success)) throw new IllegalStateException("Callback failed");
        var outcome = client.completeAuthenticationResult(success.getResponse(), PendingAuthorizationSource.fromStore(store, binding), CALLBACK);
        if (!(outcome instanceof OidcAuthenticationResult.Succeeded authenticated)) throw new IllegalStateException("Authentication failed");
        return authenticated.getAuthentication();
    }
}
