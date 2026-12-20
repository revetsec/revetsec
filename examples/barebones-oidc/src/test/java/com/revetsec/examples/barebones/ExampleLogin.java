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
package com.revetsec.examples.barebones;

import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.AuthorizationRequestOptions;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcObserver;
import com.revetsec.testkit.FakeOidcCallback;
import com.revetsec.testkit.FakeOidcProvider;
import org.jspecify.annotations.NonNull;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** The application and the provider it signs in with. The client is the one the launcher builds, with the provider's
 * HTTP client and a count of the requests it makes. */
final class ExampleLogin {
    static final @NonNull URI ISSUER = URI.create("https://accounts.example");
    static final @NonNull URI AUTHORIZATION_ORIGIN = URI.create("https://authorize.example");
    static final @NonNull URI LOGIN_ORIGIN = URI.create("https://login.example");
    static final @NonNull URI APP_ORIGIN = URI.create("https://localhost:8443");
    static final @NonNull String SUBJECT = "TEST-ONLY-private-subject";
    final @NonNull FakeOidcProvider provider;
    final @NonNull AtomicInteger tokenPosts = new AtomicInteger();
    final @NonNull AtomicInteger keyGets = new AtomicInteger();
    private final @NonNull Clock clock;

    ExampleLogin(@NonNull Clock clock) { this(clock, AUTHORIZATION_ORIGIN); }

    /** Like many providers that accept S256, this one does not list it in its metadata. */
    ExampleLogin(@NonNull Clock clock, @NonNull URI authorizationOrigin) {
        this.clock = clock;
        this.provider = FakeOidcProvider.withIssuer(ISSUER.toString()).clock(clock).metadata(JsonObject.builder()
                .put("authorization_endpoint", authorizationOrigin.resolve("/authorize").toString())
                .putNull("code_challenge_methods_supported").build()).build();
    }

    @NonNull OidcApplication application(int sessions, int pendingEntries,
                                         AuthorizationRequestOptions.@NonNull ResponseMode mode) {
        return application(sessions, new PendingStore(this.clock, pendingEntries, 262_144), mode);
    }

    @NonNull OidcApplication application(int sessions, @NonNull PendingStore store,
                                         AuthorizationRequestOptions.@NonNull ResponseMode mode) {
        OidcClient client = BarebonesOidc.clientBuilder(ISSUER, APP_ORIGIN, Map.of("OIDC_CLIENT_ID", "example-client"), this.clock)
                .clockSkew(Duration.ZERO).httpClient(this.provider.getHttpClient()).observer(new OidcObserver() {
                    @Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) {
                        if (endpoint == OAuthEndpoint.TOKEN) tokenPosts.incrementAndGet();
                    }
                    @Override public void willFetchJwks(@NonNull URI jwksUri) { keyGets.incrementAndGet(); }
                }).build();
        client.warmUp();
        return new OidcApplication(client, APP_ORIGIN, Set.of(AUTHORIZATION_ORIGIN), LOGIN_ORIGIN, this.clock, sessions, store, mode);
    }

    /** The user signs in. {@code claims} adds to the ID token or replaces what the provider would send. */
    @NonNull String approve(@NonNull URI location, JwtClaimsSet.@NonNull Builder claims) {
        return parameters(this.provider.approve(location, claims.subject(SUBJECT).build()));
    }

    /** The user cancels. */
    @NonNull String cancel(@NonNull URI location) {
        return parameters(this.provider.reject(location, "access_denied"));
    }

    private static @NonNull String parameters(@NonNull FakeOidcCallback callback) {
        return callback.getFormBody().orElseGet(() -> callback.getUri().getRawQuery());
    }
}
