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

package example.app;

import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.testkit.FakeOidcCallback;
import com.revetsec.testkit.FakeOidcProvider;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** Uses the installed kit on the class path the way an application's tests do. */
final class SignInTests {
    private static final URI CALLBACK = URI.create("https://app.example.com/callback");
    private static final String API = "https://api.example.com";

    private final FakeOidcProvider provider = FakeOidcProvider.fromIssuer("https://login.example.com");
    private final OidcClient client = OidcClient.withIssuer(provider.getIssuer()).clientId("web-app")
            .clientAuthentication(ClientAuthentication.fromClientSecretBasic("any secret")).redirectUri(CALLBACK)
            .httpClient(provider.getHttpClient()).build();
    private final InMemoryPendingAuthorizationStore store = InMemoryPendingAuthorizationStore.builder().build();
    private final BrowserBinding browser = BrowserBinding.fresh();

    private URI login() {
        AuthorizationRedirect redirect = client.beginAuthentication();
        assertEquals(PendingAuthorizationSaveResult.SAVED,
                redirect.getPendingAuthorization().saveToResult(store, browser));
        return redirect.getAuthorizationUri();
    }

    private OidcAuthenticationResult callback(FakeOidcCallback callback) {
        AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
                AuthorizationResponse.fromQueryStringResult(callback.getUri().getRawQuery())).getResponse();
        return client.completeAuthenticationResult(response, PendingAuthorizationSource.fromStore(store, browser), CALLBACK);
    }

    @Test
    void theUserSignsIn() {
        OidcAuthenticationResult result = callback(provider.approve(login(), JwtClaimsSet.builder().subject("alice").build()));

        assertEquals("alice", assertInstanceOf(OidcAuthenticationResult.Succeeded.class, result)
                .getAuthentication().getSubject());
    }

    @Test
    void theUserCancels() {
        assertInstanceOf(OidcAuthenticationResult.Denied.class, callback(provider.reject(login(), "access_denied")));
    }

    @Test
    void aServiceTestGetsASignedInUserInOneCall() {
        OidcAuthentication alice = provider.signIn(client, JwtClaimsSet.builder().subject("alice")
                .claim("email", "alice@example.com").build());

        assertEquals("alice", alice.getSubject());
    }

    @Test
    void anApiAcceptsItsOwnAccessTokensOnly() {
        AccessTokenValidator validator = JwtAccessTokenValidator.withIssuer(provider.getIssuer())
                .expectedAudiences(Set.of(API)).httpClient(provider.getHttpClient()).build();

        assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(token(API)));
        assertInstanceOf(AccessTokenValidationResult.Rejected.class,
                validator.validateResult(token("https://another-api.example.com")));
    }

    private BearerToken token(String audience) {
        String value = provider.issueAccessToken(JwtClaimsSet.builder().subject("alice").audiences(List.of(audience)).build());
        return assertInstanceOf(BearerTokenResult.Present.class,
                BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + value))).getToken();
    }
}
