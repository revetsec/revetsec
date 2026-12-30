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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcClient;
import com.revetsec.testkit.FakeOidcProvider;
import com.revetsec.testkit.VirtualPasskeyDevice;
import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRelyingParty;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Signs a user in, checks an access token and uses a passkey from a named module that requires only the kit. */
public final class ModuleConsumer {
    private ModuleConsumer() {
    }

    public static void main(String[] args) {
        FakeOidcProvider provider = FakeOidcProvider.fromIssuer("https://login.example.com");
        OidcClient client = OidcClient.withIssuer(provider.getIssuer()).clientId("web-app")
                .clientAuthentication(ClientAuthentication.fromClientSecretBasic("any secret"))
                .redirectUri(URI.create("https://app.example.com/callback")).httpClient(provider.getHttpClient()).build();
        AccessTokenValidator validator = JwtAccessTokenValidator.withIssuer(provider.getIssuer())
                .expectedAudiences(Set.of("https://api.example.com")).httpClient(provider.getHttpClient()).build();

        OidcAuthentication alice = provider.signIn(client, JwtClaimsSet.builder().subject("alice").build());
        check("alice".equals(alice.getSubject()), "the subject of the signed-in user");
        check(provider.verifyAccessToken(validator, JwtClaimsSet.builder().subject("alice")
                .audiences(List.of("https://api.example.com")).build()).getSubject().equals(Optional.of("alice")),
                "the subject of the access token");
        KitChecks.checkKits();
        checkPasskey();
        check("com.revetsec.testkit".equals(FakeOidcProvider.class.getModule().getName()), "the kit's module name");
        check("com.revetsec".equals(OidcClient.class.getModule().getName()), "the library's module name");
        System.out.println("Module path consumer passed.");
    }

    private static void checkPasskey() {
        WebAuthnRecoveryGate open = remaining -> new WebAuthnRecoveryGate.Permit() {
            @Override
            public Boolean isCurrent() {
                return true;
            }

            @Override
            public void close() {
            }
        };
        String key = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
        WebAuthnRelyingParty relyingParty = WebAuthnRelyingParty.withRelyingPartyId("app.example.com")
                .relyingPartyName("Example").allowedOrigins(Set.of("https://app.example.com")).credentialNamespace("example")
                .store(InMemoryWebAuthnStore.fromLimits(100, 1_000_000L))
                .stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("test", key)).build()).recoveryGate(open).build();
        VirtualPasskeyDevice device = VirtualPasskeyDevice.fromOrigin("https://app.example.com");
        byte[] alice = {1, 2, 3};

        check(device.register(relyingParty, WebAuthnRegistrationOptions.withUserHandle(alice).userName("alice")
                .userDisplayName("Alice").build()).isBackedUp(), "the backup state of the passkey");
        check(Arrays.equals(alice, device.signIn(relyingParty).getUserHandle()), "the account of the passkey");
    }

    private static void check(boolean passed, String description) {
        if (!passed)
            throw new AssertionError("Unexpected value for " + description);
    }
}
