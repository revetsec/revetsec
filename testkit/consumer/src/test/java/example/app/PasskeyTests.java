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

import com.revetsec.OperationBinding;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.testkit.VirtualPasskeyDevice;
import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnAuthenticationRequestResult;
import com.revetsec.webauthn.WebAuthnAuthenticationResult;
import com.revetsec.webauthn.WebAuthnBrowserRequest;
import com.revetsec.webauthn.WebAuthnCredentialRemovalResult;
import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnRegistrationMode;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRegistrationRequestResult;
import com.revetsec.webauthn.WebAuthnRegistrationResult;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnRelyingParty;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Uses the installed kit's passkey device on the class path the way an application's tests do. */
final class PasskeyTests {
    private static final String ORIGIN = "https://app.example.com";
    private static final byte[] ALICE = {1, 2, 3};

    private final WebAuthnRelyingParty relyingParty = relyingParty();
    private final OperationBinding browser = OperationBinding.fresh();

    private static WebAuthnRelyingParty relyingParty() {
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
        return WebAuthnRelyingParty.withRelyingPartyId("app.example.com").relyingPartyName("Example")
                .allowedOrigins(Set.of(ORIGIN)).credentialNamespace("example")
                .store(InMemoryWebAuthnStore.fromLimits(100, 1_000_000L))
                .stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("test", key)).build()).recoveryGate(open).build();
    }

    private static WebAuthnRegistrationOptions alice(WebAuthnRegistrationMode mode) {
        return WebAuthnRegistrationOptions.withUserHandle(ALICE).userName("alice").userDisplayName("Alice").mode(mode).build();
    }

    private WebAuthnAuthenticationResult signIn(VirtualPasskeyDevice device) {
        WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                relyingParty.beginAuthenticationResult(browser)).getRequest();
        return relyingParty.completeAuthenticationResult(request.getCeremonyId(),
                device.get(request.getJson()).getBytes(StandardCharsets.UTF_8), browser);
    }

    @Test
    void theUserRegistersAPasskeyAndSignsIn() {
        VirtualPasskeyDevice device = VirtualPasskeyDevice.fromOrigin(ORIGIN);
        WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                relyingParty.beginRegistrationResult(alice(WebAuthnRegistrationMode.PASSKEY), browser)).getRequest();
        byte[] created = device.create(request.getJson()).getBytes(StandardCharsets.UTF_8);
        byte[] credentialId = assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                relyingParty.completeRegistrationResult(request.getCeremonyId(), created, browser)).getRegistration().getCredentialId();

        assertArrayEquals(ALICE, assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, signIn(device))
                .getAuthentication().getUserHandle());

        assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class, relyingParty.removeCredentialResult(ALICE, credentialId));
        assertEquals(WebAuthnRejectionReason.CREDENTIAL_REMOVED,
                assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class, signIn(device)).getReason());
    }

    @Test
    void aSecurityKeyIsOnlyASecondFactor() {
        VirtualPasskeyDevice key = VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).build();

        assertFalse(key.register(relyingParty, alice(WebAuthnRegistrationMode.SECURITY_KEY)).isUserVerifiedAtRegistration());
        assertArrayEquals(ALICE, key.secondFactor(relyingParty, ALICE).getUserHandle());
        assertTrue(assertThrows(IllegalStateException.class, () -> signIn(key)).getMessage().startsWith("NotAllowedError"));
    }
}
