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

package com.revetsec.internal.webauthn;

import com.revetsec.StateSealer;
import com.revetsec.internal.Limits;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.crypto.SealedStateType;
import com.revetsec.internal.crypto.UnsealException;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.webauthn.WebAuthnStoreKey;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;

import static java.util.Objects.requireNonNull;

/**
 * Seals a passkey sign-in that waits for another factor, so that the application can keep it between requests and
 * nodes. The value holds the user handle and the credential ID. Opening it returns those two and never a proof: what
 * may happen to the account and the passkey is decided from the store afterwards.
 * <p>
 * The seal binds the namespace, the RP ID and the browser binding, so a value of another relying party or another
 * browser does not open. The age is checked with the relying party's clock. Every store operation that follows is
 * unavailable when that clock is more than five seconds off the store's time. The sign-in time comes from the store commit.
 * The opening node's clock can extend the age by five seconds, and rounding to a whole second by one more.
 */
@ThreadSafe
public final class WebAuthnSignInSealer {
    private final @NonNull StateSealer sealer;
    private final @NonNull Clock clock;
    private final byte @NonNull [] relyingPartyAddress;

    public WebAuthnSignInSealer(@NonNull String namespace, @NonNull String relyingPartyId,
            @NonNull StateSealer sealer, @NonNull Clock clock) {
        this.relyingPartyAddress = WebAuthnStoreKey.forNamespaceClock(namespace, relyingPartyId).getStorageKey()
                .getBytes(StandardCharsets.US_ASCII);
        this.sealer = requireNonNull(sealer);
        this.clock = requireNonNull(clock);
    }

    /** The age counts from the sign-in, so sealing the same sign-in again gains no time. */
    public @NonNull String seal(@NonNull Instant signedInAt, byte @NonNull [] userHandle,
            byte @NonNull [] credentialId, byte @NonNull [] browserBinding) {
        byte[] plaintext = new byte[1 + userHandle.length + credentialId.length];
        plaintext[0] = (byte) userHandle.length;
        System.arraycopy(userHandle, 0, plaintext, 1, userHandle.length);
        System.arraycopy(credentialId, 0, plaintext, 1 + userHandle.length, credentialId.length);
        return SealedStateAccess.get().seal(this.sealer, SealedStateType.WEBAUTHN_SIGN_IN, Base64Url.encode(plaintext),
                context(browserBinding), signedInAt.plus(Limits.WEBAUTHN_SEALED_SIGN_IN_AGE.getCapDuration()));
    }

    /** Returns null for a value that is too old, was changed, or belongs to another relying party, browser or key. */
    public @Nullable SignIn open(@NonNull String sealed, byte @NonNull [] browserBinding) {
        try {
            return new SignIn(Base64Url.decode(SealedStateAccess.get().unseal(this.sealer,
                    SealedStateType.WEBAUTHN_SIGN_IN, sealed, context(browserBinding), this.clock)));
        } catch (UnsealException | EncodingException refused) {
            return null;
        }
    }

    /** A seal context holds at most 256 characters, so it names the relying party and the binding by one digest. */
    private @NonNull String context(byte @NonNull [] browserBinding) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(this.relyingPartyAddress);
            return Base64Url.encode(digest.digest(browserBinding));
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 unavailable", failure);
        }
    }

    /** The account and the passkey of a sign-in that opened. */
    @Immutable
    public static final class SignIn {
        private final byte @NonNull [] userHandle;
        private final byte @NonNull [] credentialId;
        private SignIn(byte @NonNull [] plaintext) {
            int credentialStart = 1 + plaintext[0];
            this.userHandle = Arrays.copyOfRange(plaintext, 1, credentialStart);
            this.credentialId = Arrays.copyOfRange(plaintext, credentialStart, plaintext.length);
        }
        public byte @NonNull [] userHandle() { return this.userHandle.clone(); }
        public byte @NonNull [] credentialId() { return this.credentialId.clone(); }
        @Override public @NonNull String toString() { return "SignIn{identity=<redacted>}"; }
    }
}
