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

package com.revetsec.webauthn;

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import java.time.Instant;

import static java.util.Objects.requireNonNull;

/** Engine-created proof of a committed, stored-key passkey sign-in. The application still decides whether to create a
 * session; it checks {@link #isUserVerificationEstablished()} first. A sensitive action needs
 * {@link WebAuthnReauthentication} and a second factor needs {@link WebAuthnSecondFactor}.
 * @since 1.0.0 */
@Immutable
public final class WebAuthnAuthentication {
    private final @NonNull String credentialNamespace;
    private final @NonNull String relyingPartyId;
    private final byte @NonNull [] userHandle;
    private final byte @NonNull [] credentialId;
    private final boolean backupEligible;
    private final boolean backedUp;
    private final boolean userVerificationEstablished;
    private final @NonNull Instant signedInAt;
    WebAuthnAuthentication(@NonNull String credentialNamespace, @NonNull String relyingPartyId,
            byte @NonNull [] userHandle, byte @NonNull [] credentialId,
            boolean backupEligible, boolean backedUp, boolean userVerificationEstablished,
            @NonNull Instant signedInAt) {
        this.credentialNamespace = requireNonNull(credentialNamespace);
        this.relyingPartyId = requireNonNull(relyingPartyId);
        this.userHandle = requireNonNull(userHandle).clone();
        this.credentialId = requireNonNull(credentialId).clone();
        if (backedUp && !backupEligible)
            throw new IllegalArgumentException("Invalid WebAuthn backup state");
        this.backupEligible = backupEligible;
        this.backedUp = backedUp;
        this.userVerificationEstablished = userVerificationEstablished;
        this.signedInAt = requireNonNull(signedInAt);
    }
    /** When the age of a sealed form starts. */
    @NonNull Instant signedInAt() { return this.signedInAt; }
    /** Returns the configured namespace.
     * @return namespace
     * @since 1.0.0 */
    public @NonNull String getCredentialNamespace() { return this.credentialNamespace; }
    /** Returns the configured RP ID.
     * @return relying-party ID
     * @since 1.0.0 */
    public @NonNull String getRelyingPartyId() { return this.relyingPartyId; }
    /** Returns the authoritative account handle.
     * @return defensive handle copy
     * @since 1.0.0 */
    public byte @NonNull [] getUserHandle() { return this.userHandle.clone(); }
    /** Returns the verified credential ID.
     * @return defensive ID copy
     * @since 1.0.0 */
    public byte @NonNull [] getCredentialId() { return this.credentialId.clone(); }
    /** Returns the credential's permanent backup eligibility.
     * @return backup eligibility
     * @since 1.0.0 */
    public @NonNull Boolean isBackupEligible() { return Boolean.valueOf(this.backupEligible); }
    /** Returns the backup state stored by this successful authentication.
     * @return current backed-up state
     * @since 1.0.0 */
    public @NonNull Boolean isBackedUp() { return Boolean.valueOf(this.backedUp); }
    /** Returns whether user verification is established for this credential: its registration showed it, its import
     * recorded it, or the application recorded it with {@link WebAuthnRelyingParty#establishUserVerificationResult}.
     * <p>
     * This sign-in did show user verification. But a passkey that the browser created without asking, or that was
     * imported without a record of it, had never shown it here before, so nothing yet says that the verified person is
     * the account owner. If the value is {@code false}, ask for another factor of the account before you create a full
     * session. Keep this sign-in until then with {@link WebAuthnRelyingParty#toSealedSignIn}, and finish it with
     * {@link WebAuthnRelyingParty#establishUserVerificationResult}. This passkey is not another factor: for a security
     * key, pass the sealed sign-in to
     * {@link WebAuthnRelyingParty#beginSecondFactorResult(String, com.revetsec.OperationBinding)}.
     * Until then every sign-in reports {@code false}, and the credential cannot complete a reauthentication.
     * @return whether user verification is established
     * @since 1.2.0 */
    public @NonNull Boolean isUserVerificationEstablished() {
        return Boolean.valueOf(this.userVerificationEstablished);
    }
    /** Redacts the account and credential.
     * @return a fixed description
     * @since 1.0.0 */
    @Override public @NonNull String toString() { return "WebAuthnAuthentication{identity=<redacted>}"; }
}
