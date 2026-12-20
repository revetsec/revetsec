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

import static java.util.Objects.requireNonNull;

/** Engine-created proof that someone holds a registered credential of an account whose first factor the application
 * already verified. It is not a sign-in by itself: the application combines it with that first factor, for the same
 * browser session and account, before it creates a signed-in session.
 * @since 1.2.0 */
@Immutable
public final class WebAuthnSecondFactor {
    private final @NonNull String credentialNamespace;
    private final @NonNull String relyingPartyId;
    private final byte @NonNull [] userHandle;
    private final byte @NonNull [] credentialId;
    private final @NonNull String ceremonyId;
    private final boolean userVerified;
    private final boolean backupEligible;
    private final boolean backedUp;

    WebAuthnSecondFactor(@NonNull String credentialNamespace, @NonNull String relyingPartyId,
            byte @NonNull [] userHandle, byte @NonNull [] credentialId, @NonNull String ceremonyId,
            boolean userVerified, boolean backupEligible, boolean backedUp) {
        this.credentialNamespace = requireNonNull(credentialNamespace);
        this.relyingPartyId = requireNonNull(relyingPartyId);
        this.userHandle = requireNonNull(userHandle).clone();
        this.credentialId = requireNonNull(credentialId).clone();
        this.ceremonyId = requireNonNull(ceremonyId);
        if (backedUp && !backupEligible)
            throw new IllegalArgumentException("Invalid WebAuthn backup state");
        this.userVerified = userVerified;
        this.backupEligible = backupEligible;
        this.backedUp = backedUp;
    }
    /** Returns the configured namespace.
     * @return namespace
     * @since 1.2.0 */
    public @NonNull String getCredentialNamespace() { return this.credentialNamespace; }
    /** Returns the configured RP ID.
     * @return relying-party ID
     * @since 1.2.0 */
    public @NonNull String getRelyingPartyId() { return this.relyingPartyId; }
    /** Returns the account handle that the application supplied and the credential belongs to.
     * @return defensive handle copy
     * @since 1.2.0 */
    public byte @NonNull [] getUserHandle() { return this.userHandle.clone(); }
    /** Returns the verified credential ID.
     * @return defensive ID copy
     * @since 1.2.0 */
    public byte @NonNull [] getCredentialId() { return this.credentialId.clone(); }
    /** Returns the completed ceremony ID. Compare it with the pending sign-in that started this ceremony. Do not log it.
     * @return completed ceremony ID
     * @since 1.2.0 */
    public @NonNull String getCeremonyId() { return this.ceremonyId; }
    /** Returns whether this response also showed user verification, for example a PIN. The request does not ask for it.
     * @return whether the authenticator verified the user
     * @since 1.2.0 */
    public @NonNull Boolean isUserVerified() { return Boolean.valueOf(this.userVerified); }
    /** Returns whether the credential can be backed up. A passkey that the account's password manager also holds can be
     * lost together with the password, so it can be a weaker second factor than a hardware security key.
     * @return backup eligibility
     * @since 1.2.0 */
    public @NonNull Boolean isBackupEligible() { return Boolean.valueOf(this.backupEligible); }
    /** Returns the backup state stored by this completion.
     * @return current backed-up state
     * @since 1.2.0 */
    public @NonNull Boolean isBackedUp() { return Boolean.valueOf(this.backedUp); }
    /** Redacts the account, credential and ceremony.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public @NonNull String toString() { return "WebAuthnSecondFactor{identity=<redacted>}"; }
}
