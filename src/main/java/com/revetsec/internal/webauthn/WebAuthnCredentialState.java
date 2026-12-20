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

import com.revetsec.webauthn.WebAuthnCredentialImport;
import com.revetsec.webauthn.WebAuthnRegistrationMode;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Optional;
import java.util.UUID;

import static java.util.Objects.requireNonNull;

/**
 * Checked credential state and a stateless assertion assessment. A candidate update is only input to a future
 * compare-and-commit operation; it is never an authentication proof. The application store must keep this state
 * authoritative and condition its update on the exact version read with the ceremony and account fence.
 */
@Immutable
final class WebAuthnCredentialState {
    private static final long MAXIMUM_COUNTER = 0xffff_ffffL;

    private final byte @NonNull [] credentialId;
    private final byte @NonNull [] userHandle;
    private final byte @NonNull [] aaguid;
    private final byte @NonNull [] keyCbor;
    private final int algorithm;
    private final long counter;
    /** False for an imported credential whose old system did not record it; the first valid assertion then decides. */
    private final boolean backupEligibilityKnown;
    private final boolean backupEligible;
    private final boolean backedUp;
    private final boolean userVerificationEstablished;
    private final boolean secondFactorOnly;

    private WebAuthnCredentialState(byte @NonNull [] credentialId, byte @NonNull [] userHandle,
            byte @NonNull [] aaguid, byte @NonNull [] keyCbor, int algorithm, long counter,
            boolean backupEligibilityKnown, boolean backupEligible, boolean backedUp,
            boolean userVerificationEstablished, boolean secondFactorOnly) {
        this.credentialId = credentialId.clone();
        this.userHandle = userHandle.clone();
        this.aaguid = aaguid.clone();
        this.keyCbor = keyCbor.clone();
        this.algorithm = algorithm;
        this.counter = counter;
        this.backupEligibilityKnown = backupEligibilityKnown;
        this.backupEligible = backupEligible;
        this.backedUp = backedUp;
        this.userVerificationEstablished = userVerificationEstablished;
        this.secondFactorOnly = secondFactorOnly;
    }

    static @NonNull WebAuthnCredentialState fromRegistration(WebAuthnCeremonyState.@NonNull Kind kind,
            WebAuthnAuthenticatorData.@NonNull Registration registration, byte @NonNull [] approvedUserHandle)
            throws WebAuthnCborException {
        requireNonNull(registration);
        if (!kind.isRegistration()) throw new IllegalArgumentException("Not a registration");
        return checked(registration.credentialId(), approvedUserHandle, registration.aaguid(), registration.keyCbor(),
                registration.algorithm(), registration.counter(), registration.backupEligible(),
                registration.backedUp(), registration.userVerified(),
                kind == WebAuthnCeremonyState.Kind.SECURITY_KEY_REGISTRATION);
    }

    /** A credential from the application's old table. The old system recorded its facts; only the key is checked here. */
    static @NonNull WebAuthnCredentialState fromImport(@NonNull WebAuthnCredentialImport imported)
            throws WebAuthnCborException {
        byte[] key = WebAuthnCoseKey.canonical(imported.getCosePublicKey());
        UUID model = imported.getAaguid().orElse(new UUID(0, 0));
        byte[] aaguid = ByteBuffer.allocate(16).putLong(model.getMostSignificantBits())
                .putLong(model.getLeastSignificantBits()).array();
        return checked(imported.getCredentialId(), imported.getUserHandle(), aaguid, key,
                WebAuthnCoseKey.parse(key).algorithm(), imported.getSignatureCounter(),
                imported.isBackupEligible().isPresent(), imported.isBackupEligible().orElse(false),
                imported.isBackedUp(), imported.isUserVerificationEstablished(),
                imported.getMode() == WebAuthnRegistrationMode.SECURITY_KEY);
    }

    /** Rechecks untrusted reconstructed state, with its released metadata, before a signature decision. */
    static @NonNull WebAuthnCredentialState checked(byte @NonNull [] credentialId,
            byte @NonNull [] userHandle, byte @NonNull [] aaguid, byte @NonNull [] keyCbor,
            int algorithm, long counter, boolean backupEligible, boolean backedUp,
            boolean userVerificationEstablished, boolean secondFactorOnly) throws WebAuthnCborException {
        return checked(credentialId, userHandle, aaguid, keyCbor, algorithm, counter, true, backupEligible,
                backedUp, userVerificationEstablished, secondFactorOnly);
    }

    static @NonNull WebAuthnCredentialState checked(byte @NonNull [] credentialId,
            byte @NonNull [] userHandle, byte @NonNull [] aaguid, byte @NonNull [] keyCbor,
            int algorithm, long counter, boolean backupEligibilityKnown, boolean backupEligible,
            boolean backedUp, boolean userVerificationEstablished, boolean secondFactorOnly)
            throws WebAuthnCborException {
        requireNonNull(credentialId);
        requireNonNull(userHandle);
        requireNonNull(aaguid);
        requireNonNull(keyCbor);
        if (credentialId.length < 1 || credentialId.length > 1_023 || userHandle.length < 1
                || userHandle.length > 64 || aaguid.length != 16 || counter < 0 || counter > MAXIMUM_COUNTER
                || (backedUp && !backupEligible) || (backupEligible && !backupEligibilityKnown))
            throw new WebAuthnCborException();
        WebAuthnCoseKey.Parsed key = WebAuthnCoseKey.parse(keyCbor);
        if (algorithm != key.algorithm())
            throw new WebAuthnCborException();
        return new WebAuthnCredentialState(credentialId, userHandle, aaguid, keyCbor, algorithm, counter,
                backupEligibilityKnown, backupEligible, backedUp, userVerificationEstablished, secondFactorOnly);
    }

    /** The same credential after the application verified another factor of the account. */
    @NonNull WebAuthnCredentialState withUserVerificationEstablished() {
        return new WebAuthnCredentialState(this.credentialId, this.userHandle, this.aaguid, this.keyCbor,
                this.algorithm, this.counter, this.backupEligibilityKnown, this.backupEligible, this.backedUp,
                true, this.secondFactorOnly);
    }

    /**
     * Every assertion passes through here, so this is where a credential is refused for a ceremony that it must not
     * complete. The same kind also decides whether the signature check requires user verification.
     */
    @NonNull Assessment assess(WebAuthnCeremonyState.@NonNull Kind kind,
            WebAuthnResponseJson.@NonNull Assertion assertion, byte @Nullable [] expectedPinnedUserHandle) {
        requireNonNull(kind);
        requireNonNull(assertion);
        if (expectedPinnedUserHandle != null
                && (expectedPinnedUserHandle.length < 1 || expectedPinnedUserHandle.length > 64))
            throw new IllegalArgumentException("Expected WebAuthn user handle must be 1 to 64 bytes.");
        if (!MessageDigest.isEqual(this.credentialId, assertion.credentialId()))
            return Assessment.rejected(WebAuthnRejectionReason.CREDENTIAL_UNKNOWN);
        byte[] assertedHandle = assertion.userHandle();
        if ((assertedHandle == null && expectedPinnedUserHandle == null)
                || (assertedHandle != null && !MessageDigest.isEqual(this.userHandle, assertedHandle))
                || (expectedPinnedUserHandle != null
                && !MessageDigest.isEqual(this.userHandle, expectedPinnedUserHandle)))
            return Assessment.rejected(WebAuthnRejectionReason.ACCOUNT_MISMATCH);
        WebAuthnRejectionReason refusal = refusal(kind);
        if (refusal != null) return Assessment.rejected(refusal);

        WebAuthnAssertionSignature.Check signature;
        try {
            signature = assertion.verifyWithStoredKey(this.keyCbor, kind.assertionRequiresUserVerification());
        } catch (WebAuthnCborException exception) {
            // The browser data was already decoded; failure here indicates unusable authoritative key state.
            return Assessment.unavailable();
        }
        if (signature == WebAuthnAssertionSignature.Check.UNAVAILABLE)
            return Assessment.unavailable();
        if (signature != WebAuthnAssertionSignature.Check.VALID_SIGNATURE)
            return Assessment.rejected(WebAuthnRejectionReason.SIGNATURE_INVALID);

        WebAuthnAuthenticatorData.Assertion flags = assertion.flags();
        if (this.backupEligibilityKnown && flags.backupEligible() != this.backupEligible)
            return Assessment.rejected(WebAuthnRejectionReason.BACKUP_ELIGIBILITY_CHANGED);
        long newCounter = flags.counter();
        if (this.counter != 0 && newCounter <= this.counter)
            return Assessment.rejected(WebAuthnRejectionReason.COUNTER_RISK);
        // An authenticator that has established a counter cannot return to zero or repeat a value.
        long highWaterCounter = Math.max(this.counter, newCounter);
        return Assessment.candidate(new WebAuthnCredentialState(this.credentialId, this.userHandle,
                this.aaguid, this.keyCbor, this.algorithm, highWaterCounter, true, flags.backupEligible(),
                flags.backedUp(), this.userVerificationEstablished, this.secondFactorOnly));
    }

    private @Nullable WebAuthnRejectionReason refusal(WebAuthnCeremonyState.@NonNull Kind kind) {
        return switch (kind) {
            case DISCOVERABLE_AUTHENTICATION ->
                    this.secondFactorOnly ? WebAuthnRejectionReason.CREDENTIAL_SECOND_FACTOR_ONLY : null;
            case ACCOUNT_REAUTHENTICATION ->
                    this.secondFactorOnly ? WebAuthnRejectionReason.CREDENTIAL_SECOND_FACTOR_ONLY
                    : this.userVerificationEstablished ? null
                    : WebAuthnRejectionReason.USER_VERIFICATION_NOT_ESTABLISHED;
            case SECOND_FACTOR -> null;
            // Another passkey that may have been created silently says no more about the user than the first one.
            case SECOND_FACTOR_AFTER_PASSKEY -> this.secondFactorOnly || this.userVerificationEstablished ? null
                    : WebAuthnRejectionReason.USER_VERIFICATION_NOT_ESTABLISHED;
            case REGISTRATION, UPGRADE_REGISTRATION, SECURITY_KEY_REGISTRATION ->
                    throw new IllegalArgumentException("Not an assertion");
        };
    }

    byte @NonNull [] credentialId() { return this.credentialId.clone(); }
    byte @NonNull [] userHandle() { return this.userHandle.clone(); }
    byte @NonNull [] aaguid() { return this.aaguid.clone(); }
    byte @NonNull [] keyCbor() { return this.keyCbor.clone(); }
    int algorithm() { return this.algorithm; }
    long counter() { return this.counter; }
    boolean backupEligibilityKnown() { return this.backupEligibilityKnown; }
    boolean backupEligible() { return this.backupEligible; }
    boolean backedUp() { return this.backedUp; }
    boolean userVerificationEstablished() { return this.userVerificationEstablished; }
    boolean secondFactorOnly() { return this.secondFactorOnly; }

    @Override public @NonNull String toString() {
        return "WebAuthnCredentialState{<unverified>}";
    }

    /** A stateless assessment only; CANDIDATE still requires an authoritative commit before proof. */
    @Immutable
    static final class Assessment {
        private static final @NonNull Assessment UNAVAILABLE = new Assessment(Status.UNAVAILABLE, null, null);

        private final @NonNull Status status;
        private final @Nullable WebAuthnRejectionReason reason;
        private final @Nullable WebAuthnCredentialState candidate;

        private Assessment(@NonNull Status status, @Nullable WebAuthnRejectionReason reason,
                @Nullable WebAuthnCredentialState candidate) {
            this.status = status;
            this.reason = reason;
            this.candidate = candidate;
        }

        private static @NonNull Assessment rejected(@NonNull WebAuthnRejectionReason reason) {
            return new Assessment(Status.REJECTED, requireNonNull(reason), null);
        }
        private static @NonNull Assessment unavailable() { return UNAVAILABLE; }
        private static @NonNull Assessment candidate(@NonNull WebAuthnCredentialState state) {
            return new Assessment(Status.CANDIDATE, null, state);
        }

        @NonNull Status status() { return this.status; }
        /** Present only for REJECTED. */
        @Nullable WebAuthnRejectionReason reason() { return this.reason; }
        @NonNull Optional<@NonNull WebAuthnCredentialState> candidate() {
            return Optional.ofNullable(this.candidate);
        }

        @Override public @NonNull String toString() {
            return "WebAuthnCredentialState.Assessment{" + this.status + ", <no proof>}";
        }

        enum Status { CANDIDATE, REJECTED, UNAVAILABLE }
    }
}
