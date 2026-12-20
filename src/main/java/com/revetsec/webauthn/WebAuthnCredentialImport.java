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

import com.google.errorprone.annotations.CheckReturnValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static java.util.Objects.requireNonNull;

/** One credential that another WebAuthn library registered for this RP ID, for
 * {@link WebAuthnRelyingParty#importCredentialResult}.
 * <p>
 * Read these values only from the application's own credential table, in a job that an operator runs. Never take one
 * from a request. Nothing here proves who holds the key: a row with the wrong user handle gives that account to the
 * key's owner.
 * @since 1.2.0 */
@Immutable
public final class WebAuthnCredentialImport {
    private static final long MAXIMUM_COUNTER = 0xffff_ffffL;
    private static final int MAXIMUM_KEY_BYTES = 1_024;
    private static final int MAXIMUM_TRANSPORTS = 16;
    private static final int MAXIMUM_TRANSPORT_LENGTH = 64;
    private static final @NonNull UUID UNKNOWN_MODEL = new UUID(0, 0);

    private final byte @NonNull [] userHandle;
    private final @NonNull WebAuthnRegistrationMode mode;
    private final byte @NonNull [] credentialId;
    private final byte @NonNull [] cosePublicKey;
    private final @NonNull Long signatureCounter;
    private final @Nullable Boolean backupEligible;
    private final @NonNull Boolean backedUp;
    private final @NonNull Boolean userVerificationEstablished;
    private final @Nullable UUID aaguid;
    private final @NonNull List<@NonNull String> transports;

    private WebAuthnCredentialImport(@NonNull Builder builder) {
        this.userHandle = builder.userHandle;
        this.mode = requireNonNull(builder.mode, "mode");
        this.credentialId = requireNonNull(builder.credentialId, "credentialId");
        this.cosePublicKey = requireNonNull(builder.cosePublicKey, "cosePublicKey");
        this.signatureCounter = builder.signatureCounter;
        this.backupEligible = builder.backupEligible;
        this.backedUp = builder.backedUp;
        this.userVerificationEstablished = builder.userVerificationEstablished;
        this.aaguid = builder.aaguid;
        this.transports = builder.transports;
        if (this.backedUp && !Boolean.TRUE.equals(this.backupEligible))
            throw new IllegalArgumentException("A backed-up WebAuthn credential must be backup eligible");
    }

    /** Starts an import for one account.
     * @param userHandle exactly the {@code user.id} bytes that the old system sent when it created this credential, 1 to
     *        64 bytes. The authenticator returns them at sign-in, so another value makes the credential unusable. Not the
     *        Base64URL text.
     * @return a builder
     * @since 1.2.0 */
    @CheckReturnValue public static @NonNull Builder withUserHandle(byte @NonNull [] userHandle) {
        return new Builder(userHandle);
    }

    /** Returns the account handle.
     * @return defensive handle copy
     * @since 1.2.0 */
    public byte @NonNull [] getUserHandle() { return this.userHandle.clone(); }
    /** Returns how the credential may be used.
     * @return {@link WebAuthnRegistrationMode#PASSKEY} or {@link WebAuthnRegistrationMode#SECURITY_KEY}
     * @since 1.2.0 */
    public @NonNull WebAuthnRegistrationMode getMode() { return this.mode; }
    /** Returns the credential ID.
     * @return defensive ID copy
     * @since 1.2.0 */
    public byte @NonNull [] getCredentialId() { return this.credentialId.clone(); }
    /** Returns the public key as the old system stored it.
     * @return defensive copy of the COSE_Key bytes
     * @since 1.2.0 */
    public byte @NonNull [] getCosePublicKey() { return this.cosePublicKey.clone(); }
    /** Returns the last signature counter that the old system accepted.
     * @return signature counter
     * @since 1.2.0 */
    public @NonNull Long getSignatureCounter() { return this.signatureCounter; }
    /** Returns whether the credential is eligible for backup.
     * @return backup eligibility, or empty when the old system did not record it
     * @since 1.2.0 */
    public @NonNull Optional<@NonNull Boolean> isBackupEligible() { return Optional.ofNullable(this.backupEligible); }
    /** Returns whether the credential was backed up when the old system last saw it.
     * @return backup state
     * @since 1.2.0 */
    public @NonNull Boolean isBackedUp() { return this.backedUp; }
    /** Returns whether the old system recorded user verification for this credential.
     * @return recorded user verification
     * @since 1.2.0 */
    public @NonNull Boolean isUserVerificationEstablished() { return this.userVerificationEstablished; }
    /** Returns the display-only authenticator model identifier.
     * @return authenticator model identifier, or empty when unknown
     * @since 1.2.0 */
    public @NonNull Optional<@NonNull UUID> getAaguid() { return Optional.ofNullable(this.aaguid); }
    /** Returns the transport names that the browser reported to the old system.
     * @return immutable transport names, empty when unknown
     * @since 1.2.0 */
    public @NonNull List<@NonNull String> getTransports() { return this.transports; }
    /** Redacts every field.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public @NonNull String toString() { return "WebAuthnCredentialImport{credential=<redacted>}"; }

    /** One caller-thread builder. The mode, credential ID and public key are required.
     * @since 1.2.0 */
    @NotThreadSafe @CheckReturnValue
    public static final class Builder {
        private final byte @NonNull [] userHandle;
        private @Nullable WebAuthnRegistrationMode mode;
        private byte @Nullable [] credentialId;
        private byte @Nullable [] cosePublicKey;
        private @NonNull Long signatureCounter = 0L;
        private @Nullable Boolean backupEligible;
        private @NonNull Boolean backedUp = false;
        private @NonNull Boolean userVerificationEstablished = false;
        private @Nullable UUID aaguid;
        private @NonNull List<@NonNull String> transports = List.of();

        private Builder(byte @NonNull [] userHandle) {
            this.userHandle = bounded(userHandle, 64, "Invalid WebAuthn user handle");
        }
        /** Sets how the credential may be used. Required: an old table often does not record it.
         * {@link WebAuthnRegistrationMode#PASSKEY} is for a discoverable credential that the old system accepted without
         * a password: it can sign in alone. {@link WebAuthnRegistrationMode#SECURITY_KEY} is for one that only ever
         * followed a password, or that is not discoverable, because a sign-in request names no credential: it stays a
         * second factor. If unsure, choose {@code SECURITY_KEY}.
         * @param mode how the credential may be used, or null to clear the required value
         * @return this builder
         * @throws IllegalArgumentException for {@link WebAuthnRegistrationMode#PASSKEY_UPGRADE}, which only describes a
         *         registration
         * @since 1.2.0 */
        public @NonNull Builder mode(@Nullable WebAuthnRegistrationMode mode) {
            if (mode == WebAuthnRegistrationMode.PASSKEY_UPGRADE)
                throw new IllegalArgumentException("Import a WebAuthn credential as PASSKEY or SECURITY_KEY");
            this.mode = mode; return this;
        }
        /** Sets the credential ID. Required.
         * @param credentialId 1 to 1,023 raw bytes, not the Base64URL text, or null to clear the required value
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder credentialId(byte @Nullable [] credentialId) {
            this.credentialId = credentialId == null ? null
                    : bounded(credentialId, 1_023, "Invalid WebAuthn credential ID"); return this;
        }
        /** Sets the public key. Required. The import accepts ES256, EdDSA with Ed25519, and RS256 with a 2,048 to
         * 4,096-bit modulus and the exponent 65537. It is rejected with
         * {@link WebAuthnRejectionReason#PUBLIC_KEY_NOT_SUPPORTED} when the bytes are another kind of key.
         * @param cosePublicKey the COSE_Key in CBOR that the authenticator returned, at most 1,024 bytes, not a DER or PEM
         *        key, or null to clear the required value
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder cosePublicKey(byte @Nullable [] cosePublicKey) {
            this.cosePublicKey = cosePublicKey == null ? null
                    : bounded(cosePublicKey, MAXIMUM_KEY_BYTES, "Invalid WebAuthn public key"); return this;
        }
        /** Sets the last signature counter that the old system accepted. A lower value weakens the check for a copied
         * authenticator.
         * @param signatureCounter 0 to 4,294,967,295, or null for 0
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder signatureCounter(@Nullable Long signatureCounter) {
            long value = signatureCounter == null ? 0L : signatureCounter;
            if (value < 0 || value > MAXIMUM_COUNTER)
                throw new IllegalArgumentException("Invalid WebAuthn signature counter");
            this.signatureCounter = value; return this;
        }
        /** Sets whether the credential is eligible for backup, as the old system recorded it. A recorded value must be
         * right, because a sign-in that reports another one is rejected. When it is unknown, the first successful use
         * of the credential decides it, and it is fixed after that.
         * @param backupEligible recorded backup eligibility, or null when the old system did not record it
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder backupEligible(@Nullable Boolean backupEligible) {
            this.backupEligible = backupEligible; return this;
        }
        /** Sets whether the credential was backed up. Every successful use updates it.
         * @param backedUp recorded backup state, or null for {@code false}; {@code true} needs {@code backupEligible(true)}
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder backedUp(@Nullable Boolean backedUp) {
            this.backedUp = Boolean.TRUE.equals(backedUp); return this;
        }
        /** Sets whether the old system recorded that this credential had verified its user, often named
         * {@code uvInitialized}. Pass only a recorded value, never a guess. While it is {@code false}, sign-ins report
         * {@link WebAuthnAuthentication#isUserVerificationEstablished()} as {@code false}, and the passkey cannot
         * complete a reauthentication until the application verified another factor and called
         * {@link WebAuthnRelyingParty#establishUserVerificationResult}.
         * @param established recorded user verification, or null for {@code false}
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder userVerificationEstablished(@Nullable Boolean established) {
            this.userVerificationEstablished = Boolean.TRUE.equals(established); return this;
        }
        /** Sets the authenticator model identifier. It is display-only and never proves a model.
         * @param aaguid model identifier; null or all zeros when unknown
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder aaguid(@Nullable UUID aaguid) {
            this.aaguid = UNKNOWN_MODEL.equals(aaguid) ? null : aaguid; return this;
        }
        /** Sets the transport names that the browser reported at registration, such as {@code usb} or {@code internal}. A
         * second-factor request repeats them to the browser. One unknown name makes them all unknown, and the browser
         * then offers every transport.
         * @param transports at most 16 names of at most 64 characters, or null when unknown
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder transports(@Nullable Collection<@NonNull String> transports) {
            List<String> names = transports == null ? List.of() : List.copyOf(transports);
            if (names.size() > MAXIMUM_TRANSPORTS
                    || names.stream().anyMatch(name -> name.length() > MAXIMUM_TRANSPORT_LENGTH))
                throw new IllegalArgumentException("Invalid WebAuthn transports");
            this.transports = names; return this;
        }
        /** Builds the immutable import.
         * @return the import
         * @throws NullPointerException if the mode, credential ID or public key is missing
         * @throws IllegalArgumentException if the credential is backed up but not known to be backup eligible
         * @since 1.2.0 */
        public @NonNull WebAuthnCredentialImport build() { return new WebAuthnCredentialImport(this); }
        /** Redacts the builder fields.
         * @return a fixed description
         * @since 1.2.0 */
        @Override public @NonNull String toString() { return "WebAuthnCredentialImport.Builder{<redacted>}"; }
    }

    private static byte @NonNull [] bounded(byte @NonNull [] value, int maximum, @NonNull String message) {
        if (requireNonNull(value).length < 1 || value.length > maximum) throw new IllegalArgumentException(message);
        return value.clone();
    }
}
