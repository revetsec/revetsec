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

import com.revetsec.webauthn.WebAuthnRejectionReason;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import java.security.MessageDigest;

import static java.util.Objects.requireNonNull;

/** Selected WebAuthn authenticator-data profile; it never verifies a signature or creates an authentication proof. */
final class WebAuthnAuthenticatorData {
    private static final int USER_PRESENT = 0x01;
    private static final int USER_VERIFIED = 0x04;
    private static final int BACKUP_ELIGIBLE = 0x08;
    private static final int BACKUP_STATE = 0x10;
    private static final int ATTESTED_CREDENTIAL_DATA = 0x40;
    private static final int EXTENSION_DATA = 0x80;
    private static final int RESERVED = 0x22;

    private WebAuthnAuthenticatorData() { }

    /**
     * The flags that a registration must carry. Only a registration has a choice about user presence, because only a
     * passkey that the browser created without asking has none. {@link #parseAssertion} always requires it.
     */
    enum RegistrationFlags { USER_PRESENT_AND_VERIFIED, USER_PRESENT, NONE }

    static @NonNull Registration parseRegistration(byte @NonNull [] input, byte @NonNull [] expectedRpIdHash,
            @NonNull RegistrationFlags required, int maximumBytes) throws WebAuthnCborException {
        requireNonNull(required);
        Header header = header(input, expectedRpIdHash, true, required != RegistrationFlags.NONE,
                required == RegistrationFlags.USER_PRESENT_AND_VERIFIED, maximumBytes);
        WebAuthnCborReader reader = header.reader;
        byte[] aaguid = reader.rawBytes(16);
        int credentialIdLength = reader.unsignedShort();
        if (credentialIdLength < 1 || credentialIdLength > 1_023) throw new WebAuthnCborException();
        byte[] credentialId = reader.rawBytes(credentialIdLength);
        WebAuthnCoseKey.Parsed key = WebAuthnCoseKey.parse(reader, input);
        if (header.extensionData) parseRegistrationExtensions(reader);
        if (!reader.finished()) throw new WebAuthnCborException();
        return new Registration(aaguid, credentialId, key.encoding(), key.algorithm(), header.counter,
            header.userVerified, header.backupEligible, header.backedUp);
    }

    /** Parses assertion data. User presence is always required, so no caller can ask for an assertion without it. */
    static @NonNull Assertion parseAssertion(byte @NonNull [] input, byte @NonNull [] expectedRpIdHash,
            boolean userVerificationRequired, int maximumBytes) throws WebAuthnCborException {
        Header header = header(input, expectedRpIdHash, false, true, userVerificationRequired, maximumBytes);
        if (!header.reader.finished()) throw new WebAuthnCborException();
        return new Assertion(header.counter, header.userVerified, header.backupEligible, header.backedUp);
    }

    /** A bounded, exact extension profile. credProtect is an authenticator output, not a proof of user verification. */
    private static void parseRegistrationExtensions(@NonNull WebAuthnCborReader reader)
            throws WebAuthnCborException {
        if (reader.length(5, 32) != 1 || !"credProtect".equals(reader.ascii(32)))
            throw new WebAuthnCborException(WebAuthnRejectionReason.UNSUPPORTED_RESPONSE);
        int protection = reader.integer();
        if (protection < 1 || protection > 3) throw new WebAuthnCborException();
    }

    private static @NonNull Header header(byte @NonNull [] input, byte @NonNull [] expectedRpIdHash,
            boolean registration, boolean userPresenceRequired, boolean userVerificationRequired,
            int maximumBytes) throws WebAuthnCborException {
        requireNonNull(input);
        requireNonNull(expectedRpIdHash);
        if (expectedRpIdHash.length != 32) throw new IllegalArgumentException("Expected RP ID hash must be 32 bytes.");
        if (maximumBytes < 37 || maximumBytes > 32 * 1_024)
            throw new IllegalArgumentException("Invalid WebAuthn authenticator-data limit");
        if (input.length < 37 || input.length > maximumBytes)
            throw new WebAuthnCborException();
        WebAuthnCborReader reader = new WebAuthnCborReader(input, 0);
        if (!MessageDigest.isEqual(reader.rawBytes(32), expectedRpIdHash))
            throw new WebAuthnCborException(WebAuthnRejectionReason.RELYING_PARTY_ID_MISMATCH);
        int flags = reader.unsignedByte();
        if (userPresenceRequired && (flags & USER_PRESENT) == 0)
            throw new WebAuthnCborException(WebAuthnRejectionReason.USER_NOT_PRESENT);
        if (userVerificationRequired && (flags & USER_VERIFIED) == 0)
            throw new WebAuthnCborException(WebAuthnRejectionReason.USER_NOT_VERIFIED);
        if ((flags & RESERVED) != 0) throw new WebAuthnCborException();
        if (!registration && (flags & EXTENSION_DATA) != 0)
            throw new WebAuthnCborException(WebAuthnRejectionReason.UNSUPPORTED_RESPONSE);
        if (((flags & BACKUP_STATE) != 0 && (flags & BACKUP_ELIGIBLE) == 0)
            || ((flags & ATTESTED_CREDENTIAL_DATA) != 0) != registration) throw new WebAuthnCborException();
        long counter = reader.unsignedInt();
        return new Header(reader, counter, (flags & USER_VERIFIED) != 0, (flags & BACKUP_ELIGIBLE) != 0,
                (flags & BACKUP_STATE) != 0, (flags & EXTENSION_DATA) != 0);
    }

    private static final class Header {
        private final @NonNull WebAuthnCborReader reader;
        private final long counter;
        private final boolean userVerified;
        private final boolean backupEligible;
        private final boolean backedUp;
        private final boolean extensionData;

        private Header(@NonNull WebAuthnCborReader reader, long counter, boolean userVerified,
                boolean backupEligible, boolean backedUp, boolean extensionData) {
            this.reader = reader;
            this.counter = counter;
            this.userVerified = userVerified;
            this.backupEligible = backupEligible;
            this.backedUp = backedUp;
            this.extensionData = extensionData;
        }
    }

    /** Structurally checked registration data, not a verified enrollment. */
    @Immutable
    static final class Registration {
        private final byte @NonNull [] aaguid;
        private final byte @NonNull [] credentialId;
        private final byte @NonNull [] keyCbor;
        private final int algorithm;
        private final long counter;
        private final boolean userVerified;
        private final boolean backupEligible;
        private final boolean backedUp;

        private Registration(byte @NonNull [] aaguid, byte @NonNull [] credentialId, byte @NonNull [] keyCbor,
                int algorithm, long counter, boolean userVerified, boolean backupEligible, boolean backedUp) {
            this.aaguid = aaguid.clone();
            this.credentialId = credentialId.clone();
            this.keyCbor = keyCbor.clone();
            this.algorithm = algorithm;
            this.counter = counter;
            this.userVerified = userVerified;
            this.backupEligible = backupEligible;
            this.backedUp = backedUp;
        }

        byte @NonNull [] aaguid() { return aaguid.clone(); }
        byte @NonNull [] credentialId() { return credentialId.clone(); }
        byte @NonNull [] keyCbor() { return keyCbor.clone(); }
        int algorithm() { return algorithm; }
        long counter() { return counter; }
        boolean userVerified() { return userVerified; }
        boolean backupEligible() { return backupEligible; }
        boolean backedUp() { return backedUp; }

        @Override public @NonNull String toString() {
            return "WebAuthnAuthenticatorData.Registration{<unverified>}";
        }
    }

    /** Structurally checked assertion data, not a verified sign-in. */
    @Immutable
    static final class Assertion {
        private final long counter;
        private final boolean userVerified;
        private final boolean backupEligible;
        private final boolean backedUp;

        private Assertion(long counter, boolean userVerified, boolean backupEligible, boolean backedUp) {
            this.counter = counter;
            this.userVerified = userVerified;
            this.backupEligible = backupEligible;
            this.backedUp = backedUp;
        }

        long counter() { return counter; }
        boolean userVerified() { return userVerified; }
        boolean backupEligible() { return backupEligible; }
        boolean backedUp() { return backedUp; }

        @Override public @NonNull String toString() {
            return "WebAuthnAuthenticatorData.Assertion{<unverified>}";
        }
    }
}
