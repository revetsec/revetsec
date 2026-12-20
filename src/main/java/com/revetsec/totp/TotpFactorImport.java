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

package com.revetsec.totp;

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.internal.Limits;
import com.revetsec.internal.crypto.ConstantTime;
import com.revetsec.internal.crypto.TotpPrimitives;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.util.Arrays;

import static java.util.Objects.requireNonNull;

/** One authenticator-app secret that another system enrolled, for {@link TotpAuthenticator#importFactorResult}.
 * <p>
 * The secret must belong to a HMAC-SHA1, six-digit, 30-second authenticator. Do not import one with another algorithm,
 * digit count or period: this library would compute other codes, and the user could never sign in with it.
 * <p>
 * Read these values only from the application's own table, in a job that an operator runs. Never take one from a request.
 * Nothing here proves that the user still holds the authenticator. This value keeps a copy of the secret until it is
 * garbage collected, so do not store it.
 * @since 1.2.0 */
@Immutable
public final class TotpFactorImport {
    private final @NonNull String accountId;
    private final byte @NonNull [] secret;

    private TotpFactorImport(@NonNull String accountId, byte @NonNull [] secret) {
        this.accountId = accountId;
        this.secret = secret;
    }

    /** Starts an import for one account.
     * @param accountId stable nonempty, well-formed account identifier, at most 1024 UTF-8 bytes. Use the value that the
     *        application will pass to {@link TotpAuthenticator}, not the old system's identifier
     * @return a builder
     * @since 1.2.0 */
    @CheckReturnValue public static @NonNull Builder withAccountId(@NonNull String accountId) {
        return new Builder(accountId);
    }

    /** Returns the account identifier.
     * @return account identifier
     * @since 1.2.0 */
    public @NonNull String getAccountId() { return this.accountId; }

    byte @NonNull [] copySecret() { return this.secret.clone(); }

    boolean isSecret(byte @NonNull [] other) { return ConstantTime.isEqual(this.secret, other); }

    /** Redacts the account and the secret.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public @NonNull String toString() { return "TotpFactorImport{<redacted>}"; }

    /** One caller-thread builder. The secret is required.
     * @since 1.2.0 */
    @NotThreadSafe @CheckReturnValue
    public static final class Builder {
        private final @NonNull String accountId;
        private byte @Nullable [] secret;
        private @NonNull Boolean shortSecretAllowed = false;

        private Builder(@NonNull String accountId) {
            TotpStoreKey.validateAccount(accountId);
            this.accountId = accountId;
        }
        /** Sets the raw HMAC key. Required, unless {@link #base32Secret(String)} is used; the later call wins.
         * @param secret the key bytes, copied, or null to clear the required value. 16 to 64 bytes, or 10 to 15 with
         *        {@link #allowShortSecret(Boolean)}
         * @return this builder
         * @throws IllegalArgumentException if the key has more than 64 bytes
         * @since 1.2.0 */
        public @NonNull Builder secret(byte @Nullable [] secret) {
            if (secret != null && secret.length > Limits.TOTP_IMPORTED_SECRET_BYTES.getCap())
                throw new IllegalArgumentException("Invalid TOTP secret length");
            replace(secret == null ? null : secret.clone()); return this;
        }
        /** Sets the HMAC key from its RFC 4648 Base32 text, as most systems store it. The later call of this method and
         * {@link #secret(byte[])} wins. Bits that do not fill a last byte are ignored, as authenticator apps do.
         * @param secret the text, at most 256 characters, in either case, with or without spaces and {@code =} padding, or
         *        null to clear the required value
         * @return this builder
         * @throws IllegalArgumentException if the text is not Base32 or is too long
         * @since 1.2.0 */
        public @NonNull Builder base32Secret(@Nullable String secret) {
            if (secret == null) { replace(null); return this; }
            byte[] decoded = secret.length() > Limits.TOTP_IMPORTED_SECRET_CHARACTERS.getCap()
                    ? null : TotpPrimitives.decodeBase32(secret);
            if (decoded == null) throw new IllegalArgumentException("Invalid Base32 TOTP secret");
            if (decoded.length > Limits.TOTP_IMPORTED_SECRET_BYTES.getCap()) {
                Arrays.fill(decoded, (byte) 0);
                throw new IllegalArgumentException("Invalid TOTP secret length");
            }
            replace(decoded); return this;
        }
        /** Accepts a secret of 10 to 15 bytes for this import. RFC 4226 requires at least 16, but some systems issued
         * 10. Someone who sees a few codes can search for such a secret more easily. Have the user enroll again when
         * possible: a new enrollment always has 20 bytes.
         * @param allowed true to accept it, or null for {@code false}
         * @return this builder
         * @since 1.2.0 */
        public @NonNull Builder allowShortSecret(@Nullable Boolean allowed) {
            this.shortSecretAllowed = Boolean.TRUE.equals(allowed); return this;
        }
        /** Builds the immutable import.
         * @return the import
         * @throws NullPointerException if the secret is missing
         * @throws IllegalArgumentException if the secret is too short
         * @since 1.2.0 */
        public @NonNull TotpFactorImport build() {
            byte[] secret = requireNonNull(this.secret, "secret");
            long shortest = this.shortSecretAllowed ? Limits.TOTP_IMPORTED_SECRET_BYTES.getFloor()
                    : Limits.TOTP_IMPORTED_SECRET_BYTES.getDefaultValue();
            if (secret.length < shortest) throw new IllegalArgumentException("TOTP secret is too short");
            return new TotpFactorImport(this.accountId, secret.clone());
        }
        private void replace(byte @Nullable [] replacement) {
            if (this.secret != null) Arrays.fill(this.secret, (byte) 0);
            this.secret = replacement;
        }
        /** Redacts the builder fields.
         * @return a fixed description
         * @since 1.2.0 */
        @Override public @NonNull String toString() { return "TotpFactorImport.Builder{<redacted>}"; }
    }
}
