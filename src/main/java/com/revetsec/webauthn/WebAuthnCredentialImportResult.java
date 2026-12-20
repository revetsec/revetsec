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

/** Result of importing one credential. No outcome proves that anyone holds its private key; only a completed sign-in,
 * reauthentication or second factor does.
 * @since 1.2.0 */
@Immutable
public abstract sealed class WebAuthnCredentialImportResult permits WebAuthnCredentialImportResult.Imported,
        WebAuthnCredentialImportResult.AlreadyPresent, WebAuthnCredentialImportResult.Rejected,
        WebAuthnCredentialImportResult.Unavailable, WebAuthnCredentialImportResult.Indeterminate,
        WebAuthnCredentialImportResult.ReconciliationRequired {
    private static final @NonNull Imported IMPORTED = new Imported();
    private static final @NonNull AlreadyPresent ALREADY_PRESENT = new AlreadyPresent();
    private static final @NonNull Unavailable UNAVAILABLE = new Unavailable();
    private static final @NonNull Indeterminate INDETERMINATE = new Indeterminate();
    private static final @NonNull ReconciliationRequired RECONCILIATION_REQUIRED = new ReconciliationRequired();
    WebAuthnCredentialImportResult() { }
    static @NonNull WebAuthnCredentialImportResult imported() { return IMPORTED; }
    static @NonNull WebAuthnCredentialImportResult alreadyPresent() { return ALREADY_PRESENT; }
    static @NonNull WebAuthnCredentialImportResult rejected(@NonNull WebAuthnRejectionReason reason) {
        return new Rejected(reason);
    }
    static @NonNull WebAuthnCredentialImportResult unavailable() { return UNAVAILABLE; }
    static @NonNull WebAuthnCredentialImportResult indeterminate() { return INDETERMINATE; }
    static @NonNull WebAuthnCredentialImportResult reconciliationRequired() { return RECONCILIATION_REQUIRED; }
    /** Redacts the credential.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public final @NonNull String toString() { return "WebAuthnCredentialImportResult{<redacted>}"; }

    /** The credential is now registered for the account.
     * @since 1.2.0 */
    @Immutable public static final class Imported extends WebAuthnCredentialImportResult {
        private Imported() { }
    }
    /** The account already has this credential with the same key and the same use. Nothing changed: the stored counter,
     * backup state, user verification and transports stay as they are.
     * @since 1.2.0 */
    @Immutable public static final class AlreadyPresent extends WebAuthnCredentialImportResult {
        private AlreadyPresent() { }
    }
    /** The credential cannot be imported, and nothing changed. Another attempt gives the same answer until the account,
     * the credential or the row changes.
     * @since 1.2.0 */
    @Immutable public static final class Rejected extends WebAuthnCredentialImportResult {
        private final @NonNull WebAuthnRejectionReason reason;
        private Rejected(@NonNull WebAuthnRejectionReason reason) { this.reason = requireNonNull(reason); }
        /** Returns the first check that failed, for the import report.
         * @return rejection reason
         * @since 1.2.0 */
        public @NonNull WebAuthnRejectionReason getReason() { return this.reason; }
    }
    /** Storage or admission was unavailable. Nothing was imported; run the same import again later.
     * @since 1.2.0 */
    @Immutable public static final class Unavailable extends WebAuthnCredentialImportResult {
        private Unavailable() { }
    }
    /** The import may have been stored. Running the same import again is safe: it answers {@link AlreadyPresent} if it
     * was.
     * @since 1.2.0 */
    @Immutable public static final class Indeterminate extends WebAuthnCredentialImportResult {
        private Indeterminate() { }
    }
    /** The import was stored, but the result could not be admitted afterwards. Running the same import again is safe.
     * @since 1.2.0 */
    @Immutable public static final class ReconciliationRequired extends WebAuthnCredentialImportResult {
        private ReconciliationRequired() { }
    }
}
