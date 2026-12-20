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

/** Result of recording user verification for a credential after the application verified another factor.
 * @since 1.2.0 */
@Immutable
public abstract sealed class WebAuthnUserVerificationResult permits WebAuthnUserVerificationResult.Established,
        WebAuthnUserVerificationResult.Rejected, WebAuthnUserVerificationResult.Unavailable,
        WebAuthnUserVerificationResult.Indeterminate, WebAuthnUserVerificationResult.ReconciliationRequired {
    private static final @NonNull Established ESTABLISHED = new Established();
    private static final @NonNull Unavailable UNAVAILABLE = new Unavailable();
    private static final @NonNull Indeterminate INDETERMINATE = new Indeterminate();
    private static final @NonNull ReconciliationRequired RECONCILIATION_REQUIRED = new ReconciliationRequired();
    WebAuthnUserVerificationResult() { }
    static @NonNull WebAuthnUserVerificationResult established() { return ESTABLISHED; }
    static @NonNull WebAuthnUserVerificationResult rejected(@NonNull WebAuthnRejectionReason reason) {
        return new Rejected(reason);
    }
    static @NonNull WebAuthnUserVerificationResult unavailable() { return UNAVAILABLE; }
    static @NonNull WebAuthnUserVerificationResult indeterminate() { return INDETERMINATE; }
    static @NonNull WebAuthnUserVerificationResult reconciliationRequired() { return RECONCILIATION_REQUIRED; }
    /** Redacts all identity and browser data.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public final @NonNull String toString() { return "WebAuthnUserVerificationResult{<redacted>}"; }

    /** The credential record says that user verification is established, whether this call recorded it or an earlier
     * one did.
     * @since 1.2.0 */
    @Immutable public static final class Established extends WebAuthnUserVerificationResult {
        private Established() { }
    }
    /** The credential or its account cannot be updated.
     * @since 1.2.0 */
    @Immutable public static final class Rejected extends WebAuthnUserVerificationResult {
        private final @NonNull WebAuthnRejectionReason reason;
        private Rejected(@NonNull WebAuthnRejectionReason reason) { this.reason = requireNonNull(reason); }
        /** Returns the first check that failed, for server logs and metrics only. Do not send it to the browser:
         * it can reveal whether a credential or an account exists.
         * @return rejection reason
         * @since 1.2.0 */
        public @NonNull WebAuthnRejectionReason getReason() { return this.reason; }
    }
    /** Storage or admission was unavailable.
     * @since 1.2.0 */
    @Immutable public static final class Unavailable extends WebAuthnUserVerificationResult {
        private Unavailable() { }
    }
    /** A write may have occurred; reconcile before retry.
     * @since 1.2.0 */
    @Immutable public static final class Indeterminate extends WebAuthnUserVerificationResult {
        private Indeterminate() { }
    }
    /** The requested transition committed, but normal output could not be admitted.
     * Reconcile through an authorized fresh operation before deciding what to do next.
     * @since 1.2.0 */
    @Immutable public static final class ReconciliationRequired extends WebAuthnUserVerificationResult {
        private ReconciliationRequired() { }
    }
}
