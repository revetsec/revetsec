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

/** Library-created completion of a second factor; only Succeeded carries a verified identity.
 * @since 1.2.0 */
@Immutable
public abstract sealed class WebAuthnSecondFactorResult permits WebAuthnSecondFactorResult.Succeeded,
        WebAuthnSecondFactorResult.Rejected, WebAuthnSecondFactorResult.Unavailable,
        WebAuthnSecondFactorResult.Indeterminate, WebAuthnSecondFactorResult.ReconciliationRequired {
    private static final @NonNull Unavailable UNAVAILABLE = new Unavailable();
    private static final @NonNull Indeterminate INDETERMINATE = new Indeterminate();
    private static final @NonNull ReconciliationRequired RECONCILIATION_REQUIRED = new ReconciliationRequired();
    WebAuthnSecondFactorResult() { }
    static @NonNull WebAuthnSecondFactorResult succeeded(@NonNull WebAuthnSecondFactor secondFactor) {
        return new Succeeded(secondFactor);
    }
    static @NonNull WebAuthnSecondFactorResult rejected(@NonNull WebAuthnRejectionReason reason) {
        return new Rejected(reason);
    }
    static @NonNull WebAuthnSecondFactorResult unavailable() { return UNAVAILABLE; }
    static @NonNull WebAuthnSecondFactorResult indeterminate() { return INDETERMINATE; }
    static @NonNull WebAuthnSecondFactorResult reconciliationRequired() { return RECONCILIATION_REQUIRED; }
    /** Redacts all identity and browser data.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public final @NonNull String toString() { return "WebAuthnSecondFactorResult{<redacted>}"; }

    /** Confirmed second factor.
     * @since 1.2.0 */
    @Immutable public static final class Succeeded extends WebAuthnSecondFactorResult {
        private final @NonNull WebAuthnSecondFactor secondFactor;
        private Succeeded(@NonNull WebAuthnSecondFactor secondFactor) {
            this.secondFactor = requireNonNull(secondFactor);
        }
        /** Returns the verified second factor.
         * @return second factor
         * @since 1.2.0 */
        public @NonNull WebAuthnSecondFactor getSecondFactor() { return this.secondFactor; }
    }
    /** Fixed validation or policy rejection without an identity.
     * @since 1.2.0 */
    @Immutable public static final class Rejected extends WebAuthnSecondFactorResult {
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
    @Immutable public static final class Unavailable extends WebAuthnSecondFactorResult {
        private Unavailable() { }
    }
    /** A write may have occurred; reconcile before retry.
     * @since 1.2.0 */
    @Immutable public static final class Indeterminate extends WebAuthnSecondFactorResult {
        private Indeterminate() { }
    }
    /** The requested transition committed, but normal output could not be admitted.
     * Reconcile through an authorized fresh operation before deciding what to do next.
     * @since 1.2.0 */
    @Immutable public static final class ReconciliationRequired extends WebAuthnSecondFactorResult {
        private ReconciliationRequired() { }
    }
}
