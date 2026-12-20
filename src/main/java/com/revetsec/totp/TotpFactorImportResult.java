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

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;

import static java.util.Objects.requireNonNull;

/** Result of importing one authenticator-app secret. No outcome proves that the user holds the authenticator; only a
 * {@link TotpVerification} does.
 * @since 1.2.0 */
@Immutable
public abstract sealed class TotpFactorImportResult permits TotpFactorImportResult.Imported,
        TotpFactorImportResult.AlreadyPresent, TotpFactorImportResult.Rejected, TotpFactorImportResult.Unavailable,
        TotpFactorImportResult.Indeterminate, TotpFactorImportResult.ReconciliationRequired {
    private static final @NonNull Indeterminate INDETERMINATE = new Indeterminate();
    private static final @NonNull ReconciliationRequired RECONCILIATION_REQUIRED = new ReconciliationRequired();

    TotpFactorImportResult() { }
    static @NonNull TotpFactorImportResult imported(@NonNull TotpFactor factor) { return new Imported(factor); }
    static @NonNull TotpFactorImportResult alreadyPresent(@NonNull TotpFactor factor) { return new AlreadyPresent(factor); }
    static @NonNull TotpFactorImportResult rejected(@NonNull TotpRejectionReason reason) { return new Rejected(reason); }
    static @NonNull TotpFactorImportResult unavailable(@NonNull TotpUnavailableReason reason) {
        return new Unavailable(reason);
    }
    static @NonNull TotpFactorImportResult indeterminate() { return INDETERMINATE; }
    static @NonNull TotpFactorImportResult reconciliationRequired() { return RECONCILIATION_REQUIRED; }

    /** Redacts the account and the factor.
     * @return a fixed description
     * @since 1.2.0 */
    @Override public final @NonNull String toString() { return "TotpFactorImportResult{<redacted>}"; }

    /** The account now has this factor and no recovery codes.
     * @since 1.2.0 */
    @Immutable
    public static final class Imported extends TotpFactorImportResult {
        private final @NonNull TotpFactor factor;
        private Imported(@NonNull TotpFactor factor) { this.factor = requireNonNull(factor); }
        /** Returns the active factor. It is not a proof.
         * @return the factor
         * @since 1.2.0 */
        public @NonNull TotpFactor getFactor() { return this.factor; }
    }

    /** The account already has an active factor with the same secret. Nothing changed.
     * @since 1.2.0 */
    @Immutable
    public static final class AlreadyPresent extends TotpFactorImportResult {
        private final @NonNull TotpFactor factor;
        private AlreadyPresent(@NonNull TotpFactor factor) { this.factor = requireNonNull(factor); }
        /** Returns the active factor. It is not a proof.
         * @return the factor
         * @since 1.2.0 */
        public @NonNull TotpFactor getFactor() { return this.factor; }
    }

    /** The account has another factor or a pending enrollment. Nothing changed.
     * @since 1.2.0 */
    @Immutable
    public static final class Rejected extends TotpFactorImportResult {
        private final @NonNull TotpRejectionReason reason;
        private Rejected(@NonNull TotpRejectionReason reason) { this.reason = requireNonNull(reason); }
        /** Returns the reason, for the import report.
         * @return {@link TotpRejectionReason#ALREADY_ENROLLED} for an active factor with another secret, or
         *         {@link TotpRejectionReason#ENROLLMENT_CONFLICT} for a pending enrollment
         * @since 1.2.0 */
        public @NonNull TotpRejectionReason getReason() { return this.reason; }
    }

    /** Storage or admission was unavailable. Nothing was imported; run the same import again later.
     * @since 1.2.0 */
    @Immutable
    public static final class Unavailable extends TotpFactorImportResult {
        private final @NonNull TotpUnavailableReason reason;
        private Unavailable(@NonNull TotpUnavailableReason reason) { this.reason = requireNonNull(reason); }
        /** Returns the reason.
         * @return reason
         * @since 1.2.0 */
        public @NonNull TotpUnavailableReason getReason() { return this.reason; }
    }

    /** The write may have happened. Run the same import again before sign-ins start; it reports
     * {@link AlreadyPresent} if it did.
     * @since 1.2.0 */
    @Immutable
    public static final class Indeterminate extends TotpFactorImportResult {
        private Indeterminate() { }
    }

    /** The factor was imported, but the library could not confirm current admission afterwards. Run the same import
     * again before sign-ins start.
     * @since 1.2.0 */
    @Immutable
    public static final class ReconciliationRequired extends TotpFactorImportResult {
        private ReconciliationRequired() { }
    }
}
