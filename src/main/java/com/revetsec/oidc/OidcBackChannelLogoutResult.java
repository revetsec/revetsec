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

package com.revetsec.oidc;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.time.Instant;
import java.util.Optional;

/**
 * The outcome of checking a provider's back-channel logout request. Only {@link Verified} supplies
 * session selectors. The application must finish local session termination before acknowledging
 * the provider. Future releases may add variants; switches should include a rejecting default.
 * @since 1.1.0
 */
@Immutable
public abstract sealed class OidcBackChannelLogoutResult {
    private OidcBackChannelLogoutResult() { }

    /** Describes the outcome without exposing claims.
     * @return redacted description
     * @since 1.1.0
     */
    @Override public final @NonNull String toString() {
        return "OidcBackChannelLogoutResult{outcome=" + getClass().getSimpleName() + "}";
    }

    /** Authenticated logout request scoped to this relying party. Match every supplied selector
     * within the issuer; a subject-only request applies to all of that subject's local sessions.
     * @since 1.1.0
     */
    @Immutable
    public static final class Verified extends OidcBackChannelLogoutResult {
        private final @NonNull String issuer;
        private final @Nullable String subject;
        private final @Nullable String sessionId;
        private final @NonNull String tokenId;
        private final @NonNull Instant issuedAt;

        Verified(@NonNull String issuer, @Nullable String subject, @Nullable String sessionId,
                @NonNull String tokenId, @NonNull Instant issuedAt) {
            this.issuer = issuer;
            this.subject = subject;
            this.sessionId = sessionId;
            this.tokenId = tokenId;
            this.issuedAt = issuedAt;
        }

        /** Returns the exact provider issuer.
         * @return verified issuer
         * @since 1.1.0
         */
        public @NonNull String getIssuer() { return this.issuer; }
        /** Returns the subject when the provider supplied it.
         * @return verified subject
         * @since 1.1.0
         */
        public @NonNull Optional<@NonNull String> getSubject() { return Optional.ofNullable(this.subject); }
        /** Returns the provider session identifier when supplied.
         * @return verified session identifier
         * @since 1.1.0
         */
        public @NonNull Optional<@NonNull String> getSessionId() { return Optional.ofNullable(this.sessionId); }
        /** Returns the identifier of this logout token for optional application deduplication.
         * @return verified token identifier
         * @since 1.1.0
         */
        public @NonNull String getTokenId() { return this.tokenId; }
        /** Returns the issuance time.
         * @return verified issue time
         * @since 1.1.0
         */
        public @NonNull Instant getIssuedAt() { return this.issuedAt; }
    }

    /** Invalid form or token. No session selector is released.
     * @since 1.1.0
     */
    @Immutable
    public static final class Rejected extends OidcBackChannelLogoutResult {
        private final @NonNull Reason reason;
        Rejected(@NonNull Reason reason) { this.reason = reason; }
        /** Returns the fixed reason.
         * @return rejection reason
         * @since 1.1.0
         */
        public @NonNull Reason getReason() { return this.reason; }
    }

    /** Provider metadata, verification keys, the validation clock, or the operation budget were unavailable.
     * @since 1.1.0
     */
    @Immutable
    public static final class Unavailable extends OidcBackChannelLogoutResult {
        static final @NonNull Unavailable INSTANCE = new Unavailable();
        private Unavailable() { }
    }

    /** Fixed reasons for declining a logout request. Later releases may add reasons.
     * @since 1.1.0
     */
    @Immutable
    public enum Reason {
        /** Body or content type failed form validation. */ MALFORMED_REQUEST,
        /** The token failed signature, registered-claim or logout-profile checks. */ INVALID_TOKEN
    }
}
