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

package com.revetsec.saml;

import com.google.errorprone.annotations.CheckReturnValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Fixed application settings for a {@link SamlIdentityProviderRollover}. Each approved
 * descriptor supplies the IdP endpoints, signing keys and its request-signing requirement.
 * By default the descriptor also supplies the authorized identifier scopes.
 *
 * @since 1.1.0
 */
@Immutable
public final class SamlRolloverPolicy {
    private final boolean requireSignedAssertions;
    private final boolean requireSignedAuthnRequests;
    private final @NonNull Set<@NonNull SamlCompatibilityMode> compatibility;
    private final @Nullable List<@NonNull String> authorizedIdentifierScopes;

    private SamlRolloverPolicy(@NonNull Builder builder) {
        requireSignedAssertions = builder.requireSignedAssertions;
        requireSignedAuthnRequests = builder.requireSignedAuthnRequests;
        compatibility = builder.compatibility;
        authorizedIdentifierScopes = builder.authorizedIdentifierScopes;
    }

    /**
     * Starts a policy with the standard signature rules and all compatibility modes disabled.
     * @return a policy builder
     * @since 1.1.0
     */
    public static @NonNull Builder builder() { return new Builder(); }

    /**
     * Reports the local assertion-signature requirement.
     * @return whether each accepted assertion must itself be signed
     * @since 1.1.0
     */
    public @NonNull Boolean isSignedAssertionRequired() { return requireSignedAssertions; }

    /**
     * Reports the local request-signing requirement.
     * @return whether local policy requires signed AuthnRequests for every descriptor
     * @since 1.1.0
     */
    public @NonNull Boolean isSignedAuthnRequestRequired() { return requireSignedAuthnRequests; }

    /**
     * Returns the complete set of enabled compatibility modes.
     * @return the compatibility modes enabled for every installed connection
     * @since 1.1.0
     */
    public @NonNull Set<@NonNull SamlCompatibilityMode> getCompatibility() { return compatibility; }

    /**
     * Returns the local override for the scopes of subject identifiers.
     * @return the fixed scope list, or empty when scopes come from approved metadata
     * @since 1.1.0
     */
    public @NonNull Optional<@NonNull List<@NonNull String>> getAuthorizedIdentifierScopes() {
        return Optional.ofNullable(authorizedIdentifierScopes);
    }

    @NonNull SamlIdentityProvider connection(@NonNull SamlIdentityProviderMetadata metadata,
            @NonNull String connectionId, @NonNull SamlIdentityProviderRollover rollover) {
        var builder = SamlIdentityProvider.withMetadata(metadata).connectionId(connectionId)
                .requireSignedAssertions(requireSignedAssertions).compatibility(compatibility);
        if (requireSignedAuthnRequests) builder = builder.wantAuthnRequestsSigned(true);
        if (authorizedIdentifierScopes != null) builder = builder.authorizedIdentifierScopes(authorizedIdentifierScopes);
        return builder.build(rollover);
    }

    /**
     * Redacts the configured policy.
     * @return a redacted description
     * @since 1.1.0
     */
    @Override public @NonNull String toString() { return "SamlRolloverPolicy{<redacted>}"; }

    /**
     * Configures application settings applied to each approved metadata snapshot.
     * @since 1.1.0
     */
    @NotThreadSafe
    @CheckReturnValue
    public static final class Builder {
        private boolean requireSignedAssertions;
        private boolean requireSignedAuthnRequests;
        private @NonNull Set<@NonNull SamlCompatibilityMode> compatibility = Set.of();
        private @Nullable List<@NonNull String> authorizedIdentifierScopes;

        private Builder() { }

        /**
         * Requires the assertion itself to carry a valid signature.
         * @param value true to require a signed assertion, or null to restore false
         * @return this builder
         * @since 1.1.0
         */
        public @NonNull Builder requireSignedAssertions(@Nullable Boolean value) {
            requireSignedAssertions = Boolean.TRUE.equals(value);
            return this;
        }

        /**
         * Requires signed AuthnRequests even when the IdP leaves signing optional.
         * An IdP metadata requirement always applies.
         * @param value true to require signed requests locally, or null to restore false
         * @return this builder
         * @since 1.1.0
         */
        public @NonNull Builder requireSignedAuthnRequests(@Nullable Boolean value) {
            requireSignedAuthnRequests = Boolean.TRUE.equals(value);
            return this;
        }

        /**
         * Sets the complete set of compatibility modes, including any unsolicited-login opt-in.
         * @param value enabled modes, or null to clear all modes
         * @return this builder
         * @since 1.1.0
         */
        public @NonNull Builder compatibility(@Nullable Set<@NonNull SamlCompatibilityMode> value) {
            compatibility = value == null ? Set.of() : Set.copyOf(value);
            return this;
        }

        /**
         * Sets a fixed list of exact scopes for subject-id and pairwise-id attributes on this connection.
         * An empty list authorizes no scopes. Passing null restores the scopes from each approved descriptor.
         * @param value fixed scopes, or null to follow the metadata
         * @return this builder
         * @since 1.1.0
         */
        public @NonNull Builder authorizedIdentifierScopes(@Nullable List<@NonNull String> value) {
            authorizedIdentifierScopes = value == null ? null : List.copyOf(value);
            return this;
        }

        /**
         * Captures the settings for subsequent metadata replacements.
         * @return the immutable policy
         * @since 1.1.0
         */
        public @NonNull SamlRolloverPolicy build() {
            if (authorizedIdentifierScopes != null) SamlIdentityProvider.checkAuthorizedIdentifierScopes(authorizedIdentifierScopes);
            return new SamlRolloverPolicy(this);
        }
    }
}
