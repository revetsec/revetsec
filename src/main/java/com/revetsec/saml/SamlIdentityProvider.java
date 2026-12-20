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

import com.revetsec.internal.Limits;
import com.revetsec.internal.xml.EnvelopedSignatureVerifier;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import com.google.errorprone.annotations.CheckReturnValue;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * An immutable application-approved IdP connection. The required connection ID is the application's
 * account and replay namespace; the self-asserted SAML entity ID cannot replace it. Metadata parsing
 * never automatically approves a connection. A snapshot obtained through
 * {@link SamlIdentityProviderRollover} also carries admission checks for SP operations.
 *
 * @since 1.0.0
 */
@Immutable
public final class SamlIdentityProvider {
    private final @NonNull String connectionId;
    private final @NonNull String entityId;
    private final @Nullable URI redirectSingleSignOnService;
    private final @Nullable URI postSingleSignOnService;
    private final @Nullable URI redirectSingleLogoutService;
    private final @Nullable URI postSingleLogoutService;
    private final @Nullable URI redirectSingleLogoutResponseService;
    private final @Nullable URI postSingleLogoutResponseService;
    private final @NonNull List<@NonNull PublicKey> signingKeys;
    private final boolean wantAuthnRequestsSigned;
    private final boolean requireSignedAssertions;
    private final boolean allowUnsolicitedResponses;
    private final boolean allowAesCbcEncryption;
    private final @NonNull Set<@NonNull SamlCompatibilityMode> compatibility;
    private final @NonNull List<@NonNull String> authorizedIdentifierScopes;

    private final @Nullable SamlIdentityProviderRollover rollover;

    private SamlIdentityProvider(@NonNull Builder builder, @Nullable SamlIdentityProviderRollover rollover) {
        this.rollover = rollover;
        this.connectionId = Objects.requireNonNull(builder.connectionId);
        this.entityId = builder.entityId;
        this.redirectSingleSignOnService = builder.redirectSingleSignOnService;
        this.postSingleSignOnService = builder.postSingleSignOnService;
        this.redirectSingleLogoutService = builder.redirectSingleLogoutService;
        this.postSingleLogoutService = builder.postSingleLogoutService;
        this.redirectSingleLogoutResponseService = builder.redirectSingleLogoutResponseService;
        this.postSingleLogoutResponseService = builder.postSingleLogoutResponseService;
        this.signingKeys = List.copyOf(builder.signingKeys);
        this.wantAuthnRequestsSigned = builder.wantAuthnRequestsSigned;
        this.requireSignedAssertions = builder.requireSignedAssertions;
        this.allowUnsolicitedResponses = builder.allowUnsolicitedResponses;
        this.allowAesCbcEncryption = builder.allowAesCbcEncryption;
        this.compatibility = Set.copyOf(builder.compatibility);
        this.authorizedIdentifierScopes = List.copyOf(builder.authorizedIdentifierScopes);
    }

    /**
     * Starts manual trust configuration for one IdP.
     *
     * @param entityId nonempty exact IdP entity ID, well-formed text of at most 2048 UTF-16 code units
     * @return a builder
     * @since 1.0.0
     */
    public static @NonNull Builder withEntityId(@NonNull String entityId) {
        if (!PendingSamlAuthenticationCodec.fitsText(Objects.requireNonNull(entityId), 2048))
            throw new IllegalArgumentException("Invalid IdP entity ID");
        return new Builder(entityId);
    }

    /**
     * Prefills a builder from application-approved metadata. The application must assign a
     * connection ID and decide whether to trust the supplied metadata source. Endpoints listed in
     * {@link SamlIdentityProviderMetadata#getDroppedEndpoints()} are left unset.
     *
     * @param metadata selected IdP metadata
     * @return a builder requiring a connection ID
     * @since 1.0.0
     */
    public static @NonNull Builder withMetadata(@NonNull SamlIdentityProviderMetadata metadata) {
        Objects.requireNonNull(metadata);
        List<PublicKey> keys = metadata.getSigningCertificates().stream()
                .map(X509Certificate::getPublicKey).toList();
        return withEntityId(metadata.getEntityId())
                .redirectSingleSignOnService(metadata.getRedirectSingleSignOnService().orElse(null))
                .postSingleSignOnService(metadata.getPostSingleSignOnService().orElse(null))
                .redirectSingleLogoutService(metadata.getRedirectSingleLogoutService().orElse(null))
                .postSingleLogoutService(metadata.getPostSingleLogoutService().orElse(null))
                .redirectSingleLogoutResponseService(metadata.getRedirectSingleLogoutResponseService().orElse(null))
                .postSingleLogoutResponseService(metadata.getPostSingleLogoutResponseService().orElse(null))
                .authorizedIdentifierScopes(metadata.getAuthorizedIdentifierScopes())
                .signingKeys(keys).wantAuthnRequestsSigned(metadata.wantsAuthnRequestsSigned());
    }

    /**
     * Returns this value.
     *
     * @return the application-assigned connection ID
     * @since 1.0.0
     */
    public @NonNull String getConnectionId() { return connectionId; }
    /**
     * Returns this value.
     *
     * @return the IdP's exact entity ID
     * @since 1.0.0
     */
    public @NonNull String getEntityId() { return entityId; }
    /**
     * Redacts connection and trust details.
     *
     * @since 1.0.0
     */
    @Override public @NonNull String toString() { return "SamlIdentityProvider{<redacted>}"; }

    boolean isCurrent() { return rollover == null || rollover.isCurrent(this); }

    @Nullable URI redirectSingleSignOnService() { return redirectSingleSignOnService; }
    @Nullable URI postSingleSignOnService() { return postSingleSignOnService; }
    @Nullable URI redirectSingleLogoutService() { return redirectSingleLogoutService; }
    @Nullable URI postSingleLogoutService() { return postSingleLogoutService; }
    @Nullable URI redirectSingleLogoutResponseService() {
        return redirectSingleLogoutResponseService == null
                ? redirectSingleLogoutService : redirectSingleLogoutResponseService;
    }
    @Nullable URI postSingleLogoutResponseService() {
        return postSingleLogoutResponseService == null
                ? postSingleLogoutService : postSingleLogoutResponseService;
    }
    @NonNull List<@NonNull PublicKey> signingKeys() { return signingKeys; }
    boolean wantAuthnRequestsSigned() { return wantAuthnRequestsSigned; }
    boolean requireSignedAssertions() { return requireSignedAssertions; }
    boolean allowUnsolicitedResponses() {
        return allowUnsolicitedResponses || compatibility.contains(SamlCompatibilityMode.UNSOLICITED_RESPONSES);
    }
    boolean allowAesCbcEncryption() {
        return allowAesCbcEncryption || compatibility.contains(SamlCompatibilityMode.AES_CBC_ENCRYPTION);
    }
    boolean allowSha1Signatures() { return compatibility.contains(SamlCompatibilityMode.SHA1_SIGNATURES); }
    @NonNull List<@NonNull String> authorizedIdentifierScopes() { return authorizedIdentifierScopes; }

    static void checkAuthorizedIdentifierScopes(@NonNull List<@NonNull String> scopes) {
        if (scopes.size() > Limits.SAML_IDENTIFIER_SCOPES.getCap()
                || !scopes.stream().allMatch(SamlIdentityProvider::validIdentifierScope))
            throw new IllegalStateException("Invalid SAML identifier scope policy");
    }

    static boolean validIdentifierScope(@NonNull String scope) {
        return !scope.isEmpty() && scope.length() <= 255
                && !scope.contains("@") && !scope.contains("*") && !scope.contains(" ");
    }

    /**
     * Configures one trusted IdP connection.
     *
     * @since 1.0.0
     */
    @NotThreadSafe
    @CheckReturnValue
    public static final class Builder {
        private final @NonNull String entityId;
        private @Nullable String connectionId;
        private @Nullable URI redirectSingleSignOnService;
        private @Nullable URI postSingleSignOnService;
        private @Nullable URI redirectSingleLogoutService;
        private @Nullable URI postSingleLogoutService;
        private @Nullable URI redirectSingleLogoutResponseService;
        private @Nullable URI postSingleLogoutResponseService;
        private @NonNull List<@NonNull PublicKey> signingKeys = List.of();
        private boolean wantAuthnRequestsSigned;
        private boolean requireSignedAssertions;
        private boolean allowUnsolicitedResponses;
        private boolean allowAesCbcEncryption;
        private @NonNull Set<@NonNull SamlCompatibilityMode> compatibility = Set.of();
        private @NonNull List<@NonNull String> authorizedIdentifierScopes = List.of();

        private Builder(@NonNull String entityId) { this.entityId = entityId; }

        /**
         * Configures this option.
         *
         * @param value application-unique nonempty namespace of at most 256 well-formed UTF-16 code units
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder connectionId(@Nullable String value) {
            this.connectionId = value;
            return this;
        }

        /**
         * Configures this option.
         *
         * @param value HTTPS HTTP-Redirect SSO endpoint
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder redirectSingleSignOnService(@Nullable URI value) {
            this.redirectSingleSignOnService = value;
            return this;
        }

        /**
         * Configures this IdP's HTTP-POST AuthnRequest endpoint.
         *
         * @param value HTTPS endpoint, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder postSingleSignOnService(@Nullable URI value) {
            this.postSingleSignOnService = value;
            return this;
        }
        /**
         * Configures the IdP's HTTP-Redirect Single Logout endpoint.
         *
         * @param value HTTPS endpoint, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder redirectSingleLogoutService(@Nullable URI value) {
            this.redirectSingleLogoutService = value;
            return this;
        }

        /**
         * Configures the IdP's HTTP-POST Single Logout endpoint.
         *
         * @param value HTTPS endpoint, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder postSingleLogoutService(@Nullable URI value) {
            this.postSingleLogoutService = value;
            return this;
        }
        /** Configures a distinct HTTP-Redirect endpoint for LogoutResponse messages.
         * @param value HTTPS ResponseLocation, or null to use the request endpoint
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder redirectSingleLogoutResponseService(@Nullable URI value) {
            this.redirectSingleLogoutResponseService = value;
            return this;
        }
        /** Configures a distinct HTTP-POST endpoint for LogoutResponse messages.
         * @param value HTTPS ResponseLocation, or null to use the request endpoint
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder postSingleLogoutResponseService(@Nullable URI value) {
            this.postSingleLogoutResponseService = value;
            return this;
        }

        /**
         * Configures this option.
         *
         * @param value trusted current and rollover verification keys
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder signingKeys(@Nullable List<@NonNull PublicKey> value) {
            this.signingKeys = value == null ? List.of() : List.copyOf(value);
            return this;
        }

        /**
         * Configures this option.
         *
         * @param value whether the IdP requires signed AuthnRequests
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder wantAuthnRequestsSigned(@Nullable Boolean value) {
            this.wantAuthnRequestsSigned = Boolean.TRUE.equals(value);
            return this;
        }

        /**
         * Configures this option.
         *
         * @param value whether the Assertion must carry its own valid signature
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder requireSignedAssertions(@Nullable Boolean value) {
            this.requireSignedAssertions = Boolean.TRUE.equals(value);
            return this;
        }

        /**
         * Enables a separate IdP-initiated login operation for this connection. It is off by
         * default and still requires signature, audience, bearer and replay checks.
         *
         * @param value true to allow unsolicited responses, or null to reset to false
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder allowUnsolicitedResponses(@Nullable Boolean value) {
            this.allowUnsolicitedResponses = Boolean.TRUE.equals(value);
            return this;
        }
        /**
         * Enables decrypting AES-CBC content only beneath a verified signature over the whole Response or
         * logout request.
         * It is off by default and never advertised in SP metadata.
         *
         * @param value true to enable CBC for this IdP, or null to reset to false
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder allowAesCbcEncryption(@Nullable Boolean value) {
            this.allowAesCbcEncryption = Boolean.TRUE.equals(value);
            return this;
        }
        /**
         * Sets explicit compatibility modes for this one trusted IdP connection.
         * Null clears all modes. SHA-1 stays rejected unless listed here.
         *
         * @param value enabled modes, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder compatibility(
                @Nullable Set<@NonNull SamlCompatibilityMode> value) {
            this.compatibility = value == null ? Set.of() : Set.copyOf(value);
            return this;
        }
        /**
         * Sets exact approved scopes for SAML subject-id and pairwise-id attributes. A scope
         * advertised by metadata is only a starting value; the application approves this list.
         *
         * @param value up to 2,048 exact literal scopes of at most 255 characters, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder authorizedIdentifierScopes(
                @Nullable List<@NonNull String> value) {
            this.authorizedIdentifierScopes = value == null ? List.of() : List.copyOf(value);
            return this;
        }

        /**
         * Returns this value.
         *
         * @return the immutable IdP connection
         * @since 1.0.0
         */
        public @NonNull SamlIdentityProvider build() {
            return build(null);
        }

        @NonNull SamlIdentityProvider build(@Nullable SamlIdentityProviderRollover rollover) {
            if (connectionId == null || !PendingSamlAuthenticationCodec.fitsText(connectionId, 256))
                throw new IllegalStateException("IdP connection ID is required");
            if (redirectSingleSignOnService == null && postSingleSignOnService == null)
                throw new IllegalStateException("An IdP HTTPS SSO endpoint is required");
            if (!safeEndpoint(redirectSingleSignOnService) || !safeEndpoint(postSingleSignOnService))
                throw new IllegalStateException("Invalid IdP SSO endpoint");
            if (!safeEndpoint(redirectSingleLogoutService) || !safeEndpoint(postSingleLogoutService))
                throw new IllegalStateException("Invalid IdP logout endpoint");
            if (!safeEndpoint(redirectSingleLogoutResponseService) || !safeEndpoint(postSingleLogoutResponseService))
                throw new IllegalStateException("Invalid IdP logout response endpoint");
            if (signingKeys.isEmpty() || signingKeys.size() > 8)
                throw new IllegalStateException("IdP signing keys are required");
            for (PublicKey key : signingKeys) {
                if (!EnvelopedSignatureVerifier.supportsSigningKey(key))
                    throw new IllegalStateException("Unsupported or weak IdP signing key");
            }
            checkAuthorizedIdentifierScopes(authorizedIdentifierScopes);
            return new SamlIdentityProvider(this, rollover);
        }

        private static boolean safeEndpoint(@Nullable URI endpoint) {
            return endpoint == null || (SamlIdentityProviderMetadata.isHttpsEndpoint(endpoint)
                    && SamlRedirectAuthnRequest.safeEndpointQuery(endpoint.getRawQuery()));
        }
    }
}
