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

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;

/**
 * Result of locally parsing application-supplied IdP metadata. Parsing does not approve trust.
 *
 * @since 1.0.0
 */
@Immutable
public sealed interface SamlIdentityProviderMetadataResult permits
        SamlIdentityProviderMetadataResult.Parsed, SamlIdentityProviderMetadataResult.Rejected,
        SamlIdentityProviderMetadataResult.Unavailable {
    /**
     * One selected, structurally checked IdP descriptor.
     *
     * @since 1.0.0
     */
    @Immutable
    final class Parsed implements SamlIdentityProviderMetadataResult {
        private final @NonNull SamlIdentityProviderMetadata metadata;
        Parsed(@NonNull SamlIdentityProviderMetadata metadata) { this.metadata = metadata; }
        /**
         * Returns the checked metadata fields.
         *
         * @return metadata
         * @since 1.0.0
         */
        public @NonNull SamlIdentityProviderMetadata getMetadata() { return metadata; }
    }

    /**
     * The document was refused. No metadata is returned.
     *
     * @since 1.0.0
     */
    @Immutable
    final class Rejected implements SamlIdentityProviderMetadataResult {
        private final @NonNull Reason reason;
        Rejected(@NonNull Reason reason) { this.reason = reason; }
        /**
         * Returns the first problem found. It is safe to log.
         *
         * @return fixed reason
         * @since 1.2.0
         */
        public @NonNull Reason getReason() { return reason; }
        /**
         * Contains the fixed reason and nothing from the document.
         *
         * @return fixed description
         * @since 1.2.0
         */
        @Override public @NonNull String toString() {
            return "SamlIdentityProviderMetadataResult.Rejected{" + reason + "}";
        }
    }

    /**
     * Fixed reasons for refusing a metadata document, with nothing from the document attached.
     *
     * @since 1.2.0
     */
    @Immutable
    enum Reason {
        /** The document is not usable SAML metadata XML, or a field other than those below is invalid. */ MALFORMED,
        /** The document exceeds a size or structure limit, or has too many signing certificates or scopes. */
        LIMIT_EXCEEDED,
        /** No entity has the expected ID, or a group was parsed without an expected ID. */ ENTITY_NOT_FOUND,
        /** More than one entity in the document has the expected ID. */ DUPLICATE_ENTITY,
        /** No acceptable signature by a pinned metadata key covers the selected entity. */ SIGNATURE_REFUSED,
        /** The entity, its IdP role or a group that contains it has passed its {@code validUntil}. */ EXPIRED,
        /** An expiry was required, but no signed {@code validUntil} applies to the entity. */ VALID_UNTIL_MISSING,
        /** The entity does not have exactly one SAML 2.0 IdP role. */ IDENTITY_PROVIDER_ROLE,
        /** A signing certificate is missing, or one is not in the supported form. */ SIGNING_CERTIFICATE,
        /** An identifier scope is invalid. */ IDENTIFIER_SCOPE,
        /** No sign-on endpoint has a supported binding and a usable HTTPS address. */ SINGLE_SIGN_ON_ENDPOINT
    }

    /**
     * The local parser or certificate provider was unavailable.
     *
     * @since 1.0.0
     */
    @Immutable
    enum Unavailable implements SamlIdentityProviderMetadataResult {
        /** No trusted metadata is returned. */ INSTANCE
    }
}
