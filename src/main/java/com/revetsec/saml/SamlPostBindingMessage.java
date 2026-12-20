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
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.util.List;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * An opaque untrusted SAML HTTP-POST message. Binding parsing is not XML parsing, signature validation,
 * authentication, or permission to use RelayState as a redirect target. Retain the original form body and
 * header multiplicity when calling {@link #fromFormBodyResult(byte[], List, String)}.
 *
 * @since 1.0.0
 */
@Immutable
public final class SamlPostBindingMessage {
    /**
     * The form field that carries the untrusted message.
     *
     * @since 1.0.0
     */
    @Immutable
    public enum Kind {
        /** A SAMLRequest form field. */ REQUEST,
        /** A SAMLResponse form field. */ RESPONSE
    }

    private final @NonNull Kind kind;
    private final byte @NonNull [] xml;
    private final @Nullable String relayState;

    private SamlPostBindingMessage(byte @NonNull [] xml, @Nullable String relayState, @NonNull Kind kind) {
        this.kind = kind;
        this.xml = xml.clone();
        this.relayState = relayState;
    }

    /**
     * Decodes the original form body with strict UTF-8, multiplicity, MIME and Base64 checks.
     * The decoded form value must be canonical padded standard Base64, allowing at most 4096
     * ASCII spaces, tabs, carriage returns or line feeds anywhere in that value. Padding is
     * required for partial quanta and unused pad bits must be zero; URL-safe Base64 is rejected.
     * Form decoding happens once: a literal Base64 plus must be percent-encoded as {@code %2B}.
     *
     * @param body original HTTP request body
     * @param contentTypeValues all Content-Type field values
     * @param rawQuery original query string, or null when absent
     * @return a parsed untrusted message or a fixed rejection
     * @since 1.0.0
     */
    public static @NonNull SamlPostBindingParseResult fromFormBodyResult(byte @NonNull [] body,
            @NonNull List<@NonNull String> contentTypeValues, @Nullable String rawQuery) {
        SamlPostBindingDecoder.Result decoded = SamlPostBindingDecoder.decode(requireNonNull(body),
                requireNonNull(contentTypeValues), rawQuery);
        return result(decoded);
    }

    /**
     * Decodes exactly one SAMLRequest or SAMLResponse and optional RelayState at a logout endpoint.
     * XML and signatures remain unverified. The login factory continues to accept only SAMLResponse.
     * Both message kinds use the same bounded canonical Base64 grammar as
     * {@link #fromFormBodyResult(byte[], List, String)}.
     *
     * @param body original HTTP request body
     * @param contentTypeValues all Content-Type field values
     * @param rawQuery original query string, or null when absent
     * @return a parsed untrusted logout message or a fixed rejection
     * @since 1.0.0
     */
    public static @NonNull SamlPostBindingParseResult fromLogoutFormBodyResult(byte @NonNull [] body,
            @NonNull List<@NonNull String> contentTypeValues, @Nullable String rawQuery) {
        return result(SamlPostBindingDecoder.decodeLogout(requireNonNull(body),
                requireNonNull(contentTypeValues), rawQuery));
    }

    private static @NonNull SamlPostBindingParseResult result(SamlPostBindingDecoder.@NonNull Result decoded) {
        if (decoded instanceof SamlPostBindingDecoder.Rejected rejected)
            return new SamlPostBindingParseResult.Rejected(
                    SamlPostBindingParseResult.Reason.valueOf(rejected.reason().name()));
        SamlPostBindingDecoder.Accepted accepted = (SamlPostBindingDecoder.Accepted) decoded;
        return new SamlPostBindingParseResult.Parsed(new SamlPostBindingMessage(accepted.xml(),
                accepted.relayState(), accepted.kind()));
    }

    /**
     * Returns the untrusted RelayState value without interpreting it as a URL. A form field that
     * is present but empty is returned as an empty string.
     *
     * @return the opaque RelayState value, if present
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull String> getRelayState() { return Optional.ofNullable(relayState); }

    /**
     * Returns the untrusted form-field kind.
     *
     * @return message kind
     * @since 1.0.0
     */
    public @NonNull Kind getKind() { return kind; }

    /**
     * Returns the issuer this message claims, so that an application with several identity providers (IdPs)
     * behind one URL can look up the connection to validate it with. The value is unauthenticated: any sender can
     * put any text there. Use it for that lookup only, never as an identity or a tenant. Every completion method
     * still checks the signature, the issuer and the pending request against the connection it is given.
     * Entity IDs are not unique across tenants, so one value can match several configured connections.
     * <p>
     * This is the exact text of the Issuer element directly under a Response, LogoutRequest or LogoutResponse. It
     * is empty when the XML is refused, the root is another element, or that Issuer is missing, repeated, empty,
     * longer than 2,048 characters or not plain text. An issuer inside an assertion, encrypted or not, is never
     * used. Each call parses the message again, under the XML limits that apply to validation.
     *
     * @return the unauthenticated issuer, or empty
     * @since 1.2.0
     */
    public @NonNull Optional<@NonNull String> getUntrustedIssuer() {
        return SamlInboundResponse.untrustedIssuer(xml);
    }

    byte @NonNull [] xml() { return xml.clone(); }
    @Nullable String relayState() { return relayState; }

    /** Redacts the decoded XML and RelayState. @since 1.0.0 */
    @Override public @NonNull String toString() { return "SamlPostBindingMessage{<untrusted>}"; }
}
