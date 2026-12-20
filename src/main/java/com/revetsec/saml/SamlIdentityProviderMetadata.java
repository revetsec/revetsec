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
import com.revetsec.internal.xml.SecureXmlParser;
import com.revetsec.internal.xml.EnvelopedSignatureVerifier;
import com.revetsec.internal.pem.Pem;
import com.revetsec.internal.pem.PemException;
import com.revetsec.saml.SamlIdentityProviderMetadataResult.Reason;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.annotation.concurrent.Immutable;
import javax.xml.datatype.DatatypeConstants;
import javax.xml.datatype.DatatypeFactory;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.security.cert.X509Certificate;
import java.security.PublicKey;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * One bounded, application-supplied SAML IdP metadata descriptor. No network fetch occurs and
 * parsing does not approve the entity as an application connection.
 * A document holds one entity, or a group ({@code EntitiesDescriptor}) whose entities can sit in nested groups.
 * A sign-on or logout endpoint with an unusable address is never used; {@link #getDroppedEndpoints()} reports it.
 * A verified signature authenticates content, not its age. The application owns retrieval,
 * refresh and the acquisition-age policy. {@link SamlIdentityProviderRollover} enforces expiry for managed connections.
 *
 * @since 1.0.0
 */
@Immutable
public final class SamlIdentityProviderMetadata {
    private static final String MD = "urn:oasis:names:tc:SAML:2.0:metadata";
    private static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    private static final String SHIBMD = "urn:mace:shibboleth:metadata:1.0";
    private static final String REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    private static final String POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

    private final @NonNull String entityId;
    private final @NonNull Map<@NonNull Endpoint, @NonNull URI> locations;
    private final @NonNull Map<@NonNull Endpoint, @NonNull URI> responseLocations;
    private final @NonNull Map<@NonNull Endpoint, @NonNull EndpointProblem> droppedEndpoints;
    private final @NonNull List<@NonNull X509Certificate> signingCertificates;
    private final boolean wantAuthnRequestsSigned;
    private final @Nullable Instant validUntil;
    private final @NonNull List<@NonNull CacheDuration> cacheDurations;
    private final @NonNull List<@NonNull String> authorizedScopes;

    private SamlIdentityProviderMetadata(@NonNull String entityId,
            @NonNull Map<@NonNull Endpoint, @NonNull URI> locations,
            @NonNull Map<@NonNull Endpoint, @NonNull URI> responseLocations,
            @NonNull Map<@NonNull Endpoint, @NonNull EndpointProblem> droppedEndpoints,
            @NonNull List<@NonNull X509Certificate> signingCertificates,
            boolean wantAuthnRequestsSigned, @Nullable Instant validUntil,
            @NonNull List<@NonNull CacheDuration> cacheDurations, @NonNull List<@NonNull String> authorizedScopes) {
        this.entityId = entityId;
        this.locations = Map.copyOf(locations);
        this.responseLocations = Map.copyOf(responseLocations);
        this.droppedEndpoints = Collections.unmodifiableMap(droppedEndpoints);
        this.signingCertificates = List.copyOf(signingCertificates);
        this.wantAuthnRequestsSigned = wantAuthnRequestsSigned;
        this.validUntil = validUntil;
        this.cacheDurations = List.copyOf(cacheDurations);
        this.authorizedScopes = List.copyOf(authorizedScopes);
    }

    /**
     * Parses a single EntityDescriptor using the system UTC clock.
     *
     * @param xml application-supplied metadata bytes
     * @return parsed metadata, a rejection with a fixed reason, or unavailability
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml) {
        return fromXmlResult(xml, null, Clock.systemUTC());
    }

    /**
     * Selects one entity from a single or aggregate descriptor using the system UTC clock.
     * The entity ID must match exactly one entity across every nested group.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID to select
     * @return parsed metadata, a rejection with a fixed reason, or unavailability
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml,
            @NonNull String expectedEntityId) {
        return fromXmlResult(xml, Objects.requireNonNull(expectedEntityId), Clock.systemUTC());
    }

    /**
     * Parses metadata with an explicit validation clock.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID for aggregate selection, or null for a single descriptor
     * @param clock validation clock
     * @return parsed metadata, a rejection with a fixed reason, or unavailability
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml,
            @Nullable String expectedEntityId, @NonNull Clock clock) {
        return parse(xml, expectedEntityId, clock, null, false);
    }

    /**
     * Parses metadata only when a pinned trusted key verifies a signature covering the selected
     * entity or a group that contains it. Embedded KeyInfo is never a trust anchor.
     * When several of these elements are signed, the outermost signature must verify. It covers
     * that element and everything inside it, including nested groups. Unsigned groups around it
     * add no trust, and their {@code validUntil} and {@code cacheDuration} are ignored.
     * A missing {@code validUntil} is accepted for application-managed freshness; a signature
     * alone is not evidence of recency. Use {@link #fromXmlRequiringValidUntilResult(byte[], String,
     * Clock, List)} when a signed deadline is required. Any present covered deadline must still
     * be in the future when parsing completes. This snapshot does not expire an installed connection.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID for aggregate selection, or null for a single descriptor
     * @param clock validation clock
     * @param trustedMetadataKeys one to four application-pinned verification keys
     * @return parsed metadata, a rejection with a fixed reason, or unavailability
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml,
            @Nullable String expectedEntityId, @NonNull Clock clock,
            @NonNull List<@NonNull PublicKey> trustedMetadataKeys) {
        requireMetadataKeys(trustedMetadataKeys);
        return parse(xml, expectedEntityId, clock, trustedMetadataKeys, false);
    }

    /**
     * Requires a pinned signature and a future, signature-covered {@code validUntil} on the
     * selected entity, its IdP role, or a containing group at or inside the verified element. The
     * earliest covered deadline wins. An unsigned parent's deadline cannot satisfy this policy.
     * This checks expiry at parse completion, not publication age or freshness of the retrieval.
     * Use trusted acquisition time when installing into {@link SamlIdentityProviderRollover};
     * reparsing the same bytes must not reset that acquisition time.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID, or null for a single descriptor
     * @param clock trusted validation clock
     * @param trustedMetadataKeys one to four application-pinned verification keys
     * @return metadata with a verified future deadline, rejection, or provider/clock unavailability
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlRequiringValidUntilResult(
            byte @NonNull [] xml, @Nullable String expectedEntityId, @NonNull Clock clock,
            @NonNull List<@NonNull PublicKey> trustedMetadataKeys) {
        requireMetadataKeys(trustedMetadataKeys);
        return parse(xml, expectedEntityId, clock, trustedMetadataKeys, true);
    }

    private static void requireMetadataKeys(@NonNull List<@NonNull PublicKey> trustedMetadataKeys) {
        Objects.requireNonNull(trustedMetadataKeys);
        if (trustedMetadataKeys.isEmpty() || trustedMetadataKeys.size() > 4
                || trustedMetadataKeys.stream().anyMatch(key -> key == null))
            throw new IllegalArgumentException("Expected one to four pinned metadata keys");
    }

    private static @NonNull SamlIdentityProviderMetadataResult parse(byte @NonNull [] xml,
            @Nullable String expectedEntityId, @NonNull Clock clock,
            @Nullable List<@NonNull PublicKey> trustedMetadataKeys, boolean requireValidUntil) {
        Objects.requireNonNull(xml);
        Objects.requireNonNull(clock);
        if (xml.length == 0) return rejected(Reason.MALFORMED);
        SecureXmlParser.Result parsed = SecureXmlParser.parseMetadata(xml);
        if (parsed instanceof SecureXmlParser.Result.Rejected refused)
            return rejected(refused.getReason() == SecureXmlParser.Reason.MALFORMED
                    ? Reason.MALFORMED : Reason.LIMIT_EXCEEDED);
        if (!(parsed instanceof SecureXmlParser.Result.Accepted accepted))
            return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException exception) { return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE; }
        Element root = accepted.getDocument().getDocumentElement();
        if (root == null) return rejected(Reason.MALFORMED);
        Element entity = root;
        if (is(root, MD, "EntitiesDescriptor")) {
            List<Element> matches = new ArrayList<>();
            if (!collectEntities(root, expectedEntityId, matches)) return rejected(Reason.MALFORMED);
            if (matches.isEmpty()) return rejected(Reason.ENTITY_NOT_FOUND);
            if (matches.size() > 1) return rejected(Reason.DUPLICATE_ENTITY);
            entity = matches.get(0);
        } else if (!is(root, MD, "EntityDescriptor")) return rejected(Reason.MALFORMED);
        String entityId = entity.getAttributeNS(null, "entityID");
        if (entityId.isEmpty()) return rejected(Reason.MALFORMED);
        if (entityId.length() > 2048) return rejected(Reason.LIMIT_EXCEEDED);
        if (expectedEntityId != null && !expectedEntityId.equals(entityId)) return rejected(Reason.ENTITY_NOT_FOUND);

        // Outermost group first. A pinned signature covers its own element and everything inside it, so
        // groups outside the signed element are dropped here: they can neither add trust nor set a deadline.
        List<Element> levels = new ArrayList<>(List.of(entity));
        for (Node parent = entity.getParentNode(); parent instanceof Element group; parent = parent.getParentNode())
            levels.add(0, group);
        if (trustedMetadataKeys != null) {
            while (levels.size() > 1 && !directSignature(levels.get(0))) levels.remove(0);
            EnvelopedSignatureVerifier.Result proof = EnvelopedSignatureVerifier.verifyMetadata(
                    accepted, levels.get(0), trustedMetadataKeys);
            if (proof instanceof EnvelopedSignatureVerifier.Unavailable)
                return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
            if (!(proof instanceof EnvelopedSignatureVerifier.Verified)) return rejected(Reason.SIGNATURE_REFUSED);
        }
        Element descriptor = null;
        for (Node child = entity.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element candidate)) continue;
            if (is(candidate, MD, "IDPSSODescriptor") && List.of(
                    candidate.getAttributeNS(null, "protocolSupportEnumeration").trim().split("\\s+", -1))
                    .contains("urn:oasis:names:tc:SAML:2.0:protocol")) {
                if (descriptor != null) return rejected(Reason.IDENTITY_PROVIDER_ROLE);
                descriptor = candidate;
            }
        }
        if (descriptor == null) return rejected(Reason.IDENTITY_PROVIDER_ROLE);
        levels.add(descriptor);
        Instant validUntil = null;
        List<CacheDuration> cacheDurations = new ArrayList<>();
        for (Element level : levels) {
            if (level.hasAttributeNS(null, "validUntil")) {
                Instant until = SamlDateTime.parse(level.getAttributeNS(null, "validUntil"));
                if (until == null) return rejected(Reason.MALFORMED);
                if (!now.isBefore(until)) return rejected(Reason.EXPIRED);
                if (validUntil == null || until.isBefore(validUntil)) validUntil = until;
            }
            if (level.hasAttributeNS(null, "cacheDuration")) {
                CacheDuration duration = CacheDuration.parse(level.getAttributeNS(null, "cacheDuration"));
                if (duration == null) return rejected(Reason.MALFORMED);
                cacheDurations.add(duration);
            }
        }
        Map<Endpoint, URI> locations = new EnumMap<>(Endpoint.class);
        Map<Endpoint, URI> responseLocations = new EnumMap<>(Endpoint.class);
        Map<Endpoint, EndpointProblem> droppedEndpoints = new EnumMap<>(Endpoint.class);
        List<X509Certificate> certificates = new ArrayList<>();
        List<String> scopes = new ArrayList<>();
        for (Node child = descriptor.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) continue;
            if (is(element, MD, "SingleSignOnService") || is(element, MD, "SingleLogoutService")) {
                // The schema gives neither element an index or isDefault attribute, so document order
                // decides: the first usable entry for a binding wins.
                boolean logout = is(element, MD, "SingleLogoutService");
                Endpoint endpoint = switch (element.getAttributeNS(null, "Binding")) {
                    case REDIRECT -> logout ? Endpoint.REDIRECT_SINGLE_LOGOUT : Endpoint.REDIRECT_SINGLE_SIGN_ON;
                    case POST -> logout ? Endpoint.POST_SINGLE_LOGOUT : Endpoint.POST_SINGLE_SIGN_ON;
                    default -> null;
                };
                if (endpoint == null || locations.containsKey(endpoint)) continue;
                String location = element.getAttributeNS(null, "Location");
                String responseLocation = logout && element.hasAttributeNS(null, "ResponseLocation")
                        ? element.getAttributeNS(null, "ResponseLocation") : null;
                EndpointProblem problem = endpointProblem(location);
                if (problem == null && responseLocation != null) problem = endpointProblem(responseLocation);
                if (problem != null) {
                    droppedEndpoints.putIfAbsent(endpoint, problem);
                    continue;
                }
                locations.put(endpoint, URI.create(location));
                if (responseLocation != null) responseLocations.put(endpoint, URI.create(responseLocation));
            } else if (is(element, MD, "KeyDescriptor")) {
                String use = element.getAttributeNS(null, "use");
                if (!use.isEmpty() && !"signing".equals(use) && !"encryption".equals(use))
                    return rejected(Reason.MALFORMED);
                if (!"encryption".equals(use)) {
                    if (certificates.size() >= 8) return rejected(Reason.LIMIT_EXCEEDED);
                    X509Certificate certificate = certificate(element);
                    if (certificate == null) return rejected(Reason.SIGNING_CERTIFICATE);
                    certificates.add(certificate);
                }
            } else if (is(element, MD, "Extensions")) {
                for (Node extension = element.getFirstChild(); extension != null;
                        extension = extension.getNextSibling()) {
                    if (!(extension instanceof Element scope) || !is(scope, SHIBMD, "Scope")) continue;
                    Boolean regexp = booleanAttribute(scope, "regexp");
                    if (regexp == null) return rejected(Reason.IDENTIFIER_SCOPE);
                    if (regexp) continue;
                    String literal = textOnly(scope);
                    if (literal == null || !SamlIdentityProvider.validIdentifierScope(literal))
                        return rejected(Reason.IDENTIFIER_SCOPE);
                    if (scopes.size() >= Limits.SAML_IDENTIFIER_SCOPES.getCap()) return rejected(Reason.LIMIT_EXCEEDED);
                    scopes.add(literal);
                }
            }
        }
        if (certificates.isEmpty()) return rejected(Reason.SIGNING_CERTIFICATE);
        if (!locations.containsKey(Endpoint.REDIRECT_SINGLE_SIGN_ON)
                && !locations.containsKey(Endpoint.POST_SINGLE_SIGN_ON))
            return rejected(Reason.SINGLE_SIGN_ON_ENDPOINT);
        Boolean wants = booleanAttribute(descriptor, "WantAuthnRequestsSigned");
        if (wants == null) return rejected(Reason.MALFORMED);
        if (trustedMetadataKeys != null) {
            Instant completed;
            try { completed = clock.instant(); }
            catch (RuntimeException exception) { return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE; }
            if (completed.isBefore(now)) return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
            if (validUntil == null && requireValidUntil) return rejected(Reason.VALID_UNTIL_MISSING);
            if (validUntil != null && !completed.isBefore(validUntil)) return rejected(Reason.EXPIRED);
        }
        return new SamlIdentityProviderMetadataResult.Parsed(new SamlIdentityProviderMetadata(entityId,
                locations, responseLocations, droppedEndpoints, certificates, wants, validUntil, cacheDurations, scopes));
    }

    private static SamlIdentityProviderMetadataResult.@NonNull Rejected rejected(@NonNull Reason reason) {
        return new SamlIdentityProviderMetadataResult.Rejected(reason);
    }

    /**
     * Collects every entity with the expected ID from a group and its nested groups. Each group must
     * hold an optional Signature, an optional Extensions, then only entities and groups. Nothing inside
     * Extensions is searched. Returns false for any other shape. The parser's depth limit bounds recursion.
     */
    private static boolean collectEntities(@NonNull Element group, @Nullable String expectedEntityId,
            @NonNull List<@NonNull Element> matches) {
        Element previous = null;
        for (Node child = group.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) continue;
            if (is(element, DS, "Signature")) {
                if (previous != null) return false;
            } else if (is(element, MD, "Extensions")) {
                if (previous != null && !is(previous, DS, "Signature")) return false;
            } else if (is(element, MD, "EntitiesDescriptor")) {
                if (!collectEntities(element, expectedEntityId, matches)) return false;
            } else if (!is(element, MD, "EntityDescriptor")) {
                return false;
            } else if (element.getAttributeNS(null, "entityID").equals(expectedEntityId)) {
                matches.add(element);
            }
            previous = element;
        }
        return true;
    }

    // Both optional metadata attributes have a default of false.
    private static @Nullable Boolean booleanAttribute(@NonNull Element element, @NonNull String name) {
        if (!element.hasAttributeNS(null, name)) return false;
        return switch (element.getAttributeNS(null, name).trim()) {
            case "true", "1" -> Boolean.TRUE;
            case "false", "0" -> Boolean.FALSE;
            default -> null;
        };
    }

    private static boolean directSignature(@NonNull Element element) {
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling())
            if (child instanceof Element candidate && is(candidate, DS, "Signature")) return true;
        return false;
    }

    private static @Nullable EndpointProblem endpointProblem(@NonNull String location) {
        URI value;
        try { value = URI.create(location); }
        catch (IllegalArgumentException exception) { return EndpointProblem.INVALID_LOCATION; }
        if (value.getScheme() != null && !"https".equalsIgnoreCase(value.getScheme())) return EndpointProblem.NOT_HTTPS;
        if (!isHttpsEndpoint(value)) return EndpointProblem.INVALID_LOCATION;
        return SamlRedirectAuthnRequest.safeEndpointQuery(value.getRawQuery()) ? null : EndpointProblem.INVALID_QUERY;
    }

    static boolean isHttpsEndpoint(@NonNull URI value) {
        return "https".equalsIgnoreCase(value.getScheme()) && value.getHost() != null
                && value.getPort() != 0 && value.getPort() <= 65_535
                && value.getRawUserInfo() == null && value.getRawFragment() == null;
    }

    private static @Nullable X509Certificate certificate(@NonNull Element descriptor) {
        Element keyInfo = onlyChild(descriptor, DS, "KeyInfo");
        Element data = keyInfo == null ? null : onlyChild(keyInfo, DS, "X509Data");
        Element encoded = data == null ? null : onlyChild(data, DS, "X509Certificate");
        if (encoded == null) return null;
        String content = textOnly(encoded);
        if (content == null) return null;
        String value = content.replaceAll("[ \\t\\r\\n]", "");
        if (value.isEmpty() || value.length() > 32768) return null;
        try {
            byte[] der = Base64.getDecoder().decode(value);
            if (der.length > 24576) return null;
            return Pem.parseCertificateDer(der);
        } catch (IllegalArgumentException | PemException exception) { return null; }
    }

    private static @Nullable Element onlyChild(@NonNull Element parent, @NonNull String namespace,
            @NonNull String local) {
        Element match = null;
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element candidate)) continue;
            if (is(candidate, namespace, local)) {
                if (match != null) return null;
                match = candidate;
            }
        }
        return match;
    }

    private static boolean is(@NonNull Element element, @NonNull String namespace, @NonNull String local) {
        return namespace.equals(element.getNamespaceURI()) && local.equals(element.getLocalName());
    }

    private static @Nullable String textOnly(@NonNull Element element) {
        StringBuilder value = new StringBuilder();
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() != Node.TEXT_NODE) return null;
            value.append(child.getNodeValue());
        }
        return value.toString();
    }

    /**
     * Returns the selected IdP entity ID.
     *
     * @return entity ID
     * @since 1.0.0
     */
    public @NonNull String getEntityId() { return entityId; }
    /**
     * Returns the Redirect SSO endpoint when a usable one is advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleSignOnService() {
        return Optional.ofNullable(locations.get(Endpoint.REDIRECT_SINGLE_SIGN_ON));
    }
    /**
     * Returns the POST SSO endpoint when a usable one is advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleSignOnService() {
        return Optional.ofNullable(locations.get(Endpoint.POST_SINGLE_SIGN_ON));
    }
    /**
     * Returns the HTTP-Redirect SLO endpoint when a usable one is advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleLogoutService() {
        return Optional.ofNullable(locations.get(Endpoint.REDIRECT_SINGLE_LOGOUT));
    }
    /** Returns the HTTP-POST logout endpoint, if a usable one is advertised.
     * @return POST logout endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleLogoutService() {
        return Optional.ofNullable(locations.get(Endpoint.POST_SINGLE_LOGOUT));
    }
    /** Returns a distinct HTTP-Redirect SLO ResponseLocation, if advertised.
     * @return response endpoint, or empty to use the request endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleLogoutResponseService() {
        return Optional.ofNullable(responseLocations.get(Endpoint.REDIRECT_SINGLE_LOGOUT));
    }
    /** Returns a distinct HTTP-POST SLO ResponseLocation, if advertised.
     * @return response endpoint, or empty to use the request endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleLogoutResponseService() {
        return Optional.ofNullable(responseLocations.get(Endpoint.POST_SINGLE_LOGOUT));
    }

    /**
     * Returns the endpoints that this metadata advertises with an address Revetsec will not use, and why.
     * Such an entry is never used. For each kind of endpoint, Revetsec takes the first usable entry in
     * document order and keeps the problem of the first unusable entry listed before it. Logout over a
     * binding is unavailable because of a problem when this map has an entry for that endpoint and its
     * accessor, such as {@link #getRedirectSingleLogoutService()}, is empty. The map never contains
     * text from the metadata. Review it before installing metadata that replaces a working connection.
     *
     * @return immutable map from endpoint kind to problem, empty when nothing was dropped
     * @since 1.2.0
     */
    public @NonNull Map<@NonNull Endpoint, @NonNull EndpointProblem> getDroppedEndpoints() { return droppedEndpoints; }

    /**
     * A kind of IdP endpoint that the service provider can use.
     *
     * @since 1.2.0
     */
    @Immutable
    public enum Endpoint {
        /** {@code SingleSignOnService} with the HTTP-Redirect binding. */ REDIRECT_SINGLE_SIGN_ON,
        /** {@code SingleSignOnService} with the HTTP-POST binding. */ POST_SINGLE_SIGN_ON,
        /** {@code SingleLogoutService} with the HTTP-Redirect binding. */ REDIRECT_SINGLE_LOGOUT,
        /** {@code SingleLogoutService} with the HTTP-POST binding. */ POST_SINGLE_LOGOUT
    }

    /**
     * Why an advertised endpoint is not used. For logout this covers {@code Location} and
     * {@code ResponseLocation}: one unusable address drops the whole entry.
     *
     * @since 1.2.0
     */
    @Immutable
    public enum EndpointProblem {
        /** The address uses another scheme, such as plain HTTP. */ NOT_HTTPS,
        /** The address is missing or malformed, has no host, or carries credentials, a fragment or an invalid port. */
        INVALID_LOCATION,
        /** The query is malformed or uses a SAML binding field name such as {@code RelayState}. */ INVALID_QUERY
    }

    /**
     * Returns signing certificates from this metadata, including rollover certificates.
     *
     * @return immutable certificate list
     * @since 1.0.0
     */
    public @NonNull List<@NonNull X509Certificate> getSigningCertificates() {
        return signingCertificates;
    }
    /**
     * Reports whether the IdP requests signed AuthnRequests.
     *
     * @return true if requested
     * @since 1.0.0
     */
    public @NonNull Boolean wantsAuthnRequestsSigned() { return wantAuthnRequestsSigned; }
    /**
     * Returns the earliest metadata expiry on the IdP role, the entity and every group that contains
     * it, when present. Pinned-signature parsing includes only deadlines covered by that proof;
     * raw parsing does not establish trust.
     * The application must stop using an installed connection at its effective deadline.
     *
     * @return optional expiry
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull Instant> getValidUntil() { return Optional.ofNullable(validUntil); }

    /**
     * Computes the earliest applicable metadata {@code cacheDuration} from the original trusted
     * acquisition time. Pinned parsing includes only attributes covered by the verified signature.
     * Years and months follow the UTC calendar. A zero duration requests immediate refresh.
     * The result is a retrieval hint independent of {@link #getValidUntil()}.
     * @param acquiredAt original trusted retrieval time
     * @return earliest advertised refresh time, or empty if no covered duration applies
     * @since 1.1.0
     */
    public @NonNull Optional<@NonNull Instant> getCacheRefreshAt(@NonNull Instant acquiredAt) {
        Objects.requireNonNull(acquiredAt);
        return cacheDurations.stream().map(duration -> duration.after(acquiredAt)).min(Instant::compareTo);
    }

    private record CacheDuration(long months, @NonNull Duration elapsed) {
        private static @Nullable CacheDuration parse(@NonNull String value) {
            if (value.length() > 128) return null;
            try {
                var xml = DatatypeFactory.newDefaultInstance().newDuration(value.trim());
                if (xml.getSign() < 0) return null;
                long months = Math.addExact(Math.multiplyExact(integer(xml, DatatypeConstants.YEARS), 12),
                        integer(xml, DatatypeConstants.MONTHS));
                var seconds = (BigDecimal) xml.getField(DatatypeConstants.SECONDS);
                Duration elapsed = Duration.ofDays(integer(xml, DatatypeConstants.DAYS))
                        .plusHours(integer(xml, DatatypeConstants.HOURS)).plusMinutes(integer(xml, DatatypeConstants.MINUTES));
                if (seconds != null) elapsed = elapsed.plusSeconds(seconds.toBigInteger().longValueExact())
                        .plusNanos(seconds.remainder(BigDecimal.ONE).movePointRight(9).longValue());
                return new CacheDuration(months, elapsed);
            } catch (IllegalArgumentException invalid) {
                return null;
            } catch (ArithmeticException overflow) {
                // Every component is nonnegative. A long overflow places the sum beyond Instant.MAX.
                return new CacheDuration(0, Duration.ofSeconds(Long.MAX_VALUE));
            }
        }

        private static long integer(javax.xml.datatype.@NonNull Duration value, DatatypeConstants.@NonNull Field field) {
            BigInteger number = (BigInteger) value.getField(field);
            return number == null ? 0 : number.longValueExact();
        }

        private @NonNull Instant after(@NonNull Instant acquiredAt) {
            try {
                if (months == 0) return acquiredAt.plus(elapsed);
                // Gregorian months repeat every 400 years, including the month-end adjustment.
                // Use an equivalent date in that cycle so every Instant has a representable LocalDate.
                long day = Math.floorDiv(acquiredAt.getEpochSecond(), 86_400L);
                LocalDate start = LocalDate.ofEpochDay(Math.floorMod(day, 146_097L));
                long days = Math.multiplyExact(months / 4_800, 146_097L);
                days = Math.addExact(days, ChronoUnit.DAYS.between(start, start.plusMonths(months % 4_800)));
                return acquiredAt.plus(days, ChronoUnit.DAYS).plus(elapsed);
            } catch (DateTimeException | ArithmeticException overflow) {
                return Instant.MAX;
            }
        }
    }
    /**
     * Returns literal identifier scopes advertised by this metadata, at most 2,048. The application
     * still approves the scopes before building a connection.
     *
     * @return immutable literal scopes
     * @since 1.0.0
     */
    public @NonNull List<@NonNull String> getAuthorizedIdentifierScopes() { return authorizedScopes; }
    /**
     * Redacts certificate and endpoint data.
     *
     * @return redacted description
     * @since 1.0.0
     */
    @Override public @NonNull String toString() { return "SamlIdentityProviderMetadata{<redacted>}"; }
}
