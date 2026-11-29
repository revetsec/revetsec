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

import com.revetsec.internal.xml.SecureXmlParser;
import com.revetsec.internal.xml.EnvelopedSignatureVerifier;
import com.revetsec.internal.pem.Pem;
import com.revetsec.internal.pem.PemException;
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
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * One bounded, application-supplied SAML IdP metadata descriptor. No network fetch occurs and
 * parsing does not approve the entity as an application connection.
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
    private final @Nullable URI redirectSso;
    private final @Nullable URI postSso;
    private final @Nullable URI redirectSlo;
    private final @Nullable URI postSlo;
    private final @Nullable URI redirectSloResponse;
    private final @Nullable URI postSloResponse;
    private final @NonNull List<@NonNull X509Certificate> signingCertificates;
    private final boolean wantAuthnRequestsSigned;
    private final @Nullable Instant validUntil;
    private final @NonNull List<@NonNull CacheDuration> cacheDurations;
    private final @NonNull List<@NonNull String> authorizedScopes;

    private SamlIdentityProviderMetadata(@NonNull String entityId, @Nullable URI redirectSso,
            @Nullable URI postSso, @Nullable URI redirectSlo, @Nullable URI postSlo,
            @Nullable URI redirectSloResponse, @Nullable URI postSloResponse,
            @NonNull List<@NonNull X509Certificate> signingCertificates,
            boolean wantAuthnRequestsSigned, @Nullable Instant validUntil,
            @NonNull List<@NonNull CacheDuration> cacheDurations, @NonNull List<@NonNull String> authorizedScopes) {
        this.entityId = entityId;
        this.redirectSso = redirectSso;
        this.postSso = postSso;
        this.redirectSlo = redirectSlo;
        this.postSlo = postSlo;
        this.redirectSloResponse = redirectSloResponse;
        this.postSloResponse = postSloResponse;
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
     * @return parsed metadata or a fixed failure
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml) {
        return fromXmlResult(xml, null, Clock.systemUTC());
    }

    /**
     * Selects one entity from a single or aggregate descriptor using the system UTC clock.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID to select
     * @return parsed metadata or a fixed failure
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
     * @return parsed metadata or a fixed failure
     * @since 1.0.0
     */
    public static @NonNull SamlIdentityProviderMetadataResult fromXmlResult(byte @NonNull [] xml,
            @Nullable String expectedEntityId, @NonNull Clock clock) {
        return parse(xml, expectedEntityId, clock, null, false);
    }

    /**
     * Parses metadata only when a pinned trusted key verifies a signature covering the selected
     * entity or its containing aggregate. Embedded KeyInfo is never a trust anchor.
     * A missing {@code validUntil} is accepted for application-managed freshness; a signature
     * alone is not evidence of recency. Use {@link #fromXmlRequiringValidUntilResult(byte[], String,
     * Clock, List)} when a signed deadline is required. Any present covered deadline must still
     * be in the future when parsing completes. This snapshot does not expire an installed connection.
     *
     * @param xml application-supplied metadata bytes
     * @param expectedEntityId exact entity ID for aggregate selection, or null for a single descriptor
     * @param clock validation clock
     * @param trustedMetadataKeys one to four application-pinned verification keys
     * @return parsed metadata or a fixed failure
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
     * selected entity, its IdP role, or a verified containing aggregate. The earliest covered
     * deadline wins. An unsigned parent's deadline cannot satisfy this policy.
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
        SecureXmlParser.Result parsed = SecureXmlParser.parseMetadata(xml);
        if (parsed instanceof SecureXmlParser.Result.Rejected)
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        if (parsed instanceof SecureXmlParser.Result.Unavailable)
            return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException exception) { return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE; }
        Element root = ((SecureXmlParser.Result.Accepted) parsed).getDocument().getDocumentElement();
        if (root == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        Element entity = root;
        Instant aggregateLimit = null;
        boolean aggregate = is(root, MD, "EntitiesDescriptor");
        if (aggregate) {
            if (expectedEntityId == null || expectedEntityId.isEmpty())
                return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
            entity = null;
            boolean aggregateSignature = false;
            boolean sawEntity = false;
            for (Node child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
                if (!(child instanceof Element candidate)) continue;
                if (is(candidate, DS, "Signature")) {
                    if (aggregateSignature || sawEntity)
                        return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    aggregateSignature = true;
                    continue;
                }
                if (!is(candidate, MD, "EntityDescriptor"))
                    return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                sawEntity = true;
                if (expectedEntityId.equals(candidate.getAttributeNS(null, "entityID"))) {
                    if (entity != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    entity = candidate;
                }
            }
        }
        if (entity == null || !is(entity, MD, "EntityDescriptor"))
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        String entityId = entity.getAttributeNS(null, "entityID");
        if (entityId.isEmpty() || entityId.length() > 2048
                || (expectedEntityId != null && !expectedEntityId.equals(entityId)))
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        boolean aggregateCovered = trustedMetadataKeys == null;
        if (trustedMetadataKeys != null) {
            Element signed = !root.isSameNode(entity) && directSignature(root) ? root : entity;
            EnvelopedSignatureVerifier.Result proof = EnvelopedSignatureVerifier.verifyMetadata(
                    (SecureXmlParser.Result.Accepted) parsed, signed, trustedMetadataKeys);
            if (proof instanceof EnvelopedSignatureVerifier.Unavailable)
                return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
            if (!(proof instanceof EnvelopedSignatureVerifier.Verified))
                return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
            aggregateCovered = signed.isSameNode(root);
        }
        if (aggregate && aggregateCovered) {
            // An entity signature does not authenticate validity on its enclosing aggregate.
            aggregateLimit = validity(root, now);
            if (root.hasAttributeNS(null, "validUntil") && aggregateLimit == null)
                return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        }
        Instant entityLimit = validity(entity, now);
        if (entity.hasAttributeNS(null, "validUntil") && entityLimit == null)
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        Instant validUntil = entityLimit == null ? aggregateLimit
                : aggregateLimit == null || entityLimit.isBefore(aggregateLimit) ? entityLimit : aggregateLimit;
        Element descriptor = null;
        for (Node child = entity.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element candidate)) continue;
            if (is(candidate, MD, "IDPSSODescriptor") && List.of(
                    candidate.getAttributeNS(null, "protocolSupportEnumeration").trim().split("\\s+", -1))
                    .contains("urn:oasis:names:tc:SAML:2.0:protocol")) {
                if (descriptor != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                descriptor = candidate;
            }
        }
        if (descriptor == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        Instant roleLimit = validity(descriptor, now);
        if (descriptor.hasAttributeNS(null, "validUntil") && roleLimit == null)
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        if (roleLimit != null && (validUntil == null || roleLimit.isBefore(validUntil)))
            validUntil = roleLimit;
        List<CacheDuration> cacheDurations = new ArrayList<>(3);
        for (Element level : aggregate && aggregateCovered ? List.of(root, entity, descriptor) : List.of(entity, descriptor)) {
            if (level.hasAttributeNS(null, "cacheDuration")) {
                CacheDuration duration = CacheDuration.parse(level.getAttributeNS(null, "cacheDuration"));
                if (duration == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                cacheDurations.add(duration);
            }
        }
        URI redirect = null;
        URI post = null;
        URI logout = null;
        URI postLogout = null;
        URI logoutResponse = null;
        URI postLogoutResponse = null;
        List<X509Certificate> certificates = new ArrayList<>();
        List<String> scopes = new ArrayList<>();
        for (Node child = descriptor.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) continue;
            if (is(element, MD, "SingleSignOnService")) {
                String binding = element.getAttributeNS(null, "Binding");
                if (!REDIRECT.equals(binding) && !POST.equals(binding)) continue;
                URI location = endpoint(element.getAttributeNS(null, "Location"));
                if (location == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                if (REDIRECT.equals(binding)) {
                    if (redirect != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    redirect = location;
                } else if (POST.equals(binding)) {
                    if (post != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    post = location;
                }
            } else if (is(element, MD, "SingleLogoutService")) {
                String binding = element.getAttributeNS(null, "Binding");
                if (!REDIRECT.equals(binding) && !POST.equals(binding)) continue;
                URI location = endpoint(element.getAttributeNS(null, "Location"));
                if (location == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                URI responseLocation = element.hasAttributeNS(null, "ResponseLocation")
                        ? endpoint(element.getAttributeNS(null, "ResponseLocation")) : null;
                if (element.hasAttributeNS(null, "ResponseLocation") && responseLocation == null)
                    return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                if (REDIRECT.equals(binding)) {
                    if (logout != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    logout = location;
                    logoutResponse = responseLocation;
                } else {
                    if (postLogout != null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    postLogout = location;
                    postLogoutResponse = responseLocation;
                }
            } else if (is(element, MD, "KeyDescriptor")) {
                String use = element.getAttributeNS(null, "use");
                if (!use.isEmpty() && !"signing".equals(use) && !"encryption".equals(use))
                    return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                if (!"encryption".equals(use)) {
                    X509Certificate certificate = certificate(element);
                    if (certificate == null || certificates.size() >= 8)
                        return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    certificates.add(certificate);
                }
            } else if (is(element, MD, "Extensions")) {
                for (Node extension = element.getFirstChild(); extension != null;
                        extension = extension.getNextSibling()) {
                    if (!(extension instanceof Element scope) || !is(scope, SHIBMD, "Scope")) continue;
                    Boolean regexp = booleanAttribute(scope, "regexp");
                    if (regexp == null) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    if (regexp) continue;
                    String literal = textOnly(scope);
                    if (literal == null || literal.isEmpty() || literal.length() > 255
                            || literal.contains("@") || literal.contains("*") || literal.contains(" ")
                            || scopes.size() >= 32) return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
                    scopes.add(literal);
                }
            }
        }
        if ((redirect == null && post == null) || certificates.isEmpty())
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        Boolean wants = booleanAttribute(descriptor, "WantAuthnRequestsSigned");
        if (wants == null)
            return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        if (trustedMetadataKeys != null) {
            Instant completed;
            try { completed = clock.instant(); }
            catch (RuntimeException exception) { return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE; }
            if (completed.isBefore(now)) return SamlIdentityProviderMetadataResult.Unavailable.INSTANCE;
            if (!freshnessAllows(validUntil, completed, requireValidUntil))
                return SamlIdentityProviderMetadataResult.Rejected.INSTANCE;
        }
        return new SamlIdentityProviderMetadataResult.Parsed(new SamlIdentityProviderMetadata(entityId,
                redirect, post, logout, postLogout, logoutResponse, postLogoutResponse,
                certificates, wants, validUntil, cacheDurations, scopes));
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

    private static boolean freshnessAllows(@Nullable Instant validUntil, @NonNull Instant now,
            boolean requireValidUntil) {
        return validUntil == null ? !requireValidUntil : now.isBefore(validUntil);
    }

    private static @Nullable Instant validity(@NonNull Element element, @NonNull Instant now) {
        if (!element.hasAttributeNS(null, "validUntil")) return null;
        Instant until = SamlDateTime.parse(element.getAttributeNS(null, "validUntil"));
        return until != null && now.isBefore(until) ? until : null;
    }

    private static boolean directSignature(@NonNull Element element) {
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling())
            if (child instanceof Element candidate && is(candidate, DS, "Signature")) return true;
        return false;
    }

    private static @Nullable URI endpoint(@NonNull String text) {
        try {
            URI value = URI.create(text);
            return isHttpsEndpoint(value) ? value : null;
        } catch (IllegalArgumentException exception) { return null; }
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
     * Returns the Redirect SSO endpoint when advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleSignOnService() {
        return Optional.ofNullable(redirectSso);
    }
    /**
     * Returns the POST SSO endpoint when advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleSignOnService() { return Optional.ofNullable(postSso); }
    /**
     * Returns the HTTP-Redirect SLO endpoint when advertised.
     *
     * @return optional endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleLogoutService() {
        return Optional.ofNullable(redirectSlo);
    }
    /** Returns the HTTP-POST logout endpoint, if advertised.
     * @return POST logout endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleLogoutService() {
        return Optional.ofNullable(postSlo);
    }
    /** Returns a distinct HTTP-Redirect SLO ResponseLocation, if advertised.
     * @return response endpoint, or empty to use the request endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getRedirectSingleLogoutResponseService() {
        return Optional.ofNullable(redirectSloResponse);
    }
    /** Returns a distinct HTTP-POST SLO ResponseLocation, if advertised.
     * @return response endpoint, or empty to use the request endpoint
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getPostSingleLogoutResponseService() {
        return Optional.ofNullable(postSloResponse);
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
     * Returns the earliest applicable metadata expiry when present. Pinned-signature parsing
     * includes only deadlines covered by that proof; raw parsing does not establish trust.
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
     * Returns literal identifier scopes advertised by this metadata. The application still
     * approves the scopes before building a connection.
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
