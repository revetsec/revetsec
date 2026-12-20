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

import com.revetsec.saml.SamlIdentityProviderMetadata.Endpoint;
import com.revetsec.saml.SamlIdentityProviderMetadata.EndpointProblem;
import com.revetsec.saml.SamlIdentityProviderMetadataResult.Reason;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Parts of an IdP document that an SP can do without, and the fixed reason for every refusal. */
final class SamlMetadataImportTests {
    private static final @NonNull String ENTITY = SamlMetadataFreshnessTests.ENTITY;
    private static final @NonNull String REDIRECT = "HTTP-Redirect";
    private static final @NonNull String POST = "HTTP-POST";
    private static final @NonNull URI SSO = URI.create("https://idp.example.test/sso");
    private static final @NonNull String LOGOUT = "https://idp.example.test/logout";

    @Test void theFirstUsableEndpointInDocumentOrderWins() throws Exception {
        for (String binding : List.of(REDIRECT, POST)) {
            var metadata = parsed(endpoint("SingleLogoutService", binding, LOGOUT + "/1")
                    + endpoint("SingleLogoutService", binding, LOGOUT + "/2")
                    + endpoint("SingleSignOnService", binding, SSO + "/1")
                    + endpoint("SingleSignOnService", binding, SSO + "/2"));
            boolean post = binding.equals(POST);
            assertEquals(Optional.of(URI.create(SSO + "/1")), post
                    ? metadata.getPostSingleSignOnService() : metadata.getRedirectSingleSignOnService());
            assertEquals(Optional.of(URI.create(LOGOUT + "/1")), post
                    ? metadata.getPostSingleLogoutService() : metadata.getRedirectSingleLogoutService());
            assertEquals(Map.of(), metadata.getDroppedEndpoints());
        }
    }

    /** The schema defines these attributes for other endpoint types only, so they cannot change the choice. */
    @Test void indexAndDefaultAttributesDoNotReorderEndpoints() throws Exception {
        String second = endpoint("SingleSignOnService", REDIRECT, SSO + "/2")
                .replace(" Location=", " index='0' isDefault='true' Location=");
        assertEquals(Optional.of(URI.create(SSO + "/1")),
                parsed(endpoint("SingleSignOnService", REDIRECT, SSO + "/1") + second).getRedirectSingleSignOnService());
    }

    @TestFactory @NonNull Stream<@NonNull DynamicTest> anUnusableLogoutEndpointIsDroppedAndReported() {
        Map<String, EndpointProblem> addresses = new LinkedHashMap<>();
        addresses.put("http://idp.example.test/logout", EndpointProblem.NOT_HTTPS);
        addresses.put("HTTP://idp.example.test/logout", EndpointProblem.NOT_HTTPS);
        addresses.put("javascript:void(0)", EndpointProblem.NOT_HTTPS);
        addresses.put("", EndpointProblem.INVALID_LOCATION);
        addresses.put("/logout", EndpointProblem.INVALID_LOCATION);
        addresses.put("https:///logout", EndpointProblem.INVALID_LOCATION);
        addresses.put("https://user@idp.example.test/logout", EndpointProblem.INVALID_LOCATION);
        addresses.put(LOGOUT + "#fragment", EndpointProblem.INVALID_LOCATION);
        addresses.put(LOGOUT + "%ZZ", EndpointProblem.INVALID_LOCATION);
        addresses.put("https://idp.example.test:0/logout", EndpointProblem.INVALID_LOCATION);
        addresses.put("https://idp.example.test:65536/logout", EndpointProblem.INVALID_LOCATION);
        addresses.put(LOGOUT + "?RelayState=x", EndpointProblem.INVALID_QUERY);
        addresses.put(LOGOUT + "?%52elayState=x", EndpointProblem.INVALID_QUERY);
        addresses.put(LOGOUT + "?SAMLRequest=x", EndpointProblem.INVALID_QUERY);
        return addresses.entrySet().stream().flatMap(address -> Stream.of(REDIRECT, POST).flatMap(binding ->
                Stream.of(false, true).map(response -> DynamicTest.dynamicTest(
                        binding + (response ? " ResponseLocation " : " Location ") + address.getKey(), () -> {
            String unusable = response
                    ? endpoint("SingleLogoutService", binding, LOGOUT).replace("/>", " ResponseLocation='" + address.getKey() + "'/>")
                    : endpoint("SingleLogoutService", binding, address.getKey());
            Endpoint kind = binding.equals(POST) ? Endpoint.POST_SINGLE_LOGOUT : Endpoint.REDIRECT_SINGLE_LOGOUT;
            var metadata = parsed(unusable + endpoint("SingleSignOnService", REDIRECT, SSO.toString()));
            assertEquals(Map.of(kind, address.getValue()), metadata.getDroppedEndpoints());
            assertEquals(Optional.of(SSO), metadata.getRedirectSingleSignOnService());
            assertNoLogout(metadata);

            // A usable entry for the same binding is taken, and the problem with the first entry stays visible.
            var recovered = parsed(unusable + endpoint("SingleLogoutService", binding, LOGOUT + "/2")
                    + endpoint("SingleSignOnService", REDIRECT, SSO.toString()));
            assertEquals(Map.of(kind, address.getValue()), recovered.getDroppedEndpoints());
            assertEquals(Optional.of(URI.create(LOGOUT + "/2")), binding.equals(POST)
                    ? recovered.getPostSingleLogoutService() : recovered.getRedirectSingleLogoutService());
            assertTrue(recovered.getPostSingleLogoutResponseService().isEmpty());
            assertTrue(recovered.getRedirectSingleLogoutResponseService().isEmpty());
        }))));
    }

    @Test void anUnusableSsoEndpointNeedsAUsableReplacement() throws Exception {
        for (String unusable : List.of("http://idp.example.test/sso", "https:///sso", SSO + "?SAMLRequest=x")) {
            String bad = endpoint("SingleSignOnService", REDIRECT, unusable);
            assertEquals(Reason.SINGLE_SIGN_ON_ENDPOINT, rejected(entity(bad)), unusable);
            assertEquals(Reason.SINGLE_SIGN_ON_ENDPOINT, rejected(entity(bad
                    + endpoint("SingleSignOnService", POST, unusable))), unusable);
            var other = parsed(bad + endpoint("SingleSignOnService", POST, SSO.toString()));
            assertTrue(other.getRedirectSingleSignOnService().isEmpty());
            assertEquals(Optional.of(SSO), other.getPostSingleSignOnService());
            assertEquals(java.util.Set.of(Endpoint.REDIRECT_SINGLE_SIGN_ON), other.getDroppedEndpoints().keySet());
        }
    }

    @Test void droppedEndpointsAreImmutable() throws Exception {
        var dropped = parsed(endpoint("SingleLogoutService", POST, "http://idp.example.test/logout")
                + endpoint("SingleSignOnService", REDIRECT, SSO.toString())).getDroppedEndpoints();
        assertThrows(UnsupportedOperationException.class, dropped::clear);
    }

    @Test void aRefreshThatDropsLogoutInstallsWithoutIt() throws Exception {
        var manager = SamlIdentityProviderRollover.fromConnection("tenant-one", ENTITY, Duration.ofHours(1),
                SamlMetadataFreshnessTests.FIXED);
        var metadata = parsed(endpoint("SingleLogoutService", REDIRECT, "http://idp.example.test/logout")
                + endpoint("SingleSignOnService", REDIRECT, SSO.toString()));
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED,
                manager.replaceApprovedMetadata(metadata, SamlMetadataFreshnessTests.NOW));
        var connection = manager.getCurrent().orElseThrow();
        assertEquals(null, connection.redirectSingleLogoutService());
        assertEquals(Map.of(Endpoint.REDIRECT_SINGLE_LOGOUT, EndpointProblem.NOT_HTTPS), metadata.getDroppedEndpoints());
    }

    @Test void scopesAreCountedAcrossLiteralEntriesOnly() throws Exception {
        assertEquals(2048, parsed(scopes(0, 2048) + "<shibmd:Scope regexp='true'>.*</shibmd:Scope>", true)
                .getAuthorizedIdentifierScopes().size());
        assertEquals(Reason.LIMIT_EXCEEDED, rejected(withScopes(scopes(0, 2049))));
        for (String invalid : List.of("", " ", "bad@scope", "*.example.test", "two scopes", "x".repeat(256)))
            assertEquals(Reason.IDENTIFIER_SCOPE, rejected(withScopes(scopes(0, 2)
                    + "<shibmd:Scope regexp='false'>" + invalid + "</shibmd:Scope>")), invalid);
    }

    @Test void everyRefusalNamesAFixedReasonAndNothingFromTheDocument() throws Exception {
        String sso = endpoint("SingleSignOnService", REDIRECT, SSO.toString());
        String valid = entity(sso);
        String certificate = SamlMetadataFreshnessTests.certificate();
        Map<Reason, List<String>> refused = new LinkedHashMap<>();
        refused.put(Reason.MALFORMED, List.of("", "not xml", "<x/>", valid.replace("</md:EntityDescriptor>", ""),
                "<!DOCTYPE x>" + valid, valid.replace(" entityID='" + ENTITY + "'", ""),
                valid.replace("entityID=", "validUntil='tomorrow' entityID="),
                valid.replace("entityID=", "cacheDuration='-P1D' entityID="),
                valid.replace("use='signing'", "use='other'"),
                valid.replace("<md:IDPSSODescriptor ", "<md:IDPSSODescriptor WantAuthnRequestsSigned='maybe' ")));
        refused.put(Reason.LIMIT_EXCEEDED, List.of(valid + " ".repeat(1024 * 1024),
                valid.replace(ENTITY, "x".repeat(2049))));
        refused.put(Reason.EXPIRED, List.of(valid.replace("entityID=", "validUntil='" + SamlMetadataFreshnessTests.NOW
                + "' entityID="), valid.replace("<md:IDPSSODescriptor ", "<md:IDPSSODescriptor validUntil='2020-01-01T00:00:00Z' ")));
        refused.put(Reason.IDENTITY_PROVIDER_ROLE, List.of(valid.replace("SAML:2.0:protocol", "SAML:1.1:protocol"),
                "<md:EntityDescriptor xmlns:md='" + SamlMetadataFreshnessTests.MD + "' entityID='" + ENTITY + "'/>"));
        refused.put(Reason.SIGNING_CERTIFICATE, List.of(valid.replace(certificate, "%%%"), valid.replace(certificate, ""),
                valid.replace("use='signing'", "use='encryption'")));
        refused.put(Reason.SINGLE_SIGN_ON_ENDPOINT, List.of(entity(""), valid.replace("HTTP-Redirect", "HTTP-Artifact"),
                valid.replace("https://idp.example.test/sso", "http://idp.example.test/sso")));
        for (var entry : refused.entrySet())
            for (String xml : entry.getValue()) {
                var result = assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class, parse(xml, null));
                assertEquals(entry.getKey(), result.getReason());
                assertEquals("SamlIdentityProviderMetadataResult.Rejected{" + entry.getKey() + "}", result.toString());
            }
        assertEquals(Reason.ENTITY_NOT_FOUND, assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class,
                parse(valid, "https://other.example.test/")).getReason());
        assertEquals(Reason.SIGNATURE_REFUSED, assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class,
                SamlIdentityProviderMetadata.fromXmlResult(valid.getBytes(StandardCharsets.UTF_8), ENTITY,
                        SamlMetadataFreshnessTests.FIXED, SamlMetadataFreshnessTests.keys())).getReason());
        assertEquals(Reason.VALID_UNTIL_MISSING, assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class,
                SamlIdentityProviderMetadata.fromXmlRequiringValidUntilResult(
                        SamlMetadataFreshnessTests.fixture(0, null, null, null), ENTITY,
                        SamlMetadataFreshnessTests.FIXED, SamlMetadataFreshnessTests.keys())).getReason());
    }

    @Test void connectionMessagesNameTheEndpointThatIsWrong() throws Exception {
        var metadata = parsed(endpoint("SingleSignOnService", REDIRECT, SSO.toString()));
        URI colliding = URI.create(LOGOUT + "?RelayState=x");
        Map<String, SamlIdentityProvider.Builder> builders = new LinkedHashMap<>();
        builders.put("An IdP HTTPS SSO endpoint is required", builder(metadata).redirectSingleSignOnService(null));
        builders.put("Invalid IdP SSO endpoint", builder(metadata).postSingleSignOnService(colliding));
        builders.put("Invalid IdP logout endpoint", builder(metadata).redirectSingleLogoutService(colliding));
        builders.put("Invalid IdP logout response endpoint", builder(metadata).postSingleLogoutService(URI.create(LOGOUT))
                .postSingleLogoutResponseService(colliding));
        for (var entry : builders.entrySet())
            assertEquals(entry.getKey(), assertThrows(IllegalStateException.class, entry.getValue()::build).getMessage());
    }

    private static SamlIdentityProvider.@NonNull Builder builder(@NonNull SamlIdentityProviderMetadata metadata) {
        return SamlIdentityProvider.withMetadata(metadata).connectionId("tenant-one");
    }

    private static void assertNoLogout(@NonNull SamlIdentityProviderMetadata metadata) {
        assertTrue(metadata.getRedirectSingleLogoutService().isEmpty());
        assertTrue(metadata.getPostSingleLogoutService().isEmpty());
        assertTrue(metadata.getRedirectSingleLogoutResponseService().isEmpty());
        assertTrue(metadata.getPostSingleLogoutResponseService().isEmpty());
        var connection = builder(metadata).build();
        assertEquals(null, connection.redirectSingleLogoutService());
        assertEquals(null, connection.postSingleLogoutService());
    }

    private static @NonNull SamlIdentityProviderMetadata parsed(@NonNull String endpoints) throws Exception {
        return parsed(endpoints, false);
    }

    private static @NonNull SamlIdentityProviderMetadata parsed(@NonNull String content, boolean scopes) throws Exception {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class,
                parse(scopes ? withScopes(content) : entity(content), null)).getMetadata();
    }

    private static @NonNull Reason rejected(@NonNull String xml) {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class, parse(xml, null)).getReason();
    }

    private static @NonNull SamlIdentityProviderMetadataResult parse(@NonNull String xml, @Nullable String entityId) {
        return SamlIdentityProviderMetadata.fromXmlResult(xml.getBytes(StandardCharsets.UTF_8), entityId,
                SamlMetadataFreshnessTests.FIXED);
    }

    private static @NonNull String scopes(int from, int to) {
        return IntStream.range(from, to).mapToObj(index -> "<shibmd:Scope regexp='false'>s" + index + ".example.test</shibmd:Scope>")
                .collect(Collectors.joining());
    }

    private static @NonNull String withScopes(@NonNull String scopes) throws Exception {
        return entity(endpoint("SingleSignOnService", REDIRECT, SSO.toString())).replace("<md:KeyDescriptor",
                "<md:Extensions xmlns:shibmd='urn:mace:shibboleth:metadata:1.0'>" + scopes + "</md:Extensions><md:KeyDescriptor");
    }

    private static @NonNull String endpoint(@NonNull String element, @NonNull String binding, @NonNull String location) {
        return "<md:" + element + " Binding='urn:oasis:names:tc:SAML:2.0:bindings:" + binding + "' Location='" + location + "'/>";
    }

    private static @NonNull String entity(@NonNull String endpoints) throws Exception {
        return "<md:EntityDescriptor xmlns:md='" + SamlMetadataFreshnessTests.MD + "' xmlns:ds='http://www.w3.org/2000/09/xmldsig#' "
                + "entityID='" + ENTITY + "'><md:IDPSSODescriptor protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol'>"
                + "<md:KeyDescriptor use='signing'><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
                + SamlMetadataFreshnessTests.certificate() + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                + endpoints + "</md:IDPSSODescriptor></md:EntityDescriptor>";
    }
}
