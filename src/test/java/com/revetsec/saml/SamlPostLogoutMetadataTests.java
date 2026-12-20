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
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

final class SamlPostLogoutMetadataTests {
    private static final @NonNull String MD = "urn:oasis:names:tc:SAML:2.0:metadata";
    private static final @NonNull String REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    private static final @NonNull String POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    private static final @NonNull Clock CLOCK = Clock.fixed(Instant.parse("2026-10-09T00:01:00Z"), ZoneOffset.UTC);

    @Test void metadataPublishesOnlyConfiguredLogoutBindingsAtTheirExactLocations() throws Exception {
        SamlCredential credential = SamlCredential.fromPem(resource("sp-signing-rsa-2048-key.pem"),
                resource("sp-signing-rsa-2048-cert.pem"));
        for (boolean includeRedirect : List.of(false, true)) {
            SamlServiceProvider.Builder builder = SamlServiceProvider.withEntityId("https://sp.example.test/saml")
                    .assertionConsumerServiceUrl(URI.create("https://sp.example.test/acs"))
                    .postSingleLogoutServiceUrl(URI.create("https://sp.example.test/post-logout"))
                    .signingCredential(credential).replayCache(InMemorySamlReplayCache.fromLimit(CLOCK, 8)).clock(CLOCK);
            if (includeRedirect) builder = builder.singleLogoutServiceUrl(URI.create("https://sp.example.test/redirect-logout"));
            SamlServiceProvider sp = builder.build();
            String xml = assertInstanceOf(SamlServiceProviderMetadataResult.Generated.class,
                    SamlServiceProviderMetadata.fromServiceProviderResult(sp)).getXml();
            var services = assertInstanceOf(SecureXmlParser.Result.Accepted.class,
                    SecureXmlParser.parseMetadata(xml.getBytes(StandardCharsets.UTF_8)))
                    .getDocument().getElementsByTagNameNS(MD, "SingleLogoutService");
            assertEquals(includeRedirect ? 2 : 1, services.getLength());
            boolean foundPost = false;
            boolean foundRedirect = false;
            for (int i = 0; i < services.getLength(); i++) {
                Element service = assertInstanceOf(Element.class, services.item(i));
                if (POST.equals(service.getAttribute("Binding"))) {
                    assertEquals("https://sp.example.test/post-logout", service.getAttribute("Location"));
                    foundPost = true;
                } else {
                    assertEquals(REDIRECT, service.getAttribute("Binding"));
                    assertEquals("https://sp.example.test/redirect-logout", service.getAttribute("Location"));
                    foundRedirect = true;
                }
            }
            assertTrue(foundPost);
            assertEquals(includeRedirect, foundRedirect);
        }
    }

    @Test void parsedPostLogoutEndpointSurvivesMetadataConnectionConstruction() throws Exception {
        String post = "<md:SingleLogoutService Binding='" + POST + "' Location='https://idp.example.test/post-logout'"
                + " ResponseLocation='https://idp.example.test/post-response'/>";
        String redirect = "<md:SingleLogoutService Binding='" + REDIRECT + "' Location='https://idp.example.test/redirect-logout'"
                + " ResponseLocation='https://idp.example.test/redirect-response'/>";
        SamlIdentityProviderMetadata metadata = assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class,
                SamlIdentityProviderMetadata.fromXmlResult(metadata(post + redirect).getBytes(StandardCharsets.UTF_8),
                        null, CLOCK)).getMetadata();
        assertEquals(URI.create("https://idp.example.test/post-logout"), metadata.getPostSingleLogoutService().orElseThrow());
        assertEquals(URI.create("https://idp.example.test/redirect-logout"), metadata.getRedirectSingleLogoutService().orElseThrow());
        assertEquals(URI.create("https://idp.example.test/post-response"), metadata.getPostSingleLogoutResponseService().orElseThrow());
        assertEquals(URI.create("https://idp.example.test/redirect-response"), metadata.getRedirectSingleLogoutResponseService().orElseThrow());
        SamlIdentityProvider idp = SamlIdentityProvider.withMetadata(metadata).connectionId("tenant-one").build();
        assertEquals(URI.create("https://idp.example.test/post-logout"), idp.postSingleLogoutService());
        assertEquals(URI.create("https://idp.example.test/redirect-logout"), idp.redirectSingleLogoutService());
        assertEquals(URI.create("https://idp.example.test/post-response"), idp.postSingleLogoutResponseService());
        assertEquals(URI.create("https://idp.example.test/redirect-response"), idp.redirectSingleLogoutResponseService());
        SamlCredential credential = SamlCredential.fromPem(resource("sp-signing-rsa-2048-key.pem"),
                resource("sp-signing-rsa-2048-cert.pem"));
        SamlServiceProvider sp = SamlServiceProvider.withEntityId("https://sp.example.test/saml")
                .assertionConsumerServiceUrl(URI.create("https://sp.example.test/acs"))
                .singleLogoutServiceUrl(URI.create("https://sp.example.test/redirect-logout"))
                .postSingleLogoutServiceUrl(URI.create("https://sp.example.test/post-logout"))
                .signingCredential(credential)
                .replayCache(InMemorySamlReplayCache.fromLimit(CLOCK, 8)).clock(CLOCK).build();
        SamlLogoutRequest accepted = new SamlLogoutRequest("tenant-one", "https://sp.example.test/saml",
                "https://idp.example.test/saml", "_idp-request", "relay",
                new SamlNameId("alice", null, null, null), List.of());
        URI response = assertInstanceOf(SamlLogoutResponseRedirectResult.Prepared.class,
                sp.respondToLogoutRequestResult(accepted, idp, SamlLogoutStatus.SUCCESS)).getRedirectUri();
        assertEquals("https://idp.example.test/redirect-response", response.getScheme() + "://"
                + response.getAuthority() + response.getPath());
        assertEquals(URI.create("https://idp.example.test/post-response"),
                assertInstanceOf(SamlLogoutResponsePostResult.Prepared.class,
                        sp.respondToPostLogoutRequestResult(accepted, idp, SamlLogoutStatus.SUCCESS))
                        .getPostForm().getAction());
        for (String unusable : List.of(
                post.replace("https://", "http://"),
                post.replace("https://idp.example.test/post-logout", "https://idp.example.test/post-logout#fragment"),
                post.replace("https://idp.example.test/post-response", "http://idp.example.test/post-response"))) {
            SamlIdentityProviderMetadata redirectOnly = assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class,
                    SamlIdentityProviderMetadata.fromXmlResult(metadata(unusable + redirect).getBytes(StandardCharsets.UTF_8),
                            null, CLOCK)).getMetadata();
            assertEquals(Set.of(SamlIdentityProviderMetadata.Endpoint.POST_SINGLE_LOGOUT),
                    redirectOnly.getDroppedEndpoints().keySet());
            SamlIdentityProvider connection = SamlIdentityProvider.withMetadata(redirectOnly)
                    .connectionId("tenant-one").build();
            assertNull(connection.postSingleLogoutService());
            assertNull(connection.postSingleLogoutResponseService());
            assertEquals(URI.create("https://idp.example.test/redirect-logout"), connection.redirectSingleLogoutService());
            assertInstanceOf(SamlLogoutResponsePostResult.Rejected.class,
                    sp.respondToPostLogoutRequestResult(accepted, connection, SamlLogoutStatus.SUCCESS));
        }
    }

    private static @NonNull String metadata(@NonNull String logoutServices) throws Exception {
        String certificate = resource("idp-signing-rsa-2048-cert.pem")
                .replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "")
                .replaceAll("[ \\t\\r\\n]", "");
        return "<md:EntityDescriptor xmlns:md='" + MD + "' xmlns:ds='http://www.w3.org/2000/09/xmldsig#' "
                + "entityID='https://idp.example.test/saml'><md:IDPSSODescriptor "
                + "protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol'>"
                + "<md:KeyDescriptor use='signing'><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
                + certificate + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                + logoutServices + "<md:SingleSignOnService Binding='" + REDIRECT
                + "' Location='https://idp.example.test/sso'/></md:IDPSSODescriptor></md:EntityDescriptor>";
    }

    private static @NonNull String resource(@NonNull String name) throws Exception {
        try (var stream = SamlPostLogoutMetadataTests.class.getResourceAsStream("/fixtures/keys/" + name)) {
            return new String(Objects.requireNonNull(stream).readAllBytes(), StandardCharsets.US_ASCII);
        }
    }
}
