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

import com.revetsec.StateSealer;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import java.util.zip.Deflater;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The claimed issuer selects a configured connection; it never replaces a check that validation makes. */
final class SamlUntrustedIssuerTests {
    private static final @NonNull String IDP = "https://idp.example.test/saml";
    private static final @NonNull String SP = "https://sp.example.test/saml";
    private static final @NonNull URI ACS = URI.create("https://sp.example.test/acs");
    private static final @NonNull URI LOGOUT = URI.create("https://sp.example.test/logout");
    private static final @NonNull String NAMESPACES = " xmlns:p='urn:oasis:names:tc:SAML:2.0:protocol'"
            + " xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion'";
    private static final @NonNull String ISSUER = "<a:Issuer>" + IDP + "</a:Issuer>";
    private static final @NonNull Clock CLOCK = Clock.fixed(Instant.parse("2026-10-09T00:01:00Z"), ZoneOffset.UTC);

    @Test void everyMessageKindAndBindingReportsItsRootIssuer() {
        assertEquals(Optional.of(IDP), login(SamlResponseSemanticsTests.BASE).getUntrustedIssuer());
        for (String root : List.of("Response", "LogoutRequest", "LogoutResponse")) {
            String field = root.equals("LogoutRequest") ? "SAMLRequest" : "SAMLResponse";
            assertEquals(Optional.of(IDP), logout(field, message(root, ISSUER)).getUntrustedIssuer());
            assertEquals(Optional.of(IDP), redirect(field, message(root, ISSUER)).getUntrustedIssuer());
        }
    }

    @Test void theValueIsTheExactTextThatValidationCompares() {
        Map<String, String> issuers = new LinkedHashMap<>();
        issuers.put("<a:Issuer Format='urn:oasis:names:tc:SAML:2.0:nameid-format:entity'>" + IDP + "</a:Issuer>", IDP);
        issuers.put("<a:Issuer><![CDATA[" + IDP + "]]></a:Issuer>", IDP);
        issuers.put("<a:Issuer>urn:a&amp;b</a:Issuer>", "urn:a&b");
        // Nothing is trimmed, and a comment cannot shorten the value to another connection's entity ID.
        issuers.put("<a:Issuer> " + IDP + "\n</a:Issuer>", " " + IDP + "\n");
        issuers.put("<a:Issuer>" + IDP + "<!-- x -->.attacker.test</a:Issuer>", IDP + ".attacker.test");
        issuers.put("<a:Issuer>" + "i".repeat(2048) + "</a:Issuer>", "i".repeat(2048));
        issuers.forEach((xml, expected) -> {
            assertEquals(Optional.of(expected), login(message("Response", xml)).getUntrustedIssuer());
            assertEquals(Optional.of(expected),
                    redirect("SAMLResponse", message("Response", xml)).getUntrustedIssuer());
        });
    }

    @TestFactory @NonNull Stream<@NonNull DynamicTest> unusableIssuersAndRefusedXmlAreEmpty() {
        Map<String, String> messages = new LinkedHashMap<>();
        String assertion = "<a:Assertion ID='_a'>" + ISSUER + "</a:Assertion>";
        String encrypted = "<e:EncryptedData xmlns:e='http://www.w3.org/2001/04/xmlenc#'/>";
        messages.put("missing", message("Response", ""));
        messages.put("only in the assertion", message("Response", assertion));
        messages.put("only in an encrypted assertion",
                message("Response", "<a:EncryptedAssertion>" + encrypted + "</a:EncryptedAssertion>"));
        messages.put("only in extensions", message("Response", "<p:Extensions>" + ISSUER + "</p:Extensions>"));
        messages.put("repeated", message("Response", ISSUER + ISSUER));
        messages.put("repeated after other content", message("Response", ISSUER + assertion + "<a:Issuer/>"));
        messages.put("empty", message("Response", "<a:Issuer/>"));
        messages.put("encrypted text", message("Response", "<a:Issuer>" + encrypted + "</a:Issuer>"));
        messages.put("element beside text", message("Response", "<a:Issuer>" + IDP + "<a:x/></a:Issuer>"));
        messages.put("too long", message("Response", "<a:Issuer>" + "i".repeat(2049) + "</a:Issuer>"));
        messages.put("no namespace", message("Response", "<Issuer>" + IDP + "</Issuer>"));
        messages.put("protocol namespace", message("Response", "<p:Issuer>" + IDP + "</p:Issuer>"));
        messages.put("other root", message("AuthnRequest", ISSUER));
        messages.put("assertion root", "<a:Assertion" + NAMESPACES + ">" + ISSUER + "</a:Assertion>");
        messages.put("root in another namespace", "<a:Response" + NAMESPACES + ">" + ISSUER + "</a:Response>");
        messages.put("not XML", "SAMLResponse");
        messages.put("unclosed", "<p:Response" + NAMESPACES + ">" + ISSUER);
        messages.put("content after the root", message("Response", ISSUER) + message("Response", ISSUER));
        messages.put("DTD", "<!DOCTYPE p:Response [<!ENTITY i '" + IDP + "'>]>"
                + message("Response", "<a:Issuer>&i;</a:Issuer>"));
        messages.put("processing instruction", message("Response", ISSUER + "<?x y?>"));
        messages.put("repeated XML ID", message("Response", ISSUER + "<a:x ID='_a'/><a:x ID='_a'/>"));
        messages.put("too deep", message("Response", ISSUER + "<a:x>".repeat(64) + "</a:x>".repeat(64)));
        messages.put("too many elements", message("Response", ISSUER + "<a:x/>".repeat(9_999)));
        messages.put("too many attributes", message("Response", ISSUER + "<a:x" + attributes(65) + "/>"));
        return messages.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
            assertEquals(Optional.empty(), login(entry.getValue()).getUntrustedIssuer());
            assertEquals(Optional.empty(), logout("SAMLRequest", entry.getValue()).getUntrustedIssuer());
            assertEquals(Optional.empty(), redirect("SAMLResponse", entry.getValue()).getUntrustedIssuer());
        }));
    }

    @Test void theLargestAdmittedStructureStillReportsItsIssuer() {
        assertEquals(Optional.of(IDP), login(message("Response", ISSUER + "<a:x>".repeat(63) + "</a:x>".repeat(63)))
                .getUntrustedIssuer());
        assertEquals(Optional.of(IDP), login(message("Response", ISSUER + "<a:x/>".repeat(9_998)))
                .getUntrustedIssuer());
        assertEquals(Optional.of(IDP), login(message("Response", ISSUER + "<a:x" + attributes(64) + "/>"))
                .getUntrustedIssuer());
    }

    @Test void oversizedMessagesAreRefusedBeforeThereIsAnythingToParse() {
        String text = "<p:Status>" + "x".repeat(262_144) + "</p:Status>";
        assertEquals(SamlPostBindingParseResult.Reason.XML_SIZE,
                assertInstanceOf(SamlPostBindingParseResult.Rejected.class, SamlPostBindingMessage.fromFormBodyResult(
                        form("SAMLResponse", message("Response", ISSUER + text)), List.of(FORM), null)).getReason());
        assertSame(SamlRedirectBindingParseResult.Rejected.INSTANCE, SamlRedirectBindingMessage.fromRawQueryResult(
                query("SAMLResponse", message("Response", ISSUER + text))));
    }

    @Test void theResponseIssuerIsReadWithoutOpeningTheEncryptedAssertion() {
        SamlPostBindingMessage message = login(message("Response", ISSUER
                + "<a:EncryptedAssertion><e:EncryptedData xmlns:e='http://www.w3.org/2001/04/xmlenc#'/>"
                + "</a:EncryptedAssertion>"));
        assertEquals(Optional.of(IDP), message.getUntrustedIssuer());
        assertFalse(message.toString().contains("idp.example.test"));
        assertFalse(redirect("SAMLResponse", message("Response", ISSUER)).toString().contains("idp.example.test"));
    }

    /** One login URL, three customers: the claimed issuer finds the connection and that connection's keys decide. */
    @Test void aSharedLoginUrlSelectsOneConnectionAndValidationStillDecides() throws Exception {
        KeyPair one = rsa(), two = rsa();
        AtomicInteger marks = new AtomicInteger();
        SamlServiceProvider sp = SamlServiceProvider.withEntityId(SP).assertionConsumerServiceUrl(ACS).clock(CLOCK)
                .replayCache((key, expiry, remaining) -> {
                    marks.incrementAndGet();
                    return SamlReplayCache.MarkResult.MARKED;
                }).build();
        Map<String, SamlIdentityProvider> connections = Map.of(IDP, connection(IDP, "tenant-one", one),
                "https://idp.two.test/saml", connection("https://idp.two.test/saml", "tenant-two", two));

        String xml = unsolicited(IDP);
        SamlPostBindingMessage genuine = login(SamlResponseSemanticsTests.signedXml(xml, true, false, one.getPrivate()));
        SamlIdentityProvider selected = requireNonNull(connections.get(genuine.getUntrustedIssuer().orElseThrow()));
        assertEquals("tenant-one", assertInstanceOf(SamlAuthenticationResult.Succeeded.class,
                sp.completeUnsolicitedAuthenticationResult(genuine, selected)).getAuthentication()
                .getIdentityProviderConnectionId());
        assertEquals(1, marks.get());

        // Tenant two's own key cannot sign in to tenant one by naming tenant one's issuer.
        SamlPostBindingMessage forged = login(SamlResponseSemanticsTests.signedXml(xml, true, false, two.getPrivate()));
        selected = requireNonNull(connections.get(forged.getUntrustedIssuer().orElseThrow()));
        assertEquals("tenant-one", selected.getConnectionId());
        assertEquals(SamlAuthenticationResult.Reason.SIGNATURE,
                rejected(sp.completeUnsolicitedAuthenticationResult(forged, selected)));
        // Choosing the wrong connection by some other means is refused as well.
        assertEquals(SamlAuthenticationResult.Reason.SIGNATURE, rejected(sp.completeUnsolicitedAuthenticationResult(
                genuine, requireNonNull(connections.get("https://idp.two.test/saml")))));
        assertEquals(1, marks.get());
    }

    /** The issuer finds the right connection first; trying connections in turn would spend the stored login. */
    @Test void aStoredLoginCompletesOnlyWhenTheFirstConnectionIsTheRightOne() throws Exception {
        KeyPair one = rsa(), two = rsa();
        SamlServiceProvider sp = SamlServiceProvider.withEntityId(SP).assertionConsumerServiceUrl(ACS).clock(CLOCK)
                .replayCache(InMemorySamlReplayCache.fromLimit(CLOCK, 8)).build();
        SamlIdentityProvider right = connection(IDP, "tenant-one", one);
        SamlIdentityProvider wrong = connection("https://idp.two.test/saml", "tenant-two", two);
        StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("saml-issuer")).clock(CLOCK).build();
        InMemoryPendingSamlAuthenticationStore store = InMemoryPendingSamlAuthenticationStore.fromLimit(CLOCK, 4);
        PendingSamlAuthenticationSource source = PendingSamlAuthenticationSource.fromStore(store, "browser", sealer,
                "saml-issuer");
        for (boolean useIssuer : List.of(true, false)) {
            PendingSamlAuthentication pending = assertInstanceOf(SamlAuthenticationRequestResult.Prepared.class,
                    sp.beginAuthenticationResult(right)).getPendingAuthentication();
            assertEquals(SamlPendingSaveResult.SAVED,
                    pending.saveToResult(store, sealer, "saml-issuer", "browser", Duration.ofSeconds(5)));
            String xml = SamlResponseSemanticsTests.BASE.replace("_request", pending.getRequestId())
                    .replace("_assertion", "_assertion-" + useIssuer).replace("00:00:00Z", "00:01:00Z");
            SamlPostBindingMessage message = assertInstanceOf(SamlPostBindingParseResult.Parsed.class,
                    SamlPostBindingMessage.fromFormBodyResult((new String(form("SAMLResponse",
                            SamlResponseSemanticsTests.signedXml(xml, true, false, one.getPrivate())),
                            StandardCharsets.UTF_8) + "&RelayState=" + pending.getRelayStateHandle())
                            .getBytes(StandardCharsets.UTF_8), List.of(FORM), null)).getMessage();
            if (useIssuer) {
                assertEquals(Optional.of(right.getEntityId()), message.getUntrustedIssuer());
                assertInstanceOf(SamlAuthenticationResult.Succeeded.class,
                        sp.completeAuthenticationResult(message, source, right));
            } else {
                assertEquals(SamlAuthenticationResult.Reason.PENDING,
                        rejected(sp.completeAuthenticationResult(message, source, wrong)));
                assertEquals(SamlAuthenticationResult.Reason.PENDING,
                        rejected(sp.completeAuthenticationResult(message, source, right)));
            }
        }
    }

    @Test void aSharedLogoutUrlSelectsOneConnectionAndValidationStillDecides() throws Exception {
        KeyPair one = rsa(), two = rsa();
        SamlServiceProvider sp = SamlServiceProvider.withEntityId(SP).assertionConsumerServiceUrl(ACS)
                .singleLogoutServiceUrl(LOGOUT).signingPrivateKey(one.getPrivate()).clock(CLOCK)
                .replayCache(InMemorySamlReplayCache.fromLimit(CLOCK, 8)).build();
        Map<String, SamlIdentityProvider> connections = Map.of(IDP, connection(IDP, "tenant-one", one),
                "https://idp.two.test/saml", connection("https://idp.two.test/saml", "tenant-two", two));
        String xml = SamlPostLogoutTests.request("_logout");
        for (KeyPair signer : List.of(two, one)) {
            SamlRedirectBindingMessage message = redirect("SAMLRequest", xml, signer);
            SamlIdentityProvider selected = requireNonNull(
                    connections.get(message.getUntrustedIssuer().orElseThrow()));
            SamlLogoutRequestResult result = sp.acceptLogoutRequestResult(message, selected);
            if (signer.equals(one)) assertEquals("tenant-one", assertInstanceOf(SamlLogoutRequestResult.Accepted.class,
                    result).getRequest().getIdentityProviderConnectionId());
            else assertInstanceOf(SamlLogoutRequestResult.Rejected.class, result);
        }
    }

    private static final @NonNull String FORM = "application/x-www-form-urlencoded";

    private static SamlAuthenticationResult.@NonNull Reason rejected(@NonNull SamlAuthenticationResult result) {
        return assertInstanceOf(SamlAuthenticationResult.Rejected.class, result).getReason();
    }

    private static @NonNull String message(@NonNull String root, @NonNull String content) {
        return "<p:" + root + NAMESPACES + " ID='_m' Version='2.0'>" + content + "</p:" + root + ">";
    }

    private static @NonNull String unsolicited(@NonNull String issuer) {
        return SamlResponseSemanticsTests.BASE.replace(" InResponseTo='_request'", "").replace(IDP, issuer)
                .replace("2026-10-09T00:00:00Z", "2026-10-09T00:01:00Z");
    }

    private static @NonNull String attributes(int count) {
        StringBuilder attributes = new StringBuilder();
        for (int index = 0; index < count; index++) attributes.append(" n").append(index).append("=''");
        return attributes.toString();
    }

    private static @NonNull SamlIdentityProvider connection(@NonNull String entityId, @NonNull String connectionId,
            @NonNull KeyPair key) {
        return SamlIdentityProvider.withEntityId(entityId).connectionId(connectionId)
                .redirectSingleSignOnService(URI.create("https://idp.example.test/sso"))
                .signingKeys(List.of(key.getPublic())).allowUnsolicitedResponses(true).build();
    }

    private static byte @NonNull [] form(@NonNull String field, @NonNull String xml) {
        return (field + "=" + encoded(xml.getBytes(StandardCharsets.UTF_8))).getBytes(StandardCharsets.UTF_8);
    }

    private static @NonNull SamlPostBindingMessage login(@NonNull String xml) {
        return assertInstanceOf(SamlPostBindingParseResult.Parsed.class, SamlPostBindingMessage.fromFormBodyResult(
                form("SAMLResponse", xml), List.of(FORM), null)).getMessage();
    }

    private static @NonNull SamlPostBindingMessage logout(@NonNull String field, @NonNull String xml) {
        return assertInstanceOf(SamlPostBindingParseResult.Parsed.class,
                SamlPostBindingMessage.fromLogoutFormBodyResult(form(field, xml), List.of(FORM), null)).getMessage();
    }

    private static @NonNull String query(@NonNull String field, @NonNull String xml) {
        Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        byte[] compressed = new byte[32_768];
        int length;
        try {
            deflater.setInput(xml.getBytes(StandardCharsets.UTF_8));
            deflater.finish();
            length = deflater.deflate(compressed);
            assertTrue(deflater.finished());
        } finally { deflater.end(); }
        return field + "=" + encoded(Arrays.copyOf(compressed, length)) + "&SigAlg="
                + URLEncoder.encode("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", StandardCharsets.UTF_8)
                + "&Signature=" + encoded(new byte[256]);
    }

    private static @NonNull SamlRedirectBindingMessage redirect(@NonNull String field, @NonNull String xml) {
        return assertInstanceOf(SamlRedirectBindingParseResult.Parsed.class,
                SamlRedirectBindingMessage.fromRawQueryResult(query(field, xml))).getMessage();
    }

    private static @NonNull SamlRedirectBindingMessage redirect(@NonNull String field, @NonNull String xml,
            @NonNull KeyPair key) throws Exception {
        String unsigned = query(field, xml);
        String input = unsigned.substring(0, unsigned.indexOf("&Signature="));
        java.security.Signature signature = java.security.Signature.getInstance("SHA256withRSA");
        signature.initSign(key.getPrivate());
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return assertInstanceOf(SamlRedirectBindingParseResult.Parsed.class, SamlRedirectBindingMessage
                .fromRawQueryResult(input + "&Signature=" + encoded(signature.sign()))).getMessage();
    }

    private static @NonNull String encoded(byte @NonNull [] value) {
        return URLEncoder.encode(Base64.getEncoder().encodeToString(value), StandardCharsets.UTF_8);
    }

    private static @NonNull KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
}
