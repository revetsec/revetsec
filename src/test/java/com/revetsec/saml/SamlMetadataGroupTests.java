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

import com.revetsec.internal.pem.Pem;
import com.revetsec.internal.xml.SamlXmlWriter;
import com.revetsec.internal.xml.SecureXmlParser;
import com.revetsec.saml.SamlIdentityProviderMetadataResult.Reason;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Selecting one IdP from nested groups: exact match, every enclosing deadline, and what a signature covers. */
final class SamlMetadataGroupTests {
    private static final @NonNull String ENTITY = SamlMetadataFreshnessTests.ENTITY;
    private static final @NonNull String MD = SamlMetadataFreshnessTests.MD;
    private static final @NonNull Instant NOW = SamlMetadataFreshnessTests.NOW;
    private static final @NonNull String EXPIRED = " validUntil='" + NOW + "'";
    private static final @NonNull String EXTENSIONS = "<md:Extensions><x:Info xmlns:x='urn:example:info'/></md:Extensions>";

    @Test void extensionsAndNestedGroupsAreAccepted() throws Exception {
        String entity = entity("e", "");
        for (String document : List.of(
                group("a", "", EXTENSIONS + entity),
                group("a", "", EXTENSIONS + group("b", "", EXTENSIONS + entity)),
                group("a", "", other("1") + group("b", "", other("2")) + group("c", "", group("d", "", entity) + other("3"))),
                group("a", "", group("b", "", "") + entity)))
            assertEquals(ENTITY, parsed(document).getEntityId());
    }

    @Test void anEntityMustMatchExactlyOnceAcrossEveryGroup() throws Exception {
        String entity = entity("e", "");
        String copy = entity("copy", "");
        for (String document : List.of(
                group("a", "", entity + copy),
                group("a", "", entity + group("b", "", copy)),
                group("a", "", group("b", "", entity) + group("c", "", group("d", "", copy))),
                // An expired duplicate is still a second match.
                group("a", "", entity + group("b", EXPIRED, copy))))
            assertEquals(Reason.DUPLICATE_ENTITY, rejected(document));
        assertEquals(Reason.ENTITY_NOT_FOUND, rejected(group("a", "", other("1") + group("b", "", other("2")))));
        assertEquals(Reason.ENTITY_NOT_FOUND, rejected(group("a", "", "")));
        assertEquals(Reason.ENTITY_NOT_FOUND, assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class,
                SamlIdentityProviderMetadata.fromXmlResult(group("a", "", entity).getBytes(StandardCharsets.UTF_8),
                        null, SamlMetadataFreshnessTests.FIXED)).getReason());
    }

    @Test void nothingInsideExtensionsIsSearched() throws Exception {
        String hidden = "<md:Extensions>" + group("h", "", entity("e", "")) + entity("f", "") + "</md:Extensions>";
        assertEquals(Reason.ENTITY_NOT_FOUND, rejected(group("a", "", hidden + other())));
        assertEquals(ENTITY, parsed(group("a", "", hidden + entity("g", ""))).getEntityId());
    }

    @Test void everyGroupKeepsTheSchemaOrder() throws Exception {
        String entity = entity("e", "");
        String signature = "<ds:Signature/>";
        for (String content : List.of(EXTENSIONS + EXTENSIONS + entity, entity + EXTENSIONS, other() + EXTENSIONS + entity,
                EXTENSIONS + signature + entity, entity + signature, signature + signature + entity,
                "<md:RoleDescriptor/>" + entity, entity + "<x:Entity xmlns:x='urn:example:info'/>",
                "<Extensions/>" + entity)) {
            assertEquals(Reason.MALFORMED, rejected(group("a", "", content)), content);
            assertEquals(Reason.MALFORMED, rejected(group("a", "", group("b", "", content))), content);
            assertEquals(Reason.MALFORMED, rejected(group("a", "", entity
                    + group("b", "", content.replace(ENTITY, "other").replace("ID='e'", "ID='f'")))), content);
        }
    }

    @Test void nestingStaysWithinTheParserDepth() throws Exception {
        String nested = entity("e", "");
        for (int depth = 0; depth < 50; depth++) nested = group("g" + depth, "", nested);
        assertEquals(ENTITY, parsed(nested).getEntityId());
        for (int depth = 50; depth < 70; depth++) nested = group("g" + depth, "", nested);
        assertEquals(Reason.LIMIT_EXCEEDED, rejected(nested));
    }

    @Test void everyEnclosingDeadlineAppliesWithoutPinnedKeys() throws Exception {
        for (int expired = 0; expired < 3; expired++) {
            String[] limits = {"", "", ""};
            limits[expired] = EXPIRED;
            assertEquals(Reason.EXPIRED, rejected(nested(limits)));
            limits[expired] = " validUntil='soon'";
            assertEquals(Reason.MALFORMED, rejected(nested(limits)));
            limits[expired] = " cacheDuration='-PT1S'";
            assertEquals(Reason.MALFORMED, rejected(nested(limits)));
            String[] deadlines = {until(300), until(300), until(300)};
            deadlines[expired] = until(60);
            assertEquals(NOW.plusSeconds(60), parsed(nested(deadlines)).getValidUntil().orElseThrow());
            String[] hints = {" cacheDuration='PT1H'", " cacheDuration='PT1H'", " cacheDuration='PT1H'"};
            hints[expired] = " cacheDuration='PT1M'";
            assertEquals(NOW.plusSeconds(60), parsed(nested(hints)).getCacheRefreshAt(NOW).orElseThrow());
        }
        // A sibling group's deadline says nothing about the selected entity.
        assertTrue(parsed(group("a", "", group("b", EXPIRED, other()) + entity("e", ""))).getValidUntil().isEmpty());
    }

    @Test void aGroupSignatureCoversNestedGroupsAndTheirDeadlines() throws Exception {
        // Signed at the outer group, then at the inner group, then at the entity.
        for (String signed : List.of("outer", "inner", "entity")) {
            var metadata = pinned(sign(nested(until(300), until(200), until(100)), signed));
            assertEquals(NOW.plusSeconds(100), metadata.getValidUntil().orElseThrow());
        }
        assertEquals(NOW.plusSeconds(60),
                pinned(sign(nested(until(60), until(200), until(300)), "outer")).getValidUntil().orElseThrow());
        assertEquals(NOW.plusSeconds(60),
                pinned(sign(nested("", until(60), until(300)), "outer")).getValidUntil().orElseThrow());
        assertEquals(Reason.EXPIRED, refused(sign(nested(EXPIRED, "", ""), "outer")));
        assertEquals(Reason.EXPIRED, refused(sign(nested("", EXPIRED, ""), "outer")));
        assertEquals(Reason.EXPIRED, refused(sign(nested("", EXPIRED, ""), "inner")));
        assertEquals(Reason.EXPIRED, refused(sign(nested("", "", EXPIRED), "inner")));
    }

    @Test void anUnsignedWrapperLendsNoTrustAndHidesNoExpiry() throws Exception {
        assertEquals(Reason.SIGNATURE_REFUSED, refused(nested("", "", "")));
        // The wrapper's own later deadline does not rescue the expired signed group.
        String expired = strip(sign(group("inner", EXPIRED, entity("entity", "")), "inner"));
        assertEquals(Reason.EXPIRED, refused(group("outer", until(600), expired)));
        assertEquals(Reason.EXPIRED, refused(group("outer", until(600), group("middle", until(600), expired))));
        // It can neither supply a deadline nor set a refresh time.
        String undated = strip(sign(group("inner", "", entity("entity", "")), "inner"));
        String wrapped = group("outer", until(600) + " cacheDuration='PT1M'", undated);
        assertTrue(pinned(wrapped).getValidUntil().isEmpty());
        assertTrue(pinned(wrapped).getCacheRefreshAt(NOW).isEmpty());
        assertEquals(Reason.VALID_UNTIL_MISSING, assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class,
                SamlIdentityProviderMetadata.fromXmlRequiringValidUntilResult(wrapped.getBytes(StandardCharsets.UTF_8),
                        ENTITY, SamlMetadataFreshnessTests.FIXED, SamlMetadataFreshnessTests.keys())).getReason());
        // A second copy of the entity beside the signed group stays ambiguous.
        assertEquals(Reason.DUPLICATE_ENTITY, refused(group("outer", "", undated + entity("copy", ""))));
    }

    @Test void aSignatureOutsideTheEntityPathCoversNothing() throws Exception {
        String sibling = strip(sign(group("sibling", "", other()), "sibling"));
        assertEquals(Reason.SIGNATURE_REFUSED, refused(group("outer", "", sibling + entity("entity", ""))));
        String otherEntity = strip(sign(other(), "other"));
        assertEquals(Reason.SIGNATURE_REFUSED, refused(group("outer", "", otherEntity + entity("entity", ""))));
        // Moving the signature element itself to the enclosing group leaves its reference pointing elsewhere.
        String signature = sibling.substring(sibling.indexOf("<ds:Signature"), sibling.indexOf("</ds:Signature>") + 15);
        assertEquals(Reason.SIGNATURE_REFUSED, refused(group("outer", "",
                signature + sibling.replace(signature, "") + entity("entity", ""))));
    }

    @TestFactory @NonNull Stream<@NonNull DynamicTest> theOutermostSignatureOnThePathMustVerify() throws Exception {
        String twice = sign(nested("", "", ""), "entity", "outer");
        Map<String, String> changed = new LinkedHashMap<>();
        changed.put("outer deadline added", twice.replaceFirst("ID=\"outer\"", "ID=\"outer\"" + until(600)));
        changed.put("sibling entity added", twice.replaceFirst("</md:EntitiesDescriptor>\\s*$", other("added") + "</md:EntitiesDescriptor>"));
        changed.put("nested group added", twice.replaceFirst("</md:EntitiesDescriptor>\\s*$", group("x", "", "") + "</md:EntitiesDescriptor>"));
        changed.put("endpoint changed", twice.replace("https://idp.example.test/sso", "https://evil.example.test/sso"));
        return Stream.concat(Stream.of(DynamicTest.dynamicTest("unchanged", () -> assertEquals(ENTITY, pinned(twice).getEntityId()))),
                changed.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
                    org.junit.jupiter.api.Assertions.assertNotEquals(twice, entry.getValue());
                    assertEquals(Reason.SIGNATURE_REFUSED, refused(entry.getValue()));
                })));
    }

    /** One entity in a group in a group, with extra attributes for the outer group, inner group and entity. */
    private static @NonNull String nested(@NonNull String @NonNull ... attributes) throws Exception {
        return group("outer", attributes[0], other() + group("inner", attributes[1], entity("entity", attributes[2])));
    }

    private static @NonNull String until(long seconds) { return " validUntil='" + NOW.plusSeconds(seconds) + "'"; }

    private static @NonNull String group(@NonNull String id, @NonNull String attributes, @NonNull String content) {
        return "<md:EntitiesDescriptor xmlns:md='" + MD + "' xmlns:ds='http://www.w3.org/2000/09/xmldsig#' ID='" + id + "'"
                + attributes + ">" + content + "</md:EntitiesDescriptor>";
    }

    private static @NonNull String other() { return other("other"); }

    private static @NonNull String other(@NonNull String id) {
        return "<md:EntityDescriptor xmlns:md='" + MD + "' ID='" + id + "' entityID='https://other.example.test/'/>";
    }

    private static @NonNull String entity(@NonNull String id, @NonNull String attributes) throws Exception {
        return "<md:EntityDescriptor xmlns:md='" + MD + "' xmlns:ds='http://www.w3.org/2000/09/xmldsig#' ID='" + id
                + "' entityID='" + ENTITY + "'" + attributes + ">"
                + "<md:IDPSSODescriptor protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol'>"
                + "<md:KeyDescriptor use='signing'><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
                + SamlMetadataFreshnessTests.certificate() + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                + "<md:SingleSignOnService Binding='urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' "
                + "Location='https://idp.example.test/sso'/></md:IDPSSODescriptor></md:EntityDescriptor>";
    }

    private static @NonNull SamlIdentityProviderMetadata parsed(@NonNull String xml) {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class, SamlIdentityProviderMetadata.fromXmlResult(
                xml.getBytes(StandardCharsets.UTF_8), ENTITY, SamlMetadataFreshnessTests.FIXED)).getMetadata();
    }

    private static @NonNull Reason rejected(@NonNull String xml) {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class, SamlIdentityProviderMetadata.fromXmlResult(
                xml.getBytes(StandardCharsets.UTF_8), ENTITY, SamlMetadataFreshnessTests.FIXED)).getReason();
    }

    private static @NonNull SamlIdentityProviderMetadata pinned(@NonNull String xml) throws Exception {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class, pinnedResult(xml)).getMetadata();
    }

    private static @NonNull Reason refused(@NonNull String xml) throws Exception {
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Rejected.class, pinnedResult(xml)).getReason();
    }

    private static @NonNull SamlIdentityProviderMetadataResult pinnedResult(@NonNull String xml) throws Exception {
        return SamlIdentityProviderMetadata.fromXmlResult(xml.getBytes(StandardCharsets.UTF_8), ENTITY,
                SamlMetadataFreshnessTests.FIXED, SamlMetadataFreshnessTests.keys());
    }

    private static @NonNull String strip(@NonNull String xml) { return xml.replaceFirst("^<\\?xml[^>]*\\?>", ""); }

    /** Signs the elements with these IDs in order, so an inner element must come before one that contains it. */
    private static @NonNull String sign(@NonNull String xml, @NonNull String @NonNull ... ids) throws Exception {
        Document document = assertInstanceOf(SecureXmlParser.Result.Accepted.class,
                SecureXmlParser.parseMetadata(xml.getBytes(StandardCharsets.UTF_8))).getDocument();
        var factory = XMLSignatureFactory.getInstance("DOM", "XMLDSig");
        for (String id : ids) {
            Element signed = elementWithId(document, id);
            signed.setIdAttributeNS(null, "ID", true);
            var reference = factory.newReference("#" + id, factory.newDigestMethod(DigestMethod.SHA256, null),
                    List.of(factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                            factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)), null, null);
            var info = factory.newSignedInfo(factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE,
                    (C14NMethodParameterSpec) null), factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(reference));
            var context = new DOMSignContext(Pem.parsePrivateKey(
                    SamlMetadataFreshnessTests.resource("idp-signing-rsa-2048-key.pem")), signed);
            context.setDefaultNamespacePrefix("ds");
            context.setNextSibling(signed.getFirstChild());
            factory.newXMLSignature(info, null).sign(context);
        }
        return new String(SamlXmlWriter.serialize(document), StandardCharsets.UTF_8);
    }

    private static @NonNull Element elementWithId(@NonNull Document document, @NonNull String id) {
        NodeList all = document.getElementsByTagNameNS(MD, "*");
        for (int index = 0; index < all.getLength(); index++)
            if (all.item(index) instanceof Element element && id.equals(element.getAttributeNS(null, "ID"))) return element;
        throw new AssertionError("Missing element " + id);
    }
}
