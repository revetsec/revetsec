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

package com.revetsec.testkit;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.saml.*;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class FakeSamlIdentityProviderTests {
	private static final String SP = "https://app.example/sp";
	private static final URI ACS = URI.create("https://app.example/acs");
	private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);
	private final FakeSamlIdentityProvider partner = partner("work", CLOCK);
	private final SamlServiceProvider sp = SamlServiceProvider.withEntityId(SP).assertionConsumerServiceUrl(ACS)
			.clock(CLOCK).replayCache(InMemorySamlReplayCache.fromLimit(CLOCK, 1000)).build();
	private final StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("demo",
			Base64.getEncoder().encodeToString("test-key-0123456789abcdef-012345".getBytes(java.nio.charset.StandardCharsets.US_ASCII)))).clock(CLOCK).build();

	private static FakeSamlIdentityProvider partner(String name, Clock clock) {
		return FakeSamlIdentityProvider.withEntityId("https://idp.example").connectionId(name)
				.redirectSingleSignOnService(URI.create("https://idp.example/sso"))
				.serviceProviderEntityId(SP).assertionConsumerServiceUrl(ACS).clock(clock).build();
	}

	private SamlAuthenticationRequestResult.Prepared begin() {
		return assertInstanceOf(SamlAuthenticationRequestResult.Prepared.class, this.sp.beginAuthenticationResult(this.partner.getIdentityProvider()));
	}

	private String cookie(SamlAuthenticationRequestResult.Prepared login) {
		return login.getPendingAuthentication().toSealedForm(this.sealer, "browser");
	}

	private SamlAuthenticationResult complete(FakeSamlPost post, String cookie, String binding, SamlIdentityProvider idp) {
		var parsed = assertInstanceOf(SamlPostBindingParseResult.Parsed.class, SamlPostBindingMessage.fromFormBodyResult(
				post.toHttpBodyWithPersonalData(), List.of(post.getContentType()), null));
		return this.sp.completeAuthenticationResult(parsed.getMessage(),
				PendingSamlAuthenticationSource.fromSealedForm(cookie, this.sealer, binding), idp);
	}

	@Test void onlyOneCorrelatedSuccessReachesMapping() {
		var flow = begin();
		var post = this.partner.approve(flow.getRedirectUri(), "employee-42");
		assertEquals(ACS, post.getDestination());
		var cookie = cookie(flow);
		var idp = this.partner.getIdentityProvider();
		assertInstanceOf(SamlAuthenticationResult.Rejected.class, complete(post, cookie, "other-browser", idp));
		assertInstanceOf(SamlAuthenticationResult.Rejected.class, complete(post, cookie(begin()), "browser", idp));
		assertInstanceOf(SamlAuthenticationResult.Rejected.class, complete(post, cookie, "browser", partner("other", CLOCK).getIdentityProvider()));
		var mapped = new java.util.ArrayList<String>();
		var result = complete(post, cookie, "browser", idp);
		for (var attempt : List.of(result, complete(post, cookie, "browser", idp))) {
			if (attempt instanceof SamlAuthenticationResult.Succeeded ok)
				mapped.add(ok.getAuthentication().getNameId().orElseThrow().getValue());
		}
		assertEquals(List.of("employee-42"), mapped);
		var checked = assertInstanceOf(SamlAuthenticationResult.Succeeded.class, result, result::toString).getAuthentication();
		assertTrue(checked.isResponseSigned());
		assertTrue(checked.isAssertionSigned());
		assertEquals("employee-42", checked.getNameId().orElseThrow().getValue());
		assertInstanceOf(SamlAuthenticationResult.Rejected.class, complete(post, cookie, "browser", idp));
		assertFalse(post.toString().contains("employee-42"));
	}

	@Test void denialAndUnsupportedInputs() throws Exception {
		var flow = begin();
		var uri = flow.getRedirectUri();
		var denied = this.partner.reject(uri);
		verifySignedDenial(denied);
		assertInstanceOf(SamlAuthenticationResult.StatusReceived.class, complete(denied, cookie(flow), "browser", this.partner.getIdentityProvider()));
		for (String extra : List.of("&Signature=x", "&SigAlg=x", "&RelayState=x", "&SAMLRequest=x", "#fragment"))
			assertThrows(IllegalArgumentException.class, () -> this.partner.reject(URI.create(uri + extra)));
		assertThrows(IllegalArgumentException.class, () -> this.partner.reject(URI.create(uri.toString().replace("/sso?", "/other?"))));
		var expired = partner("work", Clock.offset(CLOCK, java.time.Duration.ofMinutes(5)));
		assertThrows(IllegalArgumentException.class, () -> expired.reject(uri));
	}

	private void verifySignedDenial(FakeSamlPost denied) throws Exception {
		var form = new String(denied.toHttpBodyWithPersonalData(), java.nio.charset.StandardCharsets.US_ASCII);
		var encoded = java.net.URLDecoder.decode(form.split("&")[0].substring("SAMLResponse=".length()), java.nio.charset.StandardCharsets.UTF_8);
		var parser = javax.xml.parsers.DocumentBuilderFactory.newDefaultNSInstance();
		parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
		parser.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "");
		parser.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
		var doc = parser.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(Base64.getDecoder().decode(encoded)));
		var root = doc.getDocumentElement();
		root.setIdAttribute("ID", true);
		var signatures = root.getElementsByTagNameNS(javax.xml.crypto.dsig.XMLSignature.XMLNS, "Signature");
		assertEquals(1, signatures.getLength());
		var context = new javax.xml.crypto.dsig.dom.DOMValidateContext(this.partner.verificationKey(), signatures.item(0));
		var signature = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context);
		assertEquals("#" + root.getAttribute("ID"), signature.getSignedInfo().getReferences().get(0).getURI());
		assertTrue(signature.validate(context));
	}

	@Test void requestMustMatchPartnerProfileExactly() throws Exception {
		String target = begin().getRedirectUri().toASCIIString();
		int offset = target.indexOf("SAMLRequest=") + "SAMLRequest=".length();
		int end = target.indexOf('&', offset);
		if (end < 0) end = target.length();
		var utf8 = java.nio.charset.StandardCharsets.UTF_8;
		var compressed = Base64.getDecoder().decode(java.net.URLDecoder.decode(target.substring(offset, end), utf8));
		var inflater = new java.util.zip.Inflater(true);
		String xml;
		try {
			inflater.setInput(compressed);
			byte[] bytes = new byte[16384];
			int count = inflater.inflate(bytes);
			assertTrue(inflater.finished());
			xml = new String(bytes, 0, count, utf8);
		} finally { inflater.end(); }
		for (var wrong : List.of(xml.replace(ACS.toString(), "https://app.example/other"), xml.replace(SP, "https://app.example/other"),
				xml.replace("HTTP-POST", "HTTP-Redirect"), xml.replace("AllowCreate=\"true\"", "AllowCreate=\"false\""))) {
			assertNotEquals(xml, wrong);
			var deflater = new java.util.zip.Deflater(6, true);
			try {
				deflater.setInput(wrong.getBytes(utf8));
				deflater.finish();
				byte[] bytes = new byte[16384];
				int count = deflater.deflate(bytes);
				assertTrue(deflater.finished());
				var request = java.net.URLEncoder.encode(Base64.getEncoder().encodeToString(java.util.Arrays.copyOf(bytes, count)), utf8);
				var redirect = URI.create(target.substring(0, offset) + request + target.substring(end));
				assertEquals("Unsupported SAML test input.", assertThrows(IllegalArgumentException.class,
						() -> this.partner.reject(redirect)).getMessage());
			} finally { deflater.end(); }
		}
	}
}
