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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.saml.SamlIdentityProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.zip.Inflater;

/**
 * Test-only partner for Revetsec's unsigned default Redirect login. Signs a short-lived POST response
 * for one configured service provider. Never sends requests, follows a URL or imports an application key.
 * @since 1.3.0
 */
@ThreadSafe
public final class FakeSamlIdentityProvider {
	private static final String PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
	private static final String ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
	private static final String POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
	private static final String PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
	private final @NonNull SamlIdentityProvider provider;
	private final @NonNull String service;
	private final @NonNull URI sso;
	private final @NonNull URI acs;
	private final @NonNull Clock clock;
	private final @NonNull PrivateKey key;
	private final java.security.@NonNull PublicKey verificationKey;

	java.security.@NonNull PublicKey verificationKey() { return this.verificationKey; }

	private FakeSamlIdentityProvider(@NonNull Builder builder) {
		if (builder.service == null || builder.sso == null || builder.acs == null || builder.connection == null)
			throw new IllegalStateException("Configure the test SP, connection, Redirect endpoint and ACS.");
		this.service = builder.service;
		this.sso = builder.sso;
		this.acs = builder.acs;
		this.clock = builder.clock;
		try {
			var generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			var pair = generator.generateKeyPair();
			this.key = pair.getPrivate();
			this.verificationKey = pair.getPublic();
			this.provider = SamlIdentityProvider.withEntityId(builder.entity).connectionId(builder.connection)
					.redirectSingleSignOnService(this.sso).signingKeys(List.of(pair.getPublic())).requireSignedAssertions(true).build();
		} catch (GeneralSecurityException unavailable) { throw new IllegalStateException("Test signing is unavailable."); }
	}

	/** Starts one isolated partner configuration.
	 * @param entityId test identity provider entity ID
	 * @return a fresh builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder withEntityId(@NonNull String entityId) { return new Builder(text(entityId)); }

	/** Returns the pinned public partner configuration.
	 * @return identity provider for the real SP
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull SamlIdentityProvider getIdentityProvider() { return this.provider; }

	/** Creates a signed response and assertion for an actual default login redirect.
	 * @param redirect SP-generated unsigned Redirect request
	 * @param nameId synthetic persistent identifier
	 * @return an unsent form addressed to the configured ACS
	 * @throws IllegalArgumentException if the redirect is unsupported or the identifier is invalid
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull FakeSamlPost approve(@NonNull URI redirect, @NonNull String nameId) {
		return respond(redirect, text(nameId));
	}

	/** Creates a signed refusal without an assertion.
	 * @param redirect SP-generated unsigned Redirect request
	 * @return a correlated unsent form
	 * @throws IllegalArgumentException if the redirect is unsupported
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull FakeSamlPost reject(@NonNull URI redirect) { return respond(redirect, null); }

	private static @NonNull String text(@NonNull String value) {
		if (value.isBlank() || value.length() > 1024 || value.codePoints().anyMatch(Character::isISOControl)
				|| !StandardCharsets.UTF_8.newEncoder().canEncode(value)) throw invalid();
		return value;
	}

	private static @NonNull URI endpoint(@NonNull URI value) {
		if (!"https".equalsIgnoreCase(value.getScheme()) || value.getHost() == null || value.getRawUserInfo() != null
				|| value.getRawQuery() != null || value.getRawFragment() != null || value.getPort() == 0 || value.getPort() > 65535)
			throw invalid();
		return value;
	}

	private static @NonNull IllegalArgumentException invalid() {
		return new IllegalArgumentException("Unsupported SAML test input.");
	}

	private @NonNull FakeSamlPost respond(@NonNull URI redirect, @Nullable String subject) {
		try {
			String target = redirect.toASCIIString();
			if (target.length() > 16_384 || !target.startsWith(this.sso.toASCIIString() + "?") || redirect.getRawFragment() != null)
				throw invalid();
			var fields = new HashMap<String, String>();
			for (String entry : redirect.getRawQuery().split("&", -1)) {
				int at = entry.indexOf('=');
				if (at <= 0 || fields.put(entry.substring(0, at), URLDecoder.decode(entry.substring(at + 1), StandardCharsets.UTF_8)) != null)
					throw invalid();
			}
			if (!fields.keySet().equals(Set.of("SAMLRequest", "RelayState"))) throw invalid();
			String relay = fields.get("RelayState");
			if (!relay.matches("[A-Za-z0-9_-]{22}") || !Base64.getUrlEncoder().withoutPadding()
					.encodeToString(Base64.getUrlDecoder().decode(relay)).equals(relay)) throw invalid();
			Instant now = this.clock.instant();
			String id = request(fields.get("SAMLRequest"), now);
			String xml = Base64.getEncoder().encodeToString(response(id, now, subject));
			String form = "SAMLResponse=" + URLEncoder.encode(xml, StandardCharsets.UTF_8)
					+ "&RelayState=" + URLEncoder.encode(relay, StandardCharsets.UTF_8);
			return new FakeSamlPost(this.acs, form.getBytes(StandardCharsets.US_ASCII));
		} catch (Exception unsupported) { throw invalid(); }
	}

	private @NonNull String request(@NonNull String encoded, @NonNull Instant now) throws Exception {
		byte[] bytes = new byte[16_385];
		int length;
		var inflater = new Inflater(true);
		try {
			inflater.setInput(Base64.getDecoder().decode(encoded));
			length = inflater.inflate(bytes);
			if (length == 0 || length == bytes.length || !inflater.finished() || inflater.getRemaining() != 0) throw invalid();
		} finally { inflater.end(); }
		var factory = DocumentBuilderFactory.newDefaultNSInstance();
		factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
		factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
		factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
		factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
		factory.setXIncludeAware(false);
		factory.setExpandEntityReferences(false);
		var parser = factory.newDocumentBuilder();
		parser.setErrorHandler(new org.xml.sax.helpers.DefaultHandler());
		var document = parser.parse(new ByteArrayInputStream(bytes, 0, length));
		Element root = document.getDocumentElement();
		if (document.getChildNodes().getLength() != 1 || !PROTOCOL.equals(root.getNamespaceURI())
				|| !"AuthnRequest".equals(root.getLocalName()) || !"2.0".equals(root.getAttribute("Version"))
				|| !POST.equals(root.getAttribute("ProtocolBinding")) || !this.acs.toASCIIString().equals(root.getAttribute("AssertionConsumerServiceURL"))
				|| !this.sso.toASCIIString().equals(root.getAttribute("Destination")) || root.getChildNodes().getLength() != 2)
			throw invalid();
		attributes(root, Set.of("ID", "Version", "IssueInstant", "Destination", "AssertionConsumerServiceURL", "ProtocolBinding"));
		if (!(root.getFirstChild() instanceof Element issuer) || !ASSERTION.equals(issuer.getNamespaceURI())
				|| !"Issuer".equals(issuer.getLocalName()) || issuer.getChildNodes().getLength() != 1
				|| issuer.getFirstChild().getNodeType() != Node.TEXT_NODE || !this.service.equals(issuer.getTextContent())) throw invalid();
		attributes(issuer, Set.of());
		if (!(root.getLastChild() instanceof Element policy) || !PROTOCOL.equals(policy.getNamespaceURI())
				|| !"NameIDPolicy".equals(policy.getLocalName()) || policy.hasChildNodes() || !"true".equals(policy.getAttribute("AllowCreate")))
			throw invalid();
		attributes(policy, Set.of("AllowCreate", "Format"));
		if (policy.hasAttribute("Format") && !PERSISTENT.equals(policy.getAttribute("Format"))) throw invalid();
		Instant issued = Instant.parse(root.getAttribute("IssueInstant"));
		String id = root.getAttribute("ID");
		if (issued.isAfter(now) || !issued.plusSeconds(300).isAfter(now) || !id.matches("_[0-9a-fA-F]{40}")) throw invalid();
		return id;
	}

	private static void attributes(@NonNull Element element, @NonNull Set<@NonNull String> allowed) {
		var fields = element.getAttributes();
		for (int i = 0; i < fields.getLength(); i++) {
			var item = fields.item(i);
			if (XMLConstants.XMLNS_ATTRIBUTE_NS_URI.equals(item.getNamespaceURI())) continue;
			if (item.getNamespaceURI() != null || !allowed.contains(item.getNodeName())) throw invalid();
		}
	}

	private static @NonNull Element add(@NonNull Node parent, @NonNull String name) {
		Document document = parent instanceof Document doc ? doc : parent.getOwnerDocument();
		Element value = document.createElementNS(name.startsWith("p:") ? PROTOCOL : ASSERTION, name);
		parent.appendChild(value);
		return value;
	}

	private void issued(@NonNull Element value, @NonNull Instant now) {
		value.setAttribute("ID", "_" + UUID.randomUUID());
		value.setAttribute("Version", "2.0");
		value.setAttribute("IssueInstant", now.toString());
		add(value, "a:Issuer").setTextContent(this.provider.getEntityId());
	}

	private byte @NonNull [] response(@NonNull String id, @NonNull Instant now, @Nullable String name) throws Exception {
		var document = DocumentBuilderFactory.newDefaultNSInstance().newDocumentBuilder().newDocument();
		var response = add(document, "p:Response");
		response.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:p", PROTOCOL);
		response.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:a", ASSERTION);
		issued(response, now);
		response.setAttribute("Destination", this.acs.toASCIIString());
		response.setAttribute("InResponseTo", id);
		var status = add(add(response, "p:Status"), "p:StatusCode");
		status.setAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:" + (name == null ? "Responder" : "Success"));
		if (name == null) {
			add(status, "p:StatusCode").setAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed");
		} else {
			String end = now.plusSeconds(120).toString();
			var assertion = add(response, "a:Assertion");
			issued(assertion, now);
			var subject = add(assertion, "a:Subject");
			var identity = add(subject, "a:NameID");
			identity.setAttribute("Format", PERSISTENT);
			identity.setAttribute("NameQualifier", this.provider.getEntityId());
			identity.setAttribute("SPNameQualifier", this.service);
			identity.setTextContent(name);
			var confirmation = add(subject, "a:SubjectConfirmation");
			confirmation.setAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer");
			var data = add(confirmation, "a:SubjectConfirmationData");
			data.setAttribute("Recipient", this.acs.toASCIIString());
			data.setAttribute("InResponseTo", id);
			data.setAttribute("NotOnOrAfter", end);
			var conditions = add(assertion, "a:Conditions");
			conditions.setAttribute("NotBefore", now.toString());
			conditions.setAttribute("NotOnOrAfter", end);
			add(add(conditions, "a:AudienceRestriction"), "a:Audience").setTextContent(this.service);
			var auth = add(assertion, "a:AuthnStatement");
			auth.setAttribute("AuthnInstant", now.toString());
			add(add(auth, "a:AuthnContext"), "a:AuthnContextClassRef")
					.setTextContent("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport");
			sign(assertion);
		}
		sign(response);
		TransformerFactory factory = TransformerFactory.newDefaultInstance();
		factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
		factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
		factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
		var output = new ByteArrayOutputStream();
		factory.newTransformer().transform(new DOMSource(document), new StreamResult(output));
		return output.toByteArray();
	}

	private void sign(@NonNull Element target) throws Exception {
		target.setIdAttribute("ID", true);
		var factory = XMLSignatureFactory.getInstance("DOM", "XMLDSig");
		var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
		var reference = factory.newReference("#" + target.getAttribute("ID"), digest, List.of(
				factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
				factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)), null, null);
		var info = factory.newSignedInfo(factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
				factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(reference));
		var context = new DOMSignContext(this.key, target, target.getFirstChild().getNextSibling());
		context.setDefaultNamespacePrefix("ds");
		factory.newXMLSignature(info, null).sign(context);
	}

	/** Returns a fixed description with no key material.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public @NonNull String toString() { return "FakeSamlIdentityProvider{<redacted>}"; }

	/** Configures the partner for one test SP.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @NonNull String entity;
		private @Nullable String connection, service;
		private @Nullable URI sso, acs;
		private @NonNull Clock clock = Clock.systemUTC();

		private Builder(@NonNull String entity) { this.entity = entity; }

		/** Sets the application connection ID.
		 * @param value application connection ID or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder connectionId(@Nullable String value) {
			this.connection = value == null ? null : text(value);
			return this;
		}

		/** Sets the HTTPS Redirect endpoint without query.
		 * @param value HTTPS Redirect endpoint without query or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder redirectSingleSignOnService(@Nullable URI value) {
			this.sso = value == null ? null : endpoint(value);
			return this;
		}

		/** Sets the SP entity ID.
		 * @param value SP entity ID or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder serviceProviderEntityId(@Nullable String value) {
			this.service = value == null ? null : text(value);
			return this;
		}

		/** Sets the HTTPS POST destination without query.
		 * @param value HTTPS POST destination without query or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder assertionConsumerServiceUrl(@Nullable URI value) {
			this.acs = value == null ? null : endpoint(value);
			return this;
		}

		/** Sets the test clock.
		 * @param value test clock or null for system UTC
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder clock(@Nullable Clock value) {
			this.clock = value == null ? Clock.systemUTC() : value;
			return this;
		}

		/** Generates a fresh private test key and pins its public key.
		 * @return a new test partner
		 * @since 1.3.0
		 */
		public @NonNull FakeSamlIdentityProvider build() { return new FakeSamlIdentityProvider(this); }
	}
}
