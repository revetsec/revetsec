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

import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.TestJwk.Fixture;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The SAML samples of {@link ProviderSamples}: the message is signed here, with the RelayState, the binding and the
 * form of its subject from the sample. These messages use the fixed time of the other SAML tests.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleSamlTests {
	private static final KeyPair SIGNER = Fixture.IDP_SIGNING_RSA_2048.getKeyPair();

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> saml() {
		return ProviderSamples.tests("saml", sample -> switch (sample.getText("message")) {
			case "Response" -> unsolicitedResponse(sample);
			case "LogoutRequest" -> logoutRequest(sample);
			default -> throw new IllegalArgumentException(sample.getText("message"));
		});
	}

	private static @NonNull String unsolicitedResponse(@NonNull SampleObject sample) throws Exception {
		String xml = SamlResponseSemanticsTests.signedXml(SamlResponseSemanticsTests.BASE
				.replace("2026-10-09T00:00:00Z", "2026-10-09T00:01:00Z").replace(" InResponseTo='_request'", ""), true, true, SIGNER.getPrivate());
		String form = "SAMLResponse=" + encode(Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)))
				+ "&RelayState=" + encode(sample.getText("relayState"));
		SamlPostBindingMessage message = assertInstanceOf(SamlPostBindingParseResult.Parsed.class, SamlPostBindingMessage
				.fromFormBodyResult(form.getBytes(StandardCharsets.UTF_8), List.of("application/x-www-form-urlencoded"), null)).getMessage();
		SamlAuthenticationResult result = serviceProvider().build().completeUnsolicitedAuthenticationResult(message,
				identityProvider(sample));
		if (result instanceof SamlAuthenticationResult.Rejected rejected)
			return ProviderSamples.REFUSED + rejected.getReason();
		assertEquals("alice", assertInstanceOf(SamlAuthenticationResult.Succeeded.class, result).getAuthentication()
				.getNameId().orElseThrow().getValue());
		return ProviderSamples.ACCEPTED;
	}

	private static @NonNull String logoutRequest(@NonNull SampleObject sample) throws Exception {
		SamlCredential decryption = SamlDecryptionBudgetTests.credential("sp-encryption-rsa-2048");
		String xml = SamlPostLogoutTests.request("_sample");
		if (sample.isSet("encryptedSubject"))
			xml = xml.replace(SamlPostLogoutTests.NAME, SamlDecryptionBudgetTests.encrypt(
					SamlPostLogoutTests.NAME.replace("<a:NameID ", "<a:NameID xmlns:a='urn:oasis:names:tc:SAML:2.0:assertion' ")
							.getBytes(StandardCharsets.UTF_8), decryption, 1, false).replace("EncryptedAssertion", "EncryptedID"));
		SamlServiceProvider.Builder serviceProvider = serviceProvider();
		if (sample.isSet("decryptionKey"))
			serviceProvider = serviceProvider.decryptionCredentials(List.of(decryption));
		SamlLogoutRequestResult result = SamlPostLogoutTests.acceptLogout(serviceProvider.build(), identityProvider(sample), xml,
				SIGNER, sample.getText("binding").equals("HTTP-POST"));
		if (result instanceof SamlLogoutRequestResult.Rejected)
			return ProviderSamples.REFUSED + "no reason given";
		assertEquals("alice", assertInstanceOf(SamlLogoutRequestResult.Accepted.class, result).getRequest().getNameId().getValue());
		return ProviderSamples.ACCEPTED;
	}

	private static SamlServiceProvider.@NonNull Builder serviceProvider() {
		return SamlServiceProvider.withEntityId("https://sp.example.test/saml")
				.assertionConsumerServiceUrl(URI.create("https://sp.example.test/acs"))
				.singleLogoutServiceUrl(SamlPostLogoutTests.SP_LOGOUT).postSingleLogoutServiceUrl(SamlPostLogoutTests.SP_LOGOUT)
				.signingPrivateKey(SIGNER.getPrivate()).clock(SamlPostLogoutTests.CLOCK)
				.replayCache((key, expiresAt, remaining) -> SamlReplayCache.MarkResult.MARKED);
	}

	private static @NonNull SamlIdentityProvider identityProvider(@NonNull SampleObject sample) {
		return SamlIdentityProvider.withEntityId("https://idp.example.test/saml").connectionId("sample-connection")
				.redirectSingleSignOnService(URI.create("https://idp.example.test/sso")).signingKeys(List.of(SIGNER.getPublic()))
				.compatibility(sample.getTexts("compatibility").stream().map(SamlCompatibilityMode::valueOf)
						.collect(Collectors.toUnmodifiableSet())).build();
	}

	private static @NonNull String encode(@NonNull String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}
}
