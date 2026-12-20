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
package com.revetsec.webauthn;

import com.revetsec.StateSealer;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import com.revetsec.testing.ScriptedWebAuthnStore;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The passkey samples of {@link ProviderSamples}. The test acts as an ES256 authenticator and signs a correct response;
 * the members that differ between browsers and authenticators come from the sample.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleWebAuthnTests {
	private static final String RELYING_PARTY_ID = "login.example.com";
	private static final String BINDING = TestJws.base64Url(new byte[32]);
	private static final byte[] USER_HANDLE = {1, 2, 3};
	private static final byte[] CREDENTIAL_ID = {4, 5, 6};
	private static final String TRANSPORTS = ",\"transports\":[\"internal\"]";
	private static final String DISCOVERABLE = ",\"clientExtensionResults\":{\"credProps\":{\"rk\":true}}";
	// User present, user verified, backup eligible, backed up.
	private static final int FLAGS = 0x1d;
	private static final int ATTESTED_CREDENTIAL = 0x40;
	private static final int EXTENSIONS = 0x80;

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> webauthn() {
		return ProviderSamples.tests("webauthn", sample -> {
			WebAuthnRelyingParty relyingParty = relyingParty();
			String members = member(sample, "authenticatorAttachment") + member(sample, "clientExtensionResults");
			switch (sample.getText("ceremony")) {
				case "registration" -> {
					byte[] extensions = sample.has("authenticatorExtensions")
							? HexFormat.of().parseHex(sample.getText("authenticatorExtensions")) : new byte[0];
					WebAuthnRegistrationResult result = register(relyingParty, member(sample, "transports"), members, extensions);
					return result instanceof WebAuthnRegistrationResult.Rejected rejected
							? ProviderSamples.REFUSED + rejected.getReason()
							: accepted(assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class, result));
				}
				case "sign-in" -> {
					assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
							register(relyingParty, TRANSPORTS, DISCOVERABLE, new byte[0]));
					WebAuthnAuthenticationResult result = signIn(relyingParty, members);
					return result instanceof WebAuthnAuthenticationResult.Rejected rejected
							? ProviderSamples.REFUSED + rejected.getReason()
							: accepted(assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, result));
				}
				default -> throw new IllegalArgumentException(sample.getText("ceremony"));
			}
		});
	}

	private static @NonNull String accepted(@NonNull Object ignored) {
		return ProviderSamples.ACCEPTED;
	}

	private static @NonNull WebAuthnRelyingParty relyingParty() {
		return WebAuthnRelyingParty.withRelyingPartyId(RELYING_PARTY_ID).relyingPartyName("Example")
				.allowedOrigins(Set.of("https://" + RELYING_PARTY_ID)).credentialNamespace("samples")
				.store(new ScriptedWebAuthnStore(ProviderSamples.CLOCK.instant()))
				.stateSealer(StateSealer.withActiveKey(TestSealers.fixedKey("samples")).clock(ProviderSamples.CLOCK).build())
				.recoveryGate(remainingBudget -> new WebAuthnRecoveryGate.Permit() {
					@Override
					public @NonNull Boolean isCurrent() {
						return true;
					}

					@Override
					public void close() {
						// Nothing to release.
					}
				}).clockForTesting(ProviderSamples.CLOCK).build();
	}

	/**
	 * A member of the sample as it stands there, with the comma before it, or nothing when the sample leaves it out.
	 */
	private static @NonNull String member(@NonNull SampleObject sample, @NonNull String name) {
		return sample.find(name).map(JsonValue::toJson).map(json -> ",\"" + name + "\":" + json).orElse("");
	}

	private static @NonNull WebAuthnRegistrationResult register(@NonNull WebAuthnRelyingParty relyingParty,
			@NonNull String responseMembers, @NonNull String members, byte @NonNull [] extensions) throws Exception {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class, relyingParty
				.beginRegistrationResult(WebAuthnRegistrationOptions.withUserHandle(USER_HANDLE).userName("sample")
						.userDisplayName("Sample User").build(), BINDING)).getRequest();
		byte[] spki = Fixture.IDP_SIGNING_EC_P256.getPublicKey().getEncoded();
		byte[] x = Arrays.copyOfRange(spki, spki.length - 64, spki.length - 32);
		byte[] y = Arrays.copyOfRange(spki, spki.length - 32, spki.length);
		// A COSE key: kty EC2, alg ES256, crv P-256, x and y.
		byte[] credential = concat(new byte[16], new byte[] {0, (byte) CREDENTIAL_ID.length}, CREDENTIAL_ID,
				HexFormat.of().parseHex("a5010203262001215820"), x, HexFormat.of().parseHex("225820"), y);
		byte[] data = authenticatorData(FLAGS | ATTESTED_CREDENTIAL | (extensions.length == 0 ? 0 : EXTENSIONS),
				concat(credential, extensions));
		// {"fmt": "none", "attStmt": {}, "authData": data}
		byte[] attestation = concat(new byte[] {(byte) 0xa3, 0x63}, utf8("fmt"), new byte[] {0x64}, utf8("none"),
				new byte[] {0x67}, utf8("attStmt"), new byte[] {(byte) 0xa0, 0x68}, utf8("authData"),
				new byte[] {0x58, (byte) data.length}, data);
		String response = "\"clientDataJSON\":\"" + TestJws.base64Url(clientData("webauthn.create", request))
				+ "\",\"authenticatorData\":\"" + TestJws.base64Url(data) + "\",\"publicKey\":\"" + TestJws.base64Url(spki)
				+ "\",\"publicKeyAlgorithm\":-7,\"attestationObject\":\"" + TestJws.base64Url(attestation) + "\"" + responseMembers;
		return relyingParty.completeRegistrationResult(request.getCeremonyId(), credential(response, members), BINDING);
	}

	private static @NonNull WebAuthnAuthenticationResult signIn(@NonNull WebAuthnRelyingParty relyingParty,
			@NonNull String members) throws Exception {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				relyingParty.beginAuthenticationResult(BINDING)).getRequest();
		byte[] clientData = clientData("webauthn.get", request);
		byte[] data = authenticatorData(FLAGS, new byte[0]);
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initSign(Fixture.IDP_SIGNING_EC_P256.getPrivateKey());
		signature.update(data);
		signature.update(sha256(clientData));
		String response = "\"clientDataJSON\":\"" + TestJws.base64Url(clientData) + "\",\"authenticatorData\":\""
				+ TestJws.base64Url(data) + "\",\"signature\":\"" + TestJws.base64Url(signature.sign()) + "\",\"userHandle\":\""
				+ TestJws.base64Url(USER_HANDLE) + "\"";
		return relyingParty.completeAuthenticationResult(request.getCeremonyId(), credential(response, members), BINDING);
	}

	private static byte @NonNull [] credential(@NonNull String response, @NonNull String members) {
		String id = TestJws.base64Url(CREDENTIAL_ID);
		return utf8("{\"id\":\"" + id + "\",\"rawId\":\"" + id + "\",\"type\":\"public-key\",\"response\":{" + response + "}"
				+ members + "}");
	}

	private static byte @NonNull [] authenticatorData(int flags, byte @NonNull [] rest) throws GeneralSecurityException {
		return concat(sha256(utf8(RELYING_PARTY_ID)), new byte[] {(byte) flags, 0, 0, 0, 0}, rest);
	}

	private static byte @NonNull [] clientData(@NonNull String type, @NonNull WebAuthnBrowserRequest request) {
		String challenge = ((JsonString) request.getPublicKeyOptions().find("challenge").orElseThrow()).getValue();
		return utf8("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"https://" + RELYING_PARTY_ID
				+ "\",\"crossOrigin\":false}");
	}

	private static byte @NonNull [] sha256(byte @NonNull [] bytes) throws GeneralSecurityException {
		return MessageDigest.getInstance("SHA-256").digest(bytes);
	}

	private static byte @NonNull [] utf8(@NonNull String text) {
		return text.getBytes(StandardCharsets.UTF_8);
	}

	private static byte @NonNull [] concat(byte @NonNull [] @NonNull ... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] part : parts)
			out.writeBytes(part);
		return out.toByteArray();
	}
}
