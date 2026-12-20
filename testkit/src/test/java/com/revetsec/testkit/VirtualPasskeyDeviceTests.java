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

import com.revetsec.OperationBinding;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnAuthentication;
import com.revetsec.webauthn.WebAuthnAuthenticationRequestResult;
import com.revetsec.webauthn.WebAuthnAuthenticationResult;
import com.revetsec.webauthn.WebAuthnBrowserRequest;
import com.revetsec.webauthn.WebAuthnCredentialRemovalResult;
import com.revetsec.webauthn.WebAuthnReauthentication;
import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnRegistration;
import com.revetsec.webauthn.WebAuthnRegistrationMode;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRegistrationRequestResult;
import com.revetsec.webauthn.WebAuthnRegistrationResult;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnRelyingParty;
import com.revetsec.webauthn.WebAuthnSecondFactor;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/**
 * Registers and signs in through a real relying party, and checks that the device refuses what a browser refuses.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class VirtualPasskeyDeviceTests {
	private static final String RELYING_PARTY_ID = "example.com";
	private static final String ORIGIN = "https://app.example.com";
	private static final byte[] ALICE = {1, 2, 3};
	private static final byte[] BOB = {4, 5, 6};
	private static final String CHALLENGE = "c2VjcmV0LWNoYWxsZW5nZQ";
	private static final String CREATE = "{\"ceremonyId\":\"ignored\",\"publicKey\":{\"rp\":{\"id\":\"example.com\","
			+ "\"name\":\"Example\"},\"user\":{\"id\":\"AQID\",\"name\":\"alice\",\"displayName\":\"Alice\"},\"challenge\":\""
			+ CHALLENGE + "\",\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-8},{\"type\":\"public-key\",\"alg\":-7}],"
			+ "\"authenticatorSelection\":{\"residentKey\":\"required\",\"userVerification\":\"required\"},"
			+ "\"extensions\":{\"credProps\":true}}}";
	private static final String GET = "{\"publicKey\":{\"challenge\":\"" + CHALLENGE + "\",\"rpId\":\"example.com\"}}";

	private final WebAuthnRelyingParty relyingParty = relyingParty(
			WebAuthnRelyingParty.withRelyingPartyId(RELYING_PARTY_ID), ORIGIN);
	private final VirtualPasskeyDevice device = VirtualPasskeyDevice.fromOrigin(ORIGIN);
	private final VirtualPasskeyDevice securityKey = VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).build();

	private static @NonNull WebAuthnRelyingParty relyingParty(WebAuthnRelyingParty.@NonNull Builder builder,
			@NonNull String origin) {
		return builder.relyingPartyName("Example").allowedOrigins(Set.of(origin)).credentialNamespace("tests")
				.store(InMemoryWebAuthnStore.fromLimits(1_024, 8_388_608L))
				.stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("tests",
						Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII)))).build())
				.recoveryGate(remaining -> new WebAuthnRecoveryGate.Permit() {
					@Override
					public @NonNull Boolean isCurrent() {
						return true;
					}

					@Override
					public void close() {
						// Nothing to release.
					}
				}).build();
	}

	private static @NonNull WebAuthnRegistrationOptions options(byte @NonNull [] userHandle,
			@NonNull WebAuthnRegistrationMode mode) {
		return WebAuthnRegistrationOptions.withUserHandle(userHandle).userName("user").userDisplayName("User").mode(mode)
				.build();
	}

	private @NonNull WebAuthnRegistration register(@NonNull VirtualPasskeyDevice on, @NonNull WebAuthnRegistrationMode mode) {
		return on.register(this.relyingParty, options(ALICE, mode));
	}

	/**
	 * A sign-in whose page script can change the options.
	 */
	private @NonNull WebAuthnAuthenticationResult signIn(@NonNull VirtualPasskeyDevice with,
			@NonNull UnaryOperator<@NonNull String> page) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnBrowserRequest request = Assertions.assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.relyingParty.beginAuthenticationResult(binding)).getRequest();
		return this.relyingParty.completeAuthenticationResult(request.getCeremonyId(),
				with.get(page.apply(request.getJson())).getBytes(StandardCharsets.UTF_8), binding);
	}

	private @NonNull WebAuthnRegistrationResult register(@NonNull VirtualPasskeyDevice on,
			@NonNull WebAuthnRegistrationMode mode, @NonNull UnaryOperator<@NonNull String> page) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnBrowserRequest request = Assertions.assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.relyingParty.beginRegistrationResult(options(ALICE, mode), binding)).getRequest();
		return this.relyingParty.completeRegistrationResult(request.getCeremonyId(),
				on.create(page.apply(request.getJson())).getBytes(StandardCharsets.UTF_8), binding);
	}

	private static void assertRefused(@NonNull String error, @NonNull Runnable action) {
		String message = Assertions.assertThrows(IllegalStateException.class, action::run).getMessage();
		Assertions.assertTrue(message.startsWith(error + ": "), message);
		Assertions.assertFalse(message.contains(CHALLENGE) || message.contains("AQID"), message);
	}

	private static void assertNotAccepted(@NonNull String operation, @NonNull WebAuthnRejectionReason reason,
			@NonNull Runnable action) {
		Assertions.assertEquals("The relying party did not accept the " + operation + ": Rejected (" + reason + ").",
				Assertions.assertThrows(IllegalStateException.class, action::run).getMessage());
	}

	private static @NonNull JsonObject response(@NonNull String credential) {
		return (JsonObject) JsonReader.readObject(credential).find("response").orElseThrow();
	}

	private static @NonNull String text(@NonNull JsonObject object, @NonNull String name) {
		return ((JsonString) object.find(name).orElseThrow()).getValue();
	}

	private static byte @NonNull [] bytes(@NonNull JsonObject object, @NonNull String name) {
		return Base64.getUrlDecoder().decode(text(object, name));
	}

	private static int flags(@NonNull String credential) {
		return bytes(response(credential), "authenticatorData")[32];
	}

	private static int counter(@NonNull String credential) {
		return ByteBuffer.wrap(bytes(response(credential), "authenticatorData")).getInt(33);
	}

	@Test
	void aSyncedPasskeyServesEveryCeremony() {
		UUID aaguid = UUID.fromString("00112233-4455-6677-8899-aabbccddeeff");
		VirtualPasskeyDevice manager = VirtualPasskeyDevice.withOrigin(ORIGIN).aaguid(aaguid).build();
		WebAuthnRegistration registration = register(manager, WebAuthnRegistrationMode.PASSKEY);
		Assertions.assertEquals(aaguid, registration.getAaguid().orElseThrow());
		Assertions.assertTrue(registration.isBackupEligible() && registration.isBackedUp()
				&& registration.isUserVerifiedAtRegistration());

		for (int repetition = 0; repetition < 2; ++repetition) {
			WebAuthnAuthentication signIn = manager.signIn(this.relyingParty);
			Assertions.assertArrayEquals(ALICE, signIn.getUserHandle());
			Assertions.assertArrayEquals(registration.getCredentialId(), signIn.getCredentialId());
			Assertions.assertTrue(signIn.isUserVerificationEstablished());
			WebAuthnReauthentication confirmed = manager.reauthenticate(this.relyingParty, ALICE, "transfer");
			Assertions.assertArrayEquals(ALICE, confirmed.getUserHandle());
			WebAuthnSecondFactor factor = manager.secondFactor(this.relyingParty, ALICE);
			Assertions.assertArrayEquals(registration.getCredentialId(), factor.getCredentialId());
			Assertions.assertFalse(factor.isUserVerified(), "The options discourage verification");
		}
		Assertions.assertTrue(register(VirtualPasskeyDevice.fromOrigin(ORIGIN), WebAuthnRegistrationMode.PASSKEY)
				.getAaguid().isEmpty());
	}

	@Test
	void aSecurityKeyReportsItsAaguidOnlyIfTheOptionsAskForAttestation() {
		UUID aaguid = UUID.fromString("00112233-4455-6677-8899-aabbccddeeff");
		VirtualPasskeyDevice key = VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).aaguid(aaguid).build();
		Assertions.assertTrue(register(key, WebAuthnRegistrationMode.SECURITY_KEY).getAaguid().isEmpty());

		VirtualPasskeyDevice manager = VirtualPasskeyDevice.withOrigin(ORIGIN).aaguid(aaguid).build();
		UUID none = new UUID(0, 0);
		Map.of("none", none, "unknown", none, "indirect", aaguid, "direct", aaguid, "enterprise", aaguid)
				.forEach((attestation, reported) -> {
					String options = CREATE.replace("\"challenge\"", "\"attestation\":\"" + attestation + "\",\"challenge\"");
					Assertions.assertEquals(reported, aaguid(key.create(options)), attestation);
					Assertions.assertEquals(aaguid, aaguid(manager.create(options)), attestation);
				});
		Assertions.assertEquals(none, aaguid(key.create(CREATE)));
		Assertions.assertEquals(aaguid, aaguid(manager.create(CREATE)));
	}

	private static @NonNull UUID aaguid(@NonNull String credential) {
		ByteBuffer data = ByteBuffer.wrap(bytes(response(credential), "authenticatorData"));
		return new UUID(data.getLong(37), data.getLong(45));
	}

	@Test
	void aSecurityKeyIsASecondFactorAndNeverSignsInAlone() {
		WebAuthnRegistration registration = register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		Assertions.assertFalse(registration.isBackupEligible() || registration.isBackedUp()
				|| registration.isUserVerifiedAtRegistration());
		WebAuthnSecondFactor factor = this.securityKey.secondFactor(this.relyingParty, ALICE);
		Assertions.assertArrayEquals(registration.getCredentialId(), factor.getCredentialId());
		Assertions.assertArrayEquals(ALICE, factor.getUserHandle());
		Assertions.assertFalse(factor.isUserVerified());

		assertRefused("NotAllowedError", () -> this.securityKey.signIn(this.relyingParty));
		assertRefused("NotAllowedError", () -> this.device.secondFactor(this.relyingParty, ALICE));
		assertRefused("NotAllowedError", () -> register(this.device, WebAuthnRegistrationMode.SECURITY_KEY));
	}

	@Test
	void theServerStillRefusesASecurityKeyThatAChangedPageMadeDiscoverable() {
		VirtualPasskeyDevice changed = VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).build();
		Assertions.assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class, register(changed,
				WebAuthnRegistrationMode.SECURITY_KEY, json -> json.replace("\"residentKey\":\"discouraged\"",
						"\"residentKey\":\"required\"")));
		assertNotAccepted("sign-in", WebAuthnRejectionReason.CREDENTIAL_SECOND_FACTOR_ONLY,
				() -> changed.signIn(this.relyingParty));
	}

	@Test
	void aSecurityKeyWithAPasskeyCountsEverySignature() {
		register(this.securityKey, WebAuthnRegistrationMode.PASSKEY);
		Assertions.assertFalse(this.securityKey.signIn(this.relyingParty).isBackupEligible());
		Assertions.assertTrue(this.securityKey.signIn(this.relyingParty).isUserVerificationEstablished());

		this.securityKey.rewindSignatureCounter();
		assertNotAccepted("sign-in", WebAuthnRejectionReason.COUNTER_RISK, () -> this.securityKey.signIn(this.relyingParty));
		Assertions.assertThrows(IllegalStateException.class, this.device::rewindSignatureCounter);
	}

	@Test
	void aPasskeySavedWithoutAPromptHasNoVerifiedUser() {
		WebAuthnRegistration registration = register(this.device, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		Assertions.assertFalse(registration.isUserVerifiedAtRegistration());
		Assertions.assertFalse(this.device.signIn(this.relyingParty).isUserVerificationEstablished());
		assertNotAccepted("reauthentication", WebAuthnRejectionReason.USER_VERIFICATION_NOT_ESTABLISHED,
				() -> this.device.reauthenticate(this.relyingParty, ALICE, "transfer"));
		assertRefused("NotAllowedError", () -> register(this.securityKey, WebAuthnRegistrationMode.PASSKEY_UPGRADE));
		assertRefused("ConstraintError", () -> register(this.device, WebAuthnRegistrationMode.PASSKEY_UPGRADE,
				json -> json.replace("\"userVerification\":\"preferred\"", "\"userVerification\":\"required\"")));
		// The server asked for a prompt, so it does not accept an answer without one.
		Assertions.assertEquals(WebAuthnRejectionReason.USER_NOT_PRESENT, Assertions.assertInstanceOf(
				WebAuthnRegistrationResult.Rejected.class, register(VirtualPasskeyDevice.fromOrigin(ORIGIN),
						WebAuthnRegistrationMode.PASSKEY, json -> json.replace("\"userVerification\":\"required\"",
								"\"userVerification\":\"preferred\"").replaceFirst("\\{", "{\"mediation\":\"conditional\",")))
				.getReason());
	}

	@Test
	void localhostWorksWithoutHttps() {
		String origin = "http://localhost:8080";
		WebAuthnRelyingParty local = relyingParty(WebAuthnRelyingParty.withLocalhostForDevelopment(), origin);
		VirtualPasskeyDevice browser = VirtualPasskeyDevice.fromOrigin(origin);
		Assertions.assertArrayEquals(ALICE, browser.register(local, options(ALICE, WebAuthnRegistrationMode.PASSKEY)).getUserHandle());
		Assertions.assertArrayEquals(ALICE, browser.signIn(local).getUserHandle());
		assertRefused("SecurityError", () -> browser.signIn(this.relyingParty));
		assertRefused("SecurityError", () -> this.device.signIn(local));
	}

	@Test
	void theServerRefusesWhatAChangedPageOrAnotherDeviceSends() {
		register(this.device, WebAuthnRegistrationMode.PASSKEY);
		Assertions.assertEquals(WebAuthnRejectionReason.USER_NOT_VERIFIED, reason(signIn(this.device,
				json -> json.replace("\"userVerification\":\"required\"", "\"userVerification\":\"discouraged\""))));
		Assertions.assertEquals(WebAuthnRejectionReason.CEREMONY_MISMATCH, reason(signIn(this.device,
				json -> json.replaceFirst("\"challenge\":\"[^\"]+\"", "\"challenge\":\"" + "A".repeat(43) + "\""))));

		VirtualPasskeyDevice otherHost = VirtualPasskeyDevice.fromOrigin("https://old.example.com");
		assertNotAccepted("registration", WebAuthnRejectionReason.ORIGIN_NOT_ALLOWED,
				() -> register(otherHost, WebAuthnRegistrationMode.PASSKEY));
		assertNotAccepted("sign-in", WebAuthnRejectionReason.ORIGIN_NOT_ALLOWED,
				() -> otherHost.signIn(this.relyingParty));
		assertNotAccepted("reauthentication", WebAuthnRejectionReason.ACCOUNT_MISMATCH, () -> {
			VirtualPasskeyDevice bob = VirtualPasskeyDevice.fromOrigin(ORIGIN);
			Assertions.assertNotNull(bob.register(this.relyingParty, options(BOB, WebAuthnRegistrationMode.PASSKEY)));
			bob.reauthenticate(this.relyingParty, ALICE, "transfer");
		});
		assertNotAccepted("second factor", WebAuthnRejectionReason.CREDENTIAL_UNKNOWN,
				() -> this.device.secondFactor(this.relyingParty, new byte[]{9}));
	}

	private static @NonNull WebAuthnRejectionReason reason(@NonNull WebAuthnAuthenticationResult result) {
		return Assertions.assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class, result).getReason();
	}

	@Test
	void aRemovedPasskeyStaysOnTheDeviceAndIsRefused() {
		WebAuthnRegistration registration = register(this.device, WebAuthnRegistrationMode.PASSKEY);
		Assertions.assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.relyingParty.removeCredentialResult(ALICE, registration.getCredentialId()));
		assertNotAccepted("sign-in", WebAuthnRejectionReason.CREDENTIAL_REMOVED, () -> this.device.signIn(this.relyingParty));
	}

	@Test
	void aRegisteredDeviceIsNotRegisteredTwice() {
		register(this.device, WebAuthnRegistrationMode.PASSKEY);
		assertRefused("InvalidStateError", () -> register(this.device, WebAuthnRegistrationMode.PASSKEY));
		assertRefused("InvalidStateError", () -> register(this.device, WebAuthnRegistrationMode.PASSKEY_UPGRADE));
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		assertRefused("InvalidStateError", () -> register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY));
	}

	@Test
	void theNewestPasskeyAnswersAndAnOlderOneOfTheAccountIsReplaced() {
		String first = id(this.device.create(CREATE));
		String bob = id(this.device.create(CREATE.replace("AQID", "BAUG")));
		String otherSite = id(VirtualPasskeyDevice.fromOrigin(ORIGIN).create(CREATE));
		Assertions.assertEquals(bob, id(this.device.get(GET)));
		Assertions.assertEquals(first, id(this.device.get(allowing(first, otherSite))));

		String second = id(this.device.create(CREATE));
		Assertions.assertEquals(second, id(this.device.get(GET)));
		assertRefused("NotAllowedError", () -> this.device.get(allowing(first)));
		Assertions.assertEquals(bob, id(this.device.get(allowing(bob))));
		assertRefused("NotAllowedError", () -> this.device.get(GET.replace("example.com", "app.example.com")));
	}

	private static @NonNull String id(@NonNull String credential) {
		JsonObject read = JsonReader.readObject(credential);
		Assertions.assertEquals(read.find("id"), read.find("rawId"));
		Assertions.assertEquals(32, bytes(read, "id").length);
		return text(read, "id");
	}

	private static @NonNull String allowing(@NonNull String @NonNull ... ids) {
		return GET.replace("\"rpId\"", "\"allowCredentials\":[" + String.join(",", Arrays.stream(ids)
				.map(id -> "{\"type\":\"public-key\",\"id\":\"" + id + "\"}").toList()) + "],\"rpId\"");
	}

	@Test
	void anAnswerHasTheMembersThatABrowserSends() throws Exception {
		String created = this.device.create(CREATE);
		JsonObject credential = JsonReader.readObject(created);
		Assertions.assertEquals(Set.of("id", "rawId", "type", "authenticatorAttachment", "response", "clientExtensionResults"),
				credential.getMembers().keySet());
		Assertions.assertEquals("public-key", text(credential, "type"));
		Assertions.assertEquals("platform", text(credential, "authenticatorAttachment"));
		Assertions.assertEquals("{\"credProps\":{\"rk\":true}}",
				credential.find("clientExtensionResults").orElseThrow().toJson());
		Assertions.assertEquals(Set.of("clientDataJSON", "authenticatorData", "attestationObject", "publicKey",
				"publicKeyAlgorithm", "transports"), response(created).getMembers().keySet());
		Assertions.assertEquals("[\"hybrid\",\"internal\"]", response(created).find("transports").orElseThrow().toJson());
		Assertions.assertEquals("{\"type\":\"webauthn.create\",\"challenge\":\"" + CHALLENGE + "\",\"origin\":\"" + ORIGIN
				+ "\",\"crossOrigin\":false}", new String(bytes(response(created), "clientDataJSON"), StandardCharsets.UTF_8));
		Assertions.assertEquals(0x5d, flags(created));

		String signed = this.device.get(GET);
		Assertions.assertEquals(Set.of("clientDataJSON", "authenticatorData", "signature", "userHandle"),
				response(signed).getMembers().keySet());
		Assertions.assertEquals("{\"type\":\"webauthn.get\",\"challenge\":\"" + CHALLENGE + "\",\"origin\":\"" + ORIGIN
				+ "\",\"crossOrigin\":false}", new String(bytes(response(signed), "clientDataJSON"), StandardCharsets.UTF_8));
		Assertions.assertEquals(0x1d, flags(signed));
		Assertions.assertEquals(0, counter(signed));

		String discouraged = CREATE.replace("\"residentKey\":\"required\"", "\"residentKey\":\"discouraged\"");
		String key = this.securityKey.create(discouraged);
		Assertions.assertEquals("cross-platform", text(JsonReader.readObject(key), "authenticatorAttachment"));
		Assertions.assertEquals("{\"credProps\":{\"rk\":false}}",
				JsonReader.readObject(key).find("clientExtensionResults").orElseThrow().toJson());
		Assertions.assertEquals("{}", JsonReader.readObject(this.securityKey.create(discouraged
				.replace("\"credProps\":true", "\"credProps\":false"))).find("clientExtensionResults").orElseThrow().toJson());
		Assertions.assertEquals("[\"nfc\",\"usb\"]", response(key).find("transports").orElseThrow().toJson());
		Assertions.assertEquals(0x45, flags(key));
		Assertions.assertEquals(1, counter(key));
		String keySigned = this.securityKey.get(allowing(id(key)));
		Assertions.assertEquals(Set.of("clientDataJSON", "authenticatorData", "signature"),
				response(keySigned).getMembers().keySet());
		Assertions.assertEquals(3, counter(keySigned));
		Assertions.assertEquals(0x05, flags(keySigned));
	}

	@Test
	void aSecurityKeyStoresADiscoverablePasskeyWhenTheOptionsAskForIt() {
		Map<String, Boolean> selections = new LinkedHashMap<>();
		selections.put("{\"residentKey\":\"required\"}", true);
		selections.put("{\"residentKey\":\"preferred\"}", true);
		selections.put("{\"residentKey\":\"discouraged\",\"requireResidentKey\":true}", false);
		selections.put("{\"residentKey\":\"unknown\",\"requireResidentKey\":true}", true);
		selections.put("{\"requireResidentKey\":false}", false);
		selections.put("{}", false);
		selections.forEach((selection, discoverable) -> {
			String options = CREATE.replaceFirst("\"authenticatorSelection\":\\{[^}]*}", "\"authenticatorSelection\":" + selection);
			VirtualPasskeyDevice key = VirtualPasskeyDevice.withOrigin(ORIGIN).securityKey(true).build();
			String onKey = id(key.create(options));
			if (discoverable)
				Assertions.assertEquals(onKey, id(key.get(GET)), selection);
			else
				assertRefused("NotAllowedError", () -> key.get(GET));
			Assertions.assertEquals(id(this.device.create(options)), id(this.device.get(GET)), selection);
		});
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> optionsThatABrowserRefuses() {
		Map<String, String> creations = new LinkedHashMap<>();
		String selection = "\"authenticatorSelection\":{\"residentKey\":\"required\",";
		creations.put(CREATE.replace("\"name\":\"Example\"", "\"other\":\"Example\""), "TypeError");
		creations.put(CREATE.replace("\"name\":\"alice\",", ""), "TypeError");
		creations.put(CREATE.replace("\"displayName\":\"Alice\"", "\"displayName\":1"), "TypeError");
		creations.put(CREATE.replace("\"id\":\"AQID\",", ""), "TypeError");
		creations.put(CREATE.replace("AQID", ""), "TypeError");
		creations.put(CREATE.replace("AQID", "A".repeat(87)), "TypeError");
		creations.put(CREATE.replace("AQID", "AQI="), "EncodingError");
		creations.put(CREATE.replace(CHALLENGE, "not base64url"), "EncodingError");
		creations.put(CREATE.replace("\"challenge\"", "\"nonce\""), "TypeError");
		creations.put(CREATE.replace("\"publicKey\"", "\"options\""), "TypeError");
		creations.put("{\"publicKey\":[]}", "TypeError");
		creations.put(CREATE.replace("[{\"type\"", "[1,{\"type\""), "TypeError");
		creations.put(CREATE.replace("\"pubKeyCredParams\"", "\"other\""), "TypeError");
		// A browser reads every entry, also those after the one that it uses.
		creations.put(CREATE.replace("\"alg\":-7}", "\"alg\":-7},{\"type\":\"public-key\"}"), "TypeError");
		creations.put(CREATE.replace("\"alg\":-7}", "\"alg\":-7},{\"alg\":-257}"), "TypeError");
		creations.put(CREATE.replace("-7", "-257"), "NotSupportedError");
		creations.put(CREATE.replace("\"alg\":-7", "\"alg\":\"-7\""), "TypeError");
		creations.put(CREATE.replace("{\"type\":\"public-key\",\"alg\":-7}", "{\"type\":\"other\",\"alg\":-7}"), "NotSupportedError");
		creations.put(CREATE.replace(selection, selection + "\"authenticatorAttachment\":\"cross-platform\","), "NotAllowedError");
		creations.put(CREATE.replace("\"userVerification\":\"required\"", "\"userVerification\":true"), "TypeError");
		creations.put(CREATE.replace("{\"credProps\":true}", "true"), "TypeError");
		creations.put(with(CREATE, "\"hints\":\"security-key\""), "TypeError");
		creations.put(with(CREATE, "\"hints\":{}"), "TypeError");
		creations.put(with(CREATE, "\"attestation\":5"), "TypeError");
		for (String type : List.of("public-key", "other"))
			creations.put(with(CREATE, "\"excludeCredentials\":[{\"type\":\"" + type
					+ "\",\"id\":\"AQID\",\"transports\":\"usb\"}]"), "TypeError");
		creations.put(CREATE.replace("{\"ceremonyId\"", "{\"mediation\":\"silent\",\"ceremonyId\""), "NotAllowedError");
		creations.put(CREATE.replace("{\"ceremonyId\"", "{\"mediation\":\"quiet\",\"ceremonyId\""), "TypeError");
		creations.put(CREATE.replace("{\"ceremonyId\"", "{\"mediation\":\"conditional\",\"ceremonyId\""), "ConstraintError");
		for (String id : List.of("notexample.com", "ample.com", "com", "www.app.example.com", "other.example.com", "Example.com",
				"example.com.", ".example.com", "", "https://example.com"))
			creations.put(CREATE.replace("\"id\":\"example.com\"", "\"id\":\"" + id + "\""), "SecurityError");
		Map<String, String> requests = new LinkedHashMap<>();
		requests.put(GET.replace("\"rpId\":\"example.com\"", "\"rpId\":\"notexample.com\""), "SecurityError");
		requests.put(GET.replace(CHALLENGE, "*"), "EncodingError");
		requests.put("{\"publicKey\":{}}", "TypeError");
		requests.put(allowing("*"), "EncodingError");
		requests.put(GET.replace("\"rpId\"", "\"allowCredentials\":{},\"rpId\""), "TypeError");
		requests.put(GET.replace("\"rpId\"", "\"userVerification\":1,\"rpId\""), "TypeError");
		requests.put(with(GET, "\"hints\":\"security-key\""), "TypeError");
		requests.put(with(GET, "\"extensions\":\"x\""), "TypeError");
		for (String type : List.of("public-key", "other"))
			requests.put(with(GET, "\"allowCredentials\":[{\"type\":\"" + type
					+ "\",\"id\":\"AQID\",\"transports\":\"usb\"}]"), "TypeError");
		this.device.create(CREATE);
		Stream<DynamicTest> created = creations.entrySet().stream().map(entry -> DynamicTest.dynamicTest(
				entry.getValue() + " for " + entry.getKey(), () -> {
					Assertions.assertNotEquals(CREATE, entry.getKey());
					assertRefused(entry.getValue(), () -> this.device.create(entry.getKey()));
				}));
		return Stream.concat(created, requests.entrySet().stream().map(entry -> DynamicTest.dynamicTest(
				entry.getValue() + " for " + entry.getKey(),
				() -> assertRefused(entry.getValue(), () -> this.device.get(entry.getKey())))));
	}

	private static @NonNull String with(@NonNull String request, @NonNull String option) {
		return request.replace("\"challenge\"", option + ",\"challenge\"");
	}

	@Test
	void hintsAndOtherExtensionInputsDoNotChangeTheAnswer() {
		String other = "\"timeout\":\"soon\",\"attestationFormats\":\"none\",\"hints\":[\"security-key\",\"unknown\"]";
		String created = this.device.create(with(CREATE, other).replace("\"credProps\":true",
				"\"credProps\":true,\"prf\":\"x\",\"appidExclude\":\"https://example.org\""));
		Assertions.assertEquals("{\"credProps\":{\"rk\":true}}",
				JsonReader.readObject(created).find("clientExtensionResults").orElseThrow().toJson());
		String signed = this.device.get(with(GET, other + ",\"extensions\":{\"credProps\":true,\"appid\":\"https://example.org\"}"));
		Assertions.assertEquals(id(created), id(signed));
		Assertions.assertEquals("{}", JsonReader.readObject(signed).find("clientExtensionResults").orElseThrow().toJson());
	}

	@Test
	void aRefusedRequestStoresNothing() {
		assertRefused("TypeError", () -> this.device.create(CREATE.replace("{\"credProps\":true}", "true")));
		assertRefused("NotAllowedError", () -> this.device.get(GET));
	}

	@Test
	void aRequestThatNamesCredentialsIsMatchedExactly() {
		String discoverable = id(this.securityKey.create(CREATE));
		String hidden = id(this.securityKey.create(CREATE.replace("\"residentKey\":\"required\"", "\"residentKey\":\"discouraged\"")));
		Assertions.assertEquals(discoverable, id(this.securityKey.get(GET)));
		Assertions.assertEquals(hidden, id(this.securityKey.get(allowing(discoverable, hidden))));
		assertRefused("NotAllowedError", () -> this.securityKey.get(allowing(hidden).replace("public-key", "other")));
		assertRefused("NotAllowedError", () -> this.securityKey.get(allowing(hidden)
				.replace("{\"publicKey\"", "{\"mediation\":\"conditional\",\"publicKey\"")));
		String transports = allowing(hidden).replace("\"type\"", "\"transports\":[\"internal\"],\"type\"");
		assertRefused("NotAllowedError", () -> this.securityKey.get(transports));
		for (String accepted : List.of("[]", "[\"usb\",\"internal\"]"))
			Assertions.assertEquals(hidden, id(this.securityKey.get(transports.replace("[\"internal\"]", accepted))));
		assertRefused("InvalidStateError", () -> this.securityKey.create(CREATE.replace("\"challenge\"",
				"\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\"" + hidden + "\"}],\"challenge\"")));
	}

	@Test
	void theRelyingPartyIdIsTheHostOrAParentOfIt() {
		for (String id : List.of("example.com", "app.example.com"))
			Assertions.assertNotNull(this.device.create(CREATE.replace("\"id\":\"example.com\"", "\"id\":\"" + id + "\"")));
		Assertions.assertNotNull(this.device.create(CREATE.replace("\"id\":\"example.com\",", "")));
		Assertions.assertNotNull(this.device.get(GET.replace(",\"rpId\":\"example.com\"", "")));
	}

	@Test
	void theBareOptionsAreAcceptedToo() {
		String options = JsonReader.readObject(CREATE).find("publicKey").orElseThrow().toJson();
		Assertions.assertEquals(id(this.device.create(options)), id(this.device.get(GET)));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> onlyOriginsWithPasskeysAreAccepted() {
		Stream<DynamicTest> accepted = Stream.of(ORIGIN, "https://example.com:8443", "https://xn--bcher-kva.example",
				"https://localhost", "https://localhost:8443", "http://localhost", "http://localhost:8080",
				"https://1.example", "https://1.2.3.4x").map(origin -> DynamicTest.dynamicTest(origin, () ->
				Assertions.assertTrue(VirtualPasskeyDevice.fromOrigin(origin).toString().contains(origin))));
		Stream<DynamicTest> refused = Stream.of("", "http://app.example.com", "http://127.0.0.1", "http://127.0.0.1:8080",
				"https://127.0.0.1", "https://[::1]", "http://app.localhost", "https://intranet", "https://App.example.com",
				"https://app.example.com/", "https://app.example.com/login", "https://app.example.com:443",
				"http://localhost:80", "https://app.example.com:0", "https://app.example.com:65536",
				"https://user@app.example.com", "https://app.example.com.", "https://app..example.com", "https://-app.example.com",
				"https://app_1.example.com", "https://" + "a".repeat(64) + ".example.com", "app.example.com", "null", "ftp://example.com")
				.map(origin -> DynamicTest.dynamicTest("refused " + origin, () -> Assertions.assertThrows(
						IllegalArgumentException.class, () -> VirtualPasskeyDevice.withOrigin(origin))));
		return Stream.concat(accepted, refused);
	}

	@Test
	void bothEncodingsOfAKeyAgreeForShortCoordinatesToo() {
		boolean shortCoordinate = false;
		for (int attempt = 0; attempt < 5_000 && !shortCoordinate; ++attempt) {
			JsonObject response = response(this.device.create(CREATE));
			byte[] encoded = bytes(response, "publicKey");
			byte[] x = Arrays.copyOfRange(encoded, encoded.length - 64, encoded.length - 32);
			byte[] y = Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
			byte[] data = bytes(response, "authenticatorData");
			Assertions.assertArrayEquals(x, Arrays.copyOfRange(data, data.length - 67, data.length - 35));
			Assertions.assertArrayEquals(y, Arrays.copyOfRange(data, data.length - 32, data.length));
			shortCoordinate = x[0] == 0 || y[0] == 0;
		}
		Assertions.assertTrue(shortCoordinate, "About one key in 128 has a coordinate that starts with a zero byte");
	}

	@Test
	void aDeviceHoldsALimitedNumberOfPasskeys() {
		for (int user = 0; user < VirtualPasskeyDevice.MAXIMUM_PASSKEYS; ++user)
			Assertions.assertNotNull(this.device.create(withUser(user)));
		Assertions.assertEquals("This device already holds 100 passkeys. Use one device per user.", Assertions.assertThrows(
				IllegalStateException.class, () -> this.device.create(withUser(100))).getMessage());
		Assertions.assertNotNull(this.device.create(withUser(99)), "This replaces a passkey");
	}

	private static @NonNull String withUser(int user) {
		return CREATE.replace("AQID", Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{(byte) user}));
	}

	@Test
	void everySignatureOfASecurityKeyHasItsOwnCount() {
		String request = allowing(id(this.securityKey.create(CREATE)));
		Set<Integer> counters = ConcurrentHashMap.newKeySet();
		IntStream.range(0, 200).parallel().forEach(ignored ->
				Assertions.assertTrue(counters.add(counter(this.securityKey.get(request)))));
		Assertions.assertEquals(200, counters.size());
	}

	@Test
	void textThatIsNotAJsonObjectIsAMistakeInTheTest() {
		for (String text : List.of("", "[]", "{\"publicKey\":", "{\"a\":1,\"a\":2}"))
			for (Runnable call : List.<Runnable>of(() -> this.device.create(text), () -> this.device.get(text)))
				Assertions.assertThrows(IllegalArgumentException.class, call::run);
	}

	@Test
	void theDescriptionShowsNoPasskey() {
		String created = this.device.create(CREATE);
		Assertions.assertEquals("VirtualPasskeyDevice{origin=" + ORIGIN + ", passkeys=<redacted>}", this.device.toString());
		Assertions.assertFalse(this.device.toString().contains(id(created)));
	}
}
