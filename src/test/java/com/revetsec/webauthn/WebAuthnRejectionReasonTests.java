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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.testing.ScriptedWebAuthnStore;
import com.revetsec.testing.TestClock;
import com.revetsec.webauthn.TestAuthenticator.Response;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import static com.revetsec.webauthn.TestAuthenticator.BACKED_UP;
import static com.revetsec.webauthn.TestAuthenticator.BACKUP_ELIGIBLE;
import static com.revetsec.webauthn.TestAuthenticator.RESERVED;
import static com.revetsec.webauthn.TestAuthenticator.USER_PRESENT;
import static com.revetsec.webauthn.TestAuthenticator.USER_VERIFIED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_DISABLED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.BACKUP_ELIGIBILITY_CHANGED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.BROWSER_BINDING_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CEREMONY_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CEREMONY_NOT_PENDING;
import static com.revetsec.webauthn.WebAuthnRejectionReason.COUNTER_RISK;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_ALREADY_REGISTERED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_NOT_DISCOVERABLE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_REMOVED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_UNKNOWN;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CROSS_ORIGIN;
import static com.revetsec.webauthn.WebAuthnRejectionReason.MALFORMED_RESPONSE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ORIGIN_NOT_ALLOWED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.RELYING_PARTY_ID_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.SIGNATURE_INVALID;
import static com.revetsec.webauthn.WebAuthnRejectionReason.UNSUPPORTED_RESPONSE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_NOT_PRESENT;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_NOT_VERIFIED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** Each refusal reports the first check that failed, changes nothing, and leaves the ceremony usable. */
final class WebAuthnRejectionReasonTests {
	private static final String RP = "login.example.com";
	private static final String BINDING = Base64Url.encode(filled(65));
	private static final String OTHER_BINDING = Base64Url.encode(filled(99));
	private static final String PURPOSE = "transfer";
	private static final byte[] HANDLE = {4, 5, 6};
	private static final byte[] OTHER_HANDLE = {7, 8, 9};

	private final @NonNull TestClock clock = TestClock.fromInstant(Instant.parse("2026-10-09T12:00:00Z"));
	private final @NonNull ScriptedWebAuthnStore store = new ScriptedWebAuthnStore(this.clock.instant());
	private final @NonNull WebAuthnRelyingParty rp = WebAuthnRelyingParty.withRelyingPartyId(RP).relyingPartyName("Example")
			.allowedOrigins(Set.of("https://" + RP)).credentialNamespace("tenant").store(this.store)
			.stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("k",
					Base64.getEncoder().encodeToString(filled(1)))).clock(this.clock).build())
			.recoveryGate(remaining -> new WebAuthnRecoveryGate.Permit() {
				@Override public @NonNull Boolean isCurrent() { return true; }
				@Override public void close() { }
			}).clockForTesting(this.clock).build();
	private final @NonNull TestAuthenticator key = new TestAuthenticator(RP, new byte[] {1, 2, 3});

	@Test void registrationReportsEachFailedCheck() {
		Map<Consumer<Response>, WebAuthnRejectionReason> cases = new LinkedHashMap<>();
		cases.put(r -> r.type = "webauthn.get", CEREMONY_MISMATCH);
		cases.put(r -> r.challenge = Base64Url.encode(filled(50)), CEREMONY_MISMATCH);
		cases.put(r -> r.challenge = "short", MALFORMED_RESPONSE);
		cases.put(r -> r.origin = "https://example.com", ORIGIN_NOT_ALLOWED);
		cases.put(r -> r.clientExtra = ",\"topOrigin\":\"https://" + RP + "\"", CROSS_ORIGIN);
		cases.put(r -> r.clientExtra = ",\"crossOrigin\":true", CROSS_ORIGIN);
		cases.put(r -> r.clientExtra = ",\"crossOrigin\":\"false\"", MALFORMED_RESPONSE);
		cases.put(r -> r.results = "{\"credProps\":{\"rk\":false}}", CREDENTIAL_NOT_DISCOVERABLE);
		cases.put(r -> r.results = "{\"credProps\":{\"rk\":\"false\"}}", MALFORMED_RESPONSE);
		cases.put(r -> r.format = "packed", UNSUPPORTED_RESPONSE);
		cases.put(r -> r.format = "android-safetynet", UNSUPPORTED_RESPONSE);
		cases.put(r -> r.relyingPartyId = "example.com", RELYING_PARTY_ID_MISMATCH);
		cases.put(r -> r.flags &= ~USER_PRESENT, USER_NOT_PRESENT);
		cases.put(r -> r.flags &= ~USER_VERIFIED, USER_NOT_VERIFIED);
		cases.put(r -> r.flags |= RESERVED, MALFORMED_RESPONSE);
		cases.put(r -> r.flags |= BACKED_UP, MALFORMED_RESPONSE);
		cases.put(r -> r.coseAlgorithm = 0x38, UNSUPPORTED_RESPONSE); // a one-byte COSE integer follows, here -35
		cases.put(r -> r.signedExtensions("hmac-secret", 0xf5), UNSUPPORTED_RESPONSE);
		cases.put(r -> r.rawId = "AAAA", MALFORMED_RESPONSE);

		WebAuthnBrowserRequest request = beginRegistration(HANDLE);
		var stored = this.store.records();
		cases.forEach((change, reason) -> {
			Response response = this.key.registration(request);
			change.accept(response);
			assertRejected(reason, completeRegistration(request, response.json(), BINDING));
		});
		byte[] good = this.key.registration(request).json();
		assertRejected(MALFORMED_RESPONSE, completeRegistration(request, new byte[0], BINDING));
		assertRejected(MALFORMED_RESPONSE, completeRegistration(request, bytes("{}"), BINDING));
		assertRejected(MALFORMED_RESPONSE, completeRegistration(request, new byte[1 << 20], BINDING));
		assertRejected(BROWSER_BINDING_MISMATCH, completeRegistration(request, good, OTHER_BINDING));
		assertRejected(CEREMONY_NOT_PENDING, this.rp.completeRegistrationResult("not-an-id", good, BINDING));
		assertRejected(CEREMONY_NOT_PENDING,
				this.rp.completeRegistrationResult(Base64Url.encode(filled(7)), good, BINDING));
		assertEquals(stored, this.store.records());

		assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class, completeRegistration(request, good, BINDING));
		assertRejected(CEREMONY_NOT_PENDING, completeRegistration(request, good, BINDING));
	}

	@Test void aCredentialIdStaysReservedForEveryAccount() {
		register(this.key, HANDLE);
		assertRejected(CREDENTIAL_ALREADY_REGISTERED, tryRegister(this.key, HANDLE));
		assertRejected(CREDENTIAL_ALREADY_REGISTERED, tryRegister(this.key, OTHER_HANDLE));
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, this.key.credentialId));
		assertRejected(CREDENTIAL_ALREADY_REGISTERED, tryRegister(this.key, OTHER_HANDLE));
	}

	@Test void signInReportsEachFailedCheck() {
		register(this.key, HANDLE);
		register(new TestAuthenticator(RP, new byte[] {9}), OTHER_HANDLE);
		this.key.counter = 5;

		Map<Consumer<Response>, WebAuthnRejectionReason> cases = new LinkedHashMap<>();
		cases.put(r -> r.type = "webauthn.create", CEREMONY_MISMATCH);
		cases.put(r -> r.challenge = Base64Url.encode(filled(50)), CEREMONY_MISMATCH);
		cases.put(r -> r.origin = "https://login.example.com:8443", ORIGIN_NOT_ALLOWED);
		cases.put(r -> r.clientExtra = ",\"crossOrigin\":true", CROSS_ORIGIN);
		cases.put(r -> r.results = "{\"appid\":true}", UNSUPPORTED_RESPONSE);
		cases.put(r -> r.results = "{\"appid\":1}", MALFORMED_RESPONSE);
		cases.put(r -> r.relyingPartyId = "example.com", RELYING_PARTY_ID_MISMATCH);
		cases.put(r -> r.flags &= ~USER_PRESENT, USER_NOT_PRESENT);
		cases.put(r -> r.flags &= ~USER_VERIFIED, USER_NOT_VERIFIED);
		cases.put(r -> r.signedExtensions("credProtect", 0x03), UNSUPPORTED_RESPONSE);
		cases.put(r -> r.credentialId = new byte[] {42}, CREDENTIAL_UNKNOWN);
		cases.put(r -> r.handle = new byte[] {42}, CREDENTIAL_UNKNOWN);
		cases.put(r -> r.handle = OTHER_HANDLE, ACCOUNT_MISMATCH);
		cases.put(r -> r.handle = null, MALFORMED_RESPONSE);
		cases.put(r -> r.signer = new TestAuthenticator(RP, new byte[] {1}).pair, SIGNATURE_INVALID);
		cases.put(r -> r.flags |= BACKUP_ELIGIBLE, BACKUP_ELIGIBILITY_CHANGED);

		WebAuthnBrowserRequest request = beginSignIn();
		var stored = this.store.records();
		cases.forEach((change, reason) -> {
			Response response = this.key.assertion(request, HANDLE);
			change.accept(response);
			assertRejected(reason, this.rp.completeAuthenticationResult(request.getCeremonyId(), response.json(), BINDING));
		});
		byte[] good = this.key.assertion(request, HANDLE).json();
		assertRejected(MALFORMED_RESPONSE,
				this.rp.completeAuthenticationResult(request.getCeremonyId(), new byte[0], BINDING));
		assertRejected(BROWSER_BINDING_MISMATCH,
				this.rp.completeAuthenticationResult(request.getCeremonyId(), good, OTHER_BINDING));
		assertRejected(CEREMONY_NOT_PENDING, this.rp.completeAuthenticationResult("", good, BINDING));
		assertEquals(stored, this.store.records());

		assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
				this.rp.completeAuthenticationResult(request.getCeremonyId(), good, BINDING));
		assertRejected(CEREMONY_NOT_PENDING,
				this.rp.completeAuthenticationResult(request.getCeremonyId(), good, BINDING));
		assertRejected(COUNTER_RISK, signIn());
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, this.key.credentialId));
		assertRejected(CREDENTIAL_REMOVED, signIn());
	}

	@Test void reauthenticationReportsAnotherAccountOrOperation() {
		TestAuthenticator other = new TestAuthenticator(RP, new byte[] {9});
		register(this.key, HANDLE);
		register(other, OTHER_HANDLE);

		WebAuthnBrowserRequest request = beginReauthentication();
		assertRejected(ACCOUNT_MISMATCH, this.rp.completeReauthenticationResult(HANDLE, PURPOSE,
				request.getCeremonyId(), other.assertion(request, OTHER_HANDLE).json(), BINDING));
		assertRejected(ACCOUNT_MISMATCH, completeReauthentication(OTHER_HANDLE, PURPOSE, request));
		assertRejected(CEREMONY_MISMATCH, completeReauthentication(HANDLE, "withdraw", beginReauthentication()));
		assertRejected(CEREMONY_MISMATCH, completeReauthentication(HANDLE, PURPOSE, beginSignIn()));
		assertRejected(CEREMONY_MISMATCH, completeReauthentication(HANDLE, PURPOSE, beginRegistration(HANDLE)));
		assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
				completeReauthentication(HANDLE, PURPOSE, beginReauthentication()));
	}

	@Test void unknownAndDisabledAccountsAreDistinctAtEveryOperation() {
		assertRejected(CREDENTIAL_UNKNOWN, signIn());
		assertRejected(CREDENTIAL_UNKNOWN, this.rp.beginReauthenticationResult(HANDLE, PURPOSE, BINDING));

		register(this.key, HANDLE);
		WebAuthnBrowserRequest registration = beginRegistration(HANDLE);
		WebAuthnBrowserRequest reauthentication = beginReauthentication();
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, this.rp.disableAccountResult(HANDLE));
		assertRejected(ACCOUNT_DISABLED, this.rp.beginRegistrationResult(options(HANDLE), BINDING));
		assertRejected(ACCOUNT_DISABLED, this.rp.beginReauthenticationResult(HANDLE, PURPOSE, BINDING));
		assertRejected(ACCOUNT_DISABLED, completeRegistration(registration,
				new TestAuthenticator(RP, new byte[] {9}).registration(registration).json(), BINDING));
		assertRejected(ACCOUNT_DISABLED, completeReauthentication(HANDLE, PURPOSE, reauthentication));
		assertRejected(ACCOUNT_DISABLED, signIn());
	}

	@Test void anExpiredCeremonyIsNotPending() {
		register(this.key, HANDLE);
		WebAuthnBrowserRequest signIn = beginSignIn();
		WebAuthnBrowserRequest registration = beginRegistration(HANDLE);
		this.store.advance(Duration.ofHours(1));
		this.clock.advance(Duration.ofHours(1));
		assertRejected(CEREMONY_NOT_PENDING, this.rp.completeAuthenticationResult(signIn.getCeremonyId(),
				this.key.assertion(signIn, HANDLE).json(), BINDING));
		assertRejected(CEREMONY_NOT_PENDING, completeRegistration(registration,
				this.key.registration(registration).json(), BINDING));
	}

	@Test void theFirstFailedCheckIsReportedWhenSeveralFail() {
		register(this.key, HANDLE);
		this.key.counter = 5;
		assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, signIn());
		register(new TestAuthenticator(RP, new byte[] {9}), OTHER_HANDLE);

		// In check order. Each step drops the first remaining defect, so the next one is reported.
		Map<Consumer<Response>, WebAuthnRejectionReason> defects = new LinkedHashMap<>();
		defects.put(r -> r.results = "{\"appid\":true}", UNSUPPORTED_RESPONSE);
		defects.put(r -> r.type = "webauthn.create", CEREMONY_MISMATCH);
		defects.put(r -> r.origin = "https://example.com", ORIGIN_NOT_ALLOWED);
		defects.put(r -> r.clientExtra = ",\"crossOrigin\":true", CROSS_ORIGIN);
		defects.put(r -> r.challenge = Base64Url.encode(filled(50)), CEREMONY_MISMATCH);
		defects.put(r -> r.relyingPartyId = "example.com", RELYING_PARTY_ID_MISMATCH);
		defects.put(r -> r.flags &= ~USER_PRESENT, USER_NOT_PRESENT);
		defects.put(r -> r.flags &= ~USER_VERIFIED, USER_NOT_VERIFIED);
		defects.put(r -> r.handle = OTHER_HANDLE, ACCOUNT_MISMATCH);
		defects.put(r -> r.signer = new TestAuthenticator(RP, new byte[] {1}).pair, SIGNATURE_INVALID);
		defects.put(r -> r.flags |= BACKUP_ELIGIBLE, BACKUP_ELIGIBILITY_CHANGED);
		defects.put(r -> r.counter = 1, COUNTER_RISK);

		WebAuthnBrowserRequest request = beginSignIn();
		List<Consumer<Response>> changes = List.copyOf(defects.keySet());
		List<WebAuthnRejectionReason> reasons = List.copyOf(defects.values());
		for (int first = 0; first < changes.size(); first++) {
			Response response = this.key.assertion(request, HANDLE);
			changes.subList(first, changes.size()).forEach(change -> change.accept(response));
			assertRejected(reasons.get(first),
					this.rp.completeAuthenticationResult(request.getCeremonyId(), response.json(), BINDING));
		}
		// The ceremony is checked before the response.
		assertRejected(BROWSER_BINDING_MISMATCH,
				this.rp.completeAuthenticationResult(request.getCeremonyId(), bytes("{}"), OTHER_BINDING));
	}

	private static void assertRejected(@NonNull WebAuthnRejectionReason expected, @NonNull Object result) {
		WebAuthnRejectionReason reason;
		if (result instanceof WebAuthnRegistrationRequestResult.Rejected rejected) reason = rejected.getReason();
		else if (result instanceof WebAuthnRegistrationResult.Rejected rejected) reason = rejected.getReason();
		else if (result instanceof WebAuthnAuthenticationRequestResult.Rejected rejected) reason = rejected.getReason();
		else if (result instanceof WebAuthnAuthenticationResult.Rejected rejected) reason = rejected.getReason();
		else reason = assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class, result).getReason();
		assertEquals(expected, reason);
		assertFalse(result.toString().contains(reason.name()), "Rendered results stay redacted");
	}

	private static @NonNull WebAuthnRegistrationOptions options(byte @NonNull [] handle) {
		return WebAuthnRegistrationOptions.withUserHandle(handle).userName("alice").userDisplayName("Alice").build();
	}

	private @NonNull WebAuthnBrowserRequest beginRegistration(byte @NonNull [] handle) {
		return assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.rp.beginRegistrationResult(options(handle), BINDING)).getRequest();
	}

	private @NonNull WebAuthnBrowserRequest beginSignIn() {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginAuthenticationResult(BINDING)).getRequest();
	}

	private @NonNull WebAuthnBrowserRequest beginReauthentication() {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginReauthenticationResult(HANDLE, PURPOSE, BINDING)).getRequest();
	}

	private @NonNull WebAuthnRegistrationResult completeRegistration(@NonNull WebAuthnBrowserRequest request,
			byte @NonNull [] response, @NonNull String binding) {
		return this.rp.completeRegistrationResult(request.getCeremonyId(), response, binding);
	}

	private @NonNull WebAuthnRegistrationResult tryRegister(@NonNull TestAuthenticator authenticator,
			byte @NonNull [] handle) {
		WebAuthnBrowserRequest request = beginRegistration(handle);
		return completeRegistration(request, authenticator.registration(request).json(), BINDING);
	}

	private void register(@NonNull TestAuthenticator authenticator, byte @NonNull [] handle) {
		assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class, tryRegister(authenticator, handle));
	}

	private @NonNull WebAuthnAuthenticationResult signIn() {
		WebAuthnBrowserRequest request = beginSignIn();
		return this.rp.completeAuthenticationResult(request.getCeremonyId(),
				this.key.assertion(request, HANDLE).json(), BINDING);
	}

	private @NonNull WebAuthnReauthenticationResult completeReauthentication(byte @NonNull [] handle,
			@NonNull String purpose, @NonNull WebAuthnBrowserRequest request) {
		return this.rp.completeReauthenticationResult(handle, purpose, request.getCeremonyId(),
				this.key.assertion(request, HANDLE).json(), BINDING);
	}

	private static byte @NonNull [] filled(int first) {
		byte[] result = new byte[32];
		for (int i = 0; i < result.length; i++) result[i] = (byte) (first + i);
		return result;
	}

	private static byte @NonNull [] bytes(@NonNull String text) {
		return text.getBytes(StandardCharsets.UTF_8);
	}
}
