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

import com.revetsec.OperationBinding;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.testing.ScriptedWebAuthnStore;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestSealers;
import com.revetsec.webauthn.TestAuthenticator.Response;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static com.revetsec.webauthn.TestAuthenticator.USER_PRESENT;
import static com.revetsec.webauthn.TestAuthenticator.USER_VERIFIED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_DISABLED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.BROWSER_BINDING_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CEREMONY_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CEREMONY_NOT_PENDING;
import static com.revetsec.webauthn.WebAuthnRejectionReason.COUNTER_RISK;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_IS_FIRST_FACTOR;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_LIMIT_REACHED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_NOT_DISCOVERABLE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_REMOVED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_SECOND_FACTOR_ONLY;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_UNKNOWN;
import static com.revetsec.webauthn.WebAuthnRejectionReason.MALFORMED_RESPONSE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.SIGNATURE_INVALID;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_NOT_PRESENT;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_NOT_VERIFIED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_VERIFICATION_NOT_ESTABLISHED;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What each ceremony accepts. The server picks the kind at begin, so every test drives the relying party with complete,
 * correctly signed responses: a refusal is then the rule under test and not a malformed input.
 */
final class WebAuthnCeremonyKindTests {
	private static final String RP = "login.example.com";
	private static final String PURPOSE = "transfer";
	private static final OperationBinding BINDING = OperationBinding.fresh();
	private static final byte[] HANDLE = {4, 5, 6};
	private static final byte[] OTHER_HANDLE = {7, 8, 9};
	/** The passkey of an earlier sign-in, for tests that do not depend on which one it was. */
	private static final byte[] EARLIER_PASSKEY = {99};

	private final @NonNull TestClock clock = TestClock.fromInstant(Instant.parse("2026-10-09T12:00:00Z"));
	private final @NonNull ScriptedWebAuthnStore store = new ScriptedWebAuthnStore(this.clock.instant());
	private final @NonNull WebAuthnRelyingParty rp = relyingParty(WebAuthnSettings.builder().build());
	private int nextCredential = 1;
	private boolean earlierPasskeyRegistered;

	/** Every way to begin a ceremony. */
	enum Begin {
		PASSKEY, PASSKEY_UPGRADE, SECURITY_KEY, SIGN_IN, REAUTHENTICATION, SECOND_FACTOR, SECOND_FACTOR_AFTER_PASSKEY;

		boolean registers() { return this == PASSKEY || this == PASSKEY_UPGRADE || this == SECURITY_KEY; }

		@NonNull Complete matching() {
			return registers() ? Complete.REGISTRATION : Complete.valueOf(name());
		}
	}

	/** Every way to complete one. */
	enum Complete { REGISTRATION, SIGN_IN, REAUTHENTICATION, SECOND_FACTOR, SECOND_FACTOR_AFTER_PASSKEY }

	// One ceremony kind, one completion method

	@TestFactory @NonNull Stream<@NonNull DynamicTest> eachCeremonyCompletesOnlyThroughItsOwnMethodAndStaysPendingOtherwise() {
		return eachKind(this::ceremonyCompletesOnlyThroughItsOwnMethodAndStaysPendingOtherwise);
	}

	private void ceremonyCompletesOnlyThroughItsOwnMethodAndStaysPendingOtherwise(@NonNull Begin begin) {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		TestAuthenticator fresh = authenticator();
		WebAuthnBrowserRequest request = begin(begin);
		var stored = this.store.records();

		for (Complete complete : Complete.values()) {
			if (complete == begin.matching()) continue;
			Response response = complete == Complete.REGISTRATION ? fresh.registration(request) : passkey.assertion(request, HANDLE);
			assertEquals(CEREMONY_MISMATCH, reason(complete(complete, request, response)), begin + " through " + complete);
		}
		assertEquals(stored, this.store.records());

		Response response = begin.registers() ? fresh.registration(request) : passkey.assertion(request, HANDLE);
		assertNull(reason(complete(begin.matching(), request, response)));
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> eachCeremonyStatesItsOwnPresenceAndVerificationRule() {
		return eachKind(this::ceremonyStatesItsOwnPresenceAndVerificationRule);
	}

	private void ceremonyStatesItsOwnPresenceAndVerificationRule(@NonNull Begin begin) {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		boolean presence = begin != Begin.PASSKEY_UPGRADE;
		boolean verification = begin == Begin.PASSKEY || begin == Begin.SIGN_IN || begin == Begin.REAUTHENTICATION;
		for (int flags : new int[] {0, USER_PRESENT, USER_VERIFIED, USER_PRESENT | USER_VERIFIED}) {
			WebAuthnBrowserRequest request = begin(begin);
			Response response = begin.registers() ? authenticator().registration(request) : passkey.assertion(request, HANDLE);
			response.flags = (response.flags & ~(USER_PRESENT | USER_VERIFIED)) | flags;
			WebAuthnRejectionReason expected = presence && (flags & USER_PRESENT) == 0 ? USER_NOT_PRESENT
					: verification && (flags & USER_VERIFIED) == 0 ? USER_NOT_VERIFIED : null;
			assertEquals(expected, reason(complete(begin.matching(), request, response)), begin + " with flags " + flags);
		}
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyCeremonyIsSingleUseAndBoundToItsBrowserAndLifetime() {
		return eachKind(this::ceremonyIsSingleUseAndBoundToItsBrowserAndLifetime);
	}

	private void ceremonyIsSingleUseAndBoundToItsBrowserAndLifetime(@NonNull Begin begin) {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		WebAuthnBrowserRequest request = begin(begin);
		Response response = begin.registers() ? authenticator().registration(request) : passkey.assertion(request, HANDLE);
		assertEquals(BROWSER_BINDING_MISMATCH,
				reason(complete(begin.matching(), request, response, OperationBinding.fresh())));
		assertNull(reason(complete(begin.matching(), request, response)));
		assertEquals(CEREMONY_NOT_PENDING, reason(complete(begin.matching(), request, response)));

		WebAuthnBrowserRequest late = begin(begin);
		this.store.advance(Duration.ofHours(1));
		this.clock.advance(Duration.ofHours(1));
		assertEquals(CEREMONY_NOT_PENDING, reason(complete(begin.matching(), late,
				begin.registers() ? authenticator().registration(late) : passkey.assertion(late, HANDLE))));
	}

	// A security key that was registered as a second factor

	@Test void aSecondFactorKeyNeverSignsInOrReauthenticates() {
		// Presence and verification are both true, and the response names the right account.
		for (int flags : new int[] {USER_PRESENT, USER_PRESENT | USER_VERIFIED}) {
			TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, flags);
			for (Begin begin : List.of(Begin.SIGN_IN, Begin.REAUTHENTICATION)) {
				WebAuthnBrowserRequest request = begin(begin);
				var stored = this.store.records();
				assertEquals(CREDENTIAL_SECOND_FACTOR_ONLY,
						reason(complete(begin.matching(), request, key.assertion(request, HANDLE))));
				assertEquals(stored, this.store.records());
			}
			WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
			assertNull(reason(complete(Complete.SECOND_FACTOR, request, key.assertion(request, HANDLE))));
			WebAuthnBrowserRequest again = begin(Begin.SIGN_IN);
			assertEquals(CREDENTIAL_SECOND_FACTOR_ONLY,
					reason(complete(Complete.SIGN_IN, again, key.assertion(again, HANDLE))), "Use does not promote it");
		}
	}

	@Test void aSecondFactorProofNamesTheAccountTheCredentialAndTheReportedVerification() {
		TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		for (boolean verified : new boolean[] {false, true}) {
			WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
			Response response = key.assertion(request, null);
			response.flags = verified ? USER_PRESENT | USER_VERIFIED : USER_PRESENT;
			WebAuthnSecondFactor proof = assertInstanceOf(WebAuthnSecondFactorResult.Succeeded.class,
					complete(Complete.SECOND_FACTOR, request, response)).getSecondFactor();
			assertArrayEquals(HANDLE, proof.getUserHandle());
			assertArrayEquals(key.credentialId, proof.getCredentialId());
			assertEquals("tenant", proof.getCredentialNamespace());
			assertEquals(RP, proof.getRelyingPartyId());
			assertEquals(request.getCeremonyId(), proof.getCeremonyId());
			assertEquals(verified, proof.isUserVerified());
		}
	}

	@Test void aSecondFactorAcceptsAnAbsentOrMatchingUserHandleOnly() {
		TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		for (byte[] handle : new byte[][] {null, HANDLE}) {
			WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
			assertNull(reason(complete(Complete.SECOND_FACTOR, request, key.assertion(request, handle))));
		}
		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		String absent = new String(key.assertion(request, null).json(), StandardCharsets.UTF_8);
		byte[] nullHandle = absent.replace("},\"clientExtensionResults\"", ",\"userHandle\":null},\"clientExtensionResults\"")
				.getBytes(StandardCharsets.UTF_8);
		assertNull(reason(this.rp.completeSecondFactorResult(HANDLE, request.getCeremonyId(), nullHandle, BINDING)));

		WebAuthnBrowserRequest wrong = begin(Begin.SECOND_FACTOR);
		assertEquals(ACCOUNT_MISMATCH, reason(complete(Complete.SECOND_FACTOR, wrong, key.assertion(wrong, OTHER_HANDLE))));
		assertEquals(MALFORMED_RESPONSE, reason(complete(Complete.SECOND_FACTOR, wrong, key.assertion(wrong, new byte[0]))));

		// Sign-in and reauthentication still need the response to name the account.
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		for (Begin begin : List.of(Begin.SIGN_IN, Begin.REAUTHENTICATION)) {
			WebAuthnBrowserRequest unnamed = begin(begin);
			assertEquals(MALFORMED_RESPONSE, reason(complete(begin.matching(), unnamed, passkey.assertion(unnamed, null))));
		}
	}

	@Test void aSecondFactorIsRefusedForAnotherAccount() {
		TestAuthenticator own = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		TestAuthenticator foreign = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT, OTHER_HANDLE);

		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		for (byte[] handle : new byte[][] {null, HANDLE, OTHER_HANDLE})
			assertEquals(ACCOUNT_MISMATCH, reason(complete(Complete.SECOND_FACTOR, request, foreign.assertion(request, handle))));
		assertEquals(CREDENTIAL_UNKNOWN,
				reason(complete(Complete.SECOND_FACTOR, request, authenticator().assertion(request, null))));
		// The account comes from the caller's verified first factor and must be the one the ceremony was begun for.
		for (TestAuthenticator key : List.of(own, foreign))
			assertEquals(ACCOUNT_MISMATCH, reason(this.rp.completeSecondFactorResult(OTHER_HANDLE, request.getCeremonyId(),
					key.assertion(request, null).json(), BINDING)));
		Response forged = own.assertion(request, null);
		forged.signer = foreign.pair;
		assertEquals(SIGNATURE_INVALID, reason(complete(Complete.SECOND_FACTOR, request, forged)));
		assertNull(reason(complete(Complete.SECOND_FACTOR, request, own.assertion(request, null))));
	}

	@Test void aSecondFactorFollowsChangesToTheAccountDuringTheCeremony() {
		TestAuthenticator first = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		TestAuthenticator added = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, first.credentialId));
		assertEquals(CREDENTIAL_REMOVED, reason(complete(Complete.SECOND_FACTOR, request, first.assertion(request, null))));
		assertNull(reason(complete(Complete.SECOND_FACTOR, request, added.assertion(request, null))));

		WebAuthnBrowserRequest pending = begin(Begin.SECOND_FACTOR);
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, this.rp.disableAccountResult(HANDLE));
		assertEquals(ACCOUNT_DISABLED, reason(complete(Complete.SECOND_FACTOR, pending, added.assertion(pending, null))));
		assertEquals(ACCOUNT_DISABLED, reason(this.rp.beginSecondFactorResult(HANDLE, BINDING)));
	}

	@Test void aSecondFactorNeedsARegisteredCredentialAndAnAdvancingCounter() {
		registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT, OTHER_HANDLE); // another account has one
		assertEquals(CREDENTIAL_UNKNOWN, reason(this.rp.beginSecondFactorResult(HANDLE, BINDING)));
		TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		key.counter = 5;
		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		assertNull(reason(complete(Complete.SECOND_FACTOR, request, key.assertion(request, null))));
		WebAuthnBrowserRequest repeated = begin(Begin.SECOND_FACTOR);
		assertEquals(COUNTER_RISK, reason(complete(Complete.SECOND_FACTOR, repeated, key.assertion(repeated, null))));
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, key.credentialId));
		assertEquals(CREDENTIAL_UNKNOWN, reason(this.rp.beginSecondFactorResult(HANDLE, BINDING)));
	}

	@Test void anOrdinaryPasskeyAlsoServesAsASecondFactorWithoutChangingItsOwnRules() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		Response touched = passkey.assertion(request, HANDLE);
		touched.flags = USER_PRESENT;
		assertNull(reason(complete(Complete.SECOND_FACTOR, request, touched)));
		WebAuthnBrowserRequest signIn = begin(Begin.SIGN_IN);
		Response unverified = passkey.assertion(signIn, HANDLE);
		unverified.flags = USER_PRESENT;
		assertEquals(USER_NOT_VERIFIED, reason(complete(Complete.SIGN_IN, signIn, unverified)));
		assertNull(reason(complete(Complete.SIGN_IN, signIn, passkey.assertion(signIn, HANDLE))));
	}

	// A passkey that never showed user verification

	@Test void aSilentPasskeySignsInButReportsThatVerificationIsNotEstablished() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		for (int attempt = 0; attempt < 2; attempt++)
			assertFalse(signIn(passkey).isUserVerificationEstablished(), "Signing in does not establish it");
		// A second factor with verification does not establish it either.
		WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
		assertNull(reason(complete(Complete.SECOND_FACTOR, request, passkey.assertion(request, HANDLE))));
		assertFalse(signIn(passkey).isUserVerificationEstablished());

		WebAuthnBrowserRequest sensitive = begin(Begin.REAUTHENTICATION);
		assertEquals(USER_VERIFICATION_NOT_ESTABLISHED,
				reason(complete(Complete.REAUTHENTICATION, sensitive, passkey.assertion(sensitive, HANDLE))));

		String proof = sealed(signIn(passkey));
		for (int attempt = 0; attempt < 2; attempt++)
			assertInstanceOf(WebAuthnUserVerificationResult.Established.class, establish(proof));
		assertTrue(signIn(passkey).isUserVerificationEstablished());
		assertNull(reason(complete(Complete.REAUTHENTICATION, sensitive, passkey.assertion(sensitive, HANDLE))));
	}

	@Test void verificationAtRegistrationEstablishesItForAnyPasskey() {
		assertTrue(signIn(registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, USER_PRESENT | USER_VERIFIED))
				.isUserVerificationEstablished());
		assertTrue(signIn(registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED))
				.isUserVerificationEstablished());
		assertFalse(signIn(registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, USER_PRESENT))
				.isUserVerificationEstablished());
	}

	@Test void establishingVerificationFollowsTheStoredCredential() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		String proof = sealed(signIn(passkey));
		this.store.setHealthy(false);
		assertInstanceOf(WebAuthnUserVerificationResult.Unavailable.class, establish(proof));
		this.store.setHealthy(true);
		assertFalse(signIn(passkey).isUserVerificationEstablished());

		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, passkey.credentialId));
		assertEquals(CREDENTIAL_REMOVED, reason(establish(proof)));
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, this.rp.disableAccountResult(HANDLE));
		assertEquals(ACCOUNT_DISABLED, reason(establish(proof)));
	}

	@Test void establishingVerificationRefusesWhatNoSignInCouldHaveProved() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		assertEquals(CREDENTIAL_SECOND_FACTOR_ONLY, reason(establish(sealed(claimed(HANDLE, key.credentialId)))));
		assertEquals(ACCOUNT_MISMATCH, reason(this.rp.establishUserVerificationResult(
				sealed(claimed(otherAccount(), passkey.credentialId)), OTHER_HANDLE, BINDING)));
		assertEquals(CREDENTIAL_UNKNOWN,
				reason(establish(sealed(claimed(HANDLE, authenticator().credentialId)))));
		assertFalse(signIn(passkey).isUserVerificationEstablished());
	}

	/** An account with a credential of its own. */
	private byte @NonNull [] otherAccount() {
		registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED, OTHER_HANDLE);
		return OTHER_HANDLE;
	}

	@Test void aPasskeyIsNeverItsOwnSecondFactor() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		TestAuthenticator key = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		String signIn = sealed(signIn(passkey));
		WebAuthnBrowserRequest request = beginAfter(signIn);
		assertEquals(Set.of(Base64Url.encode(key.credentialId)), allowedCredentials(request));
		// The holder of the passkey can answer anyway: the browser's list is not a check.
		var stored = this.store.records();
		for (int flags : new int[] {USER_PRESENT, USER_PRESENT | USER_VERIFIED})
			for (byte[] handle : new byte[][] {null, HANDLE}) {
				Response same = passkey.assertion(request, handle);
				same.flags = flags;
				assertEquals(CREDENTIAL_IS_FIRST_FACTOR, reason(completeAfter(signIn, request, same)));
			}
		assertEquals(stored, this.store.records());

		WebAuthnSecondFactor factor = assertInstanceOf(WebAuthnSecondFactorResult.Succeeded.class,
				completeAfter(signIn, request, key.assertion(request, null))).getSecondFactor();
		assertArrayEquals(key.credentialId, factor.getCredentialId());
		assertFalse(signIn(passkey).isUserVerificationEstablished(), "Only the application records it");
	}

	@Test void aSecondFactorAfterAPasskeyNeedsAnotherCredentialOfTheSameAccount() {
		TestAuthenticator passkey = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		String signIn = sealed(signIn(passkey));
		assertEquals(CREDENTIAL_UNKNOWN, reason(this.rp.beginSecondFactorResult(signIn, BINDING)));
		TestAuthenticator foreign = registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT, OTHER_HANDLE);
		assertEquals(CREDENTIAL_UNKNOWN, reason(this.rp.beginSecondFactorResult(signIn, BINDING)));
		registered(WebAuthnRegistrationMode.SECURITY_KEY, USER_PRESENT);
		WebAuthnBrowserRequest request = beginAfter(signIn);
		assertEquals(ACCOUNT_MISMATCH, reason(completeAfter(signIn, request, foreign.assertion(request, null))));
		assertEquals(ACCOUNT_MISMATCH, reason(this.rp.completeSecondFactorResult(
				sealed(claimed(OTHER_HANDLE, passkey.credentialId)), request.getCeremonyId(),
				foreign.assertion(request, null).json(), BINDING)));
	}

	@Test void anotherPasskeyCountsAfterAPasskeyOnlyIfItsOwnVerificationIsEstablished() {
		String signIn = sealed(signIn(registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0)));
		TestAuthenticator silent = registered(WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0);
		TestAuthenticator verified = registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		WebAuthnBrowserRequest request = beginAfter(signIn);
		assertEquals(USER_VERIFICATION_NOT_ESTABLISHED,
				reason(completeAfter(signIn, request, silent.assertion(request, HANDLE))));
		assertNull(reason(completeAfter(signIn, request, verified.assertion(request, HANDLE))));
	}

	private @NonNull WebAuthnBrowserRequest beginAfter(@NonNull String signIn) {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginSecondFactorResult(signIn, BINDING)).getRequest();
	}

	private @NonNull WebAuthnSecondFactorResult completeAfter(@NonNull String signIn,
			@NonNull WebAuthnBrowserRequest request, @NonNull Response response) {
		return this.rp.completeSecondFactorResult(signIn, request.getCeremonyId(), response.json(), BINDING);
	}

	private @NonNull WebAuthnUserVerificationResult establish(@NonNull String signIn) {
		return this.rp.establishUserVerificationResult(signIn, HANDLE, BINDING);
	}

	private @NonNull String sealed(@NonNull WebAuthnAuthentication signIn) {
		return this.rp.toSealedSignIn(signIn, BINDING);
	}

	/** A sign-in that never happened. Only this package can write one down. */
	private @NonNull WebAuthnAuthentication claimed(byte @NonNull [] handle, byte @NonNull [] credentialId) {
		return new WebAuthnAuthentication("tenant", RP, handle, credentialId, false, false, false, this.clock.instant());
	}

	// Registration modes

	@Test void aRegistrationReportsItsModeAndWhetherTheUserWasVerified() {
		for (WebAuthnRegistrationMode mode : WebAuthnRegistrationMode.values())
			for (boolean verified : new boolean[] {true, false}) {
				if (mode == WebAuthnRegistrationMode.PASSKEY && !verified) continue;
				WebAuthnBrowserRequest request = begin(mode, HANDLE);
				Response response = authenticator().registration(request);
				if (!verified) response.flags &= ~USER_VERIFIED;
				WebAuthnRegistration registration = assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
						complete(Complete.REGISTRATION, request, response)).getRegistration();
				assertEquals(mode, registration.getMode());
				assertEquals(verified, registration.isUserVerifiedAtRegistration());
			}
	}

	@Test void onlyASecurityKeyMayReportThatItIsNotDiscoverable() {
		for (WebAuthnRegistrationMode mode : WebAuthnRegistrationMode.values()) {
			WebAuthnBrowserRequest request = begin(mode, HANDLE);
			Response response = authenticator().registration(request);
			response.results = "{\"credProps\":{\"rk\":false}}";
			assertEquals(mode == WebAuthnRegistrationMode.SECURITY_KEY ? null : CREDENTIAL_NOT_DISCOVERABLE,
					reason(complete(Complete.REGISTRATION, request, response)), mode.name());
		}
	}

	@Test void eachModeAsksTheBrowserForItsOwnCredential() {
		assertEquals(WebAuthnRegistrationMode.PASSKEY, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
				.userName("alice").userDisplayName("Alice").build().getMode());
		String common = "{\"rp\":{\"id\":\"login.example.com\",\"name\":\"Example\"},"
				+ "\"user\":{\"id\":\"BAUG\",\"name\":\"alice\",\"displayName\":\"Alice\"},\"challenge\":\"C\","
				+ "\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7},{\"type\":\"public-key\",\"alg\":-8},"
				+ "{\"type\":\"public-key\",\"alg\":-257}],\"timeout\":300000,\"excludeCredentials\":[],"
				+ "\"authenticatorSelection\":%s,\"attestation\":\"none\",\"extensions\":{\"credProps\":true}%s}";
		for (WebAuthnRegistrationMode mode : WebAuthnRegistrationMode.values()) {
			String expected = switch (mode) {
				case PASSKEY -> common.formatted("{\"residentKey\":\"required\",\"requireResidentKey\":true,"
						+ "\"userVerification\":\"required\"}", "");
				case PASSKEY_UPGRADE -> common.formatted("{\"residentKey\":\"required\",\"requireResidentKey\":true,"
						+ "\"userVerification\":\"preferred\"}", "");
				case SECURITY_KEY -> common.formatted("{\"authenticatorAttachment\":\"cross-platform\","
						+ "\"residentKey\":\"discouraged\",\"requireResidentKey\":false,"
						+ "\"userVerification\":\"discouraged\"}", ",\"hints\":[\"security-key\"]");
			};
			WebAuthnBrowserRequest request = begin(mode, HANDLE);
			assertEquals(expected, withoutChallenge(request));
			assertEquals("{\"ceremonyId\":\"" + request.getCeremonyId() + "\",\"publicKey\":" + request.getPublicKeyOptions().toJson()
					+ (mode == WebAuthnRegistrationMode.PASSKEY_UPGRADE ? ",\"mediation\":\"conditional\"}" : "}"),
					request.getJson());
		}
		registered(WebAuthnRegistrationMode.PASSKEY, USER_PRESENT | USER_VERIFIED);
		for (Begin begin : List.of(Begin.SIGN_IN, Begin.REAUTHENTICATION))
			assertEquals("{\"challenge\":\"C\",\"rpId\":\"login.example.com\",\"timeout\":300000,"
					+ "\"userVerification\":\"required\"}", withoutChallenge(begin(begin)));
	}

	@Test void aFullAccountIsToldThatTheLimitIsReached() {
		WebAuthnRelyingParty limited = relyingParty(WebAuthnSettings.builder().maximumExcludedCredentials(1).build());
		List<WebAuthnBrowserRequest> requests = IntStream.range(0, 2).mapToObj(ignored ->
				assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
						limited.beginRegistrationResult(options(WebAuthnRegistrationMode.PASSKEY, HANDLE), BINDING))
						.getRequest()).toList();
		WebAuthnBrowserRequest won = requests.get(0), lost = requests.get(1);
		assertNull(reason(limited.completeRegistrationResult(won.getCeremonyId(),
				authenticator().registration(won).json(), BINDING)));
		assertEquals(CREDENTIAL_LIMIT_REACHED, reason(limited.completeRegistrationResult(lost.getCeremonyId(),
				authenticator().registration(lost).json(), BINDING)));
		for (WebAuthnRegistrationMode mode : WebAuthnRegistrationMode.values())
			assertEquals(CREDENTIAL_LIMIT_REACHED, reason(limited.beginRegistrationResult(options(mode, HANDLE), BINDING)));
		assertNull(reason(limited.beginRegistrationResult(options(WebAuthnRegistrationMode.PASSKEY, OTHER_HANDLE), BINDING)));
	}

	// Transports

	@Test void aSecondFactorNamesTheTransportsTheBrowserReported() {
		String[][] cases = {
				{"[\"usb\"]", ",\"transports\":[\"usb\"]"},
				{"[\"usb\",\"nfc\",\"ble\"]", ",\"transports\":[\"ble\",\"nfc\",\"usb\"]"},
				{"[\"smart-card\",\"internal\",\"hybrid\"]", ",\"transports\":[\"hybrid\",\"internal\",\"smart-card\"]"},
				{"[]", ""},
				{"[\"usb\",\"future\"]", ""}, // a partial list could hide the only transport that works
				{"[\"future\"]", ""},
		};
		for (String[] value : cases) {
			TestAuthenticator key = authenticator();
			WebAuthnBrowserRequest enrollment = begin(WebAuthnRegistrationMode.SECURITY_KEY, HANDLE);
			Response response = key.registration(enrollment);
			response.transports = value[0];
			assertNull(reason(complete(Complete.REGISTRATION, enrollment, response)), value[0]);
			WebAuthnBrowserRequest request = begin(Begin.SECOND_FACTOR);
			String id = Base64Url.encode(key.credentialId);
			assertEquals("{\"challenge\":\"C\",\"rpId\":\"login.example.com\",\"timeout\":300000,"
					+ "\"userVerification\":\"discouraged\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"" + id
					+ "\"" + value[1] + "}]}", withoutChallenge(request));
			assertEquals("{\"ceremonyId\":\"" + request.getCeremonyId() + "\",\"publicKey\":" + request.getPublicKeyOptions().toJson() + "}", request.getJson());
			assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
					this.rp.removeCredentialResult(HANDLE, key.credentialId));
		}
	}

	@Test void aSecondFactorNamesEveryCredentialOfTheAccount() {
		assertEquals(Arrays.stream(WebAuthnRegistrationMode.values())
				.map(mode -> registered(mode, USER_PRESENT | USER_VERIFIED))
				.map(key -> Base64Url.encode(key.credentialId)).collect(Collectors.toSet()),
				allowedCredentials(begin(Begin.SECOND_FACTOR)));
	}

	private static @NonNull Set<@NonNull String> allowedCredentials(@NonNull WebAuthnBrowserRequest request) {
		var listed = (JsonArray) request.getPublicKeyOptions().find("allowCredentials").orElseThrow();
		return listed.getElements().stream()
				.map(entry -> ((JsonString) ((JsonObject) entry).find("id").orElseThrow()).getValue())
				.collect(Collectors.toSet());
	}

	// Helpers

	private static @NonNull Stream<@NonNull DynamicTest> eachKind(@NonNull Consumer<@NonNull Begin> test) {
		return Arrays.stream(Begin.values()).map(begin -> DynamicTest.dynamicTest(begin.name(), () -> test.accept(begin)));
	}

	private @NonNull WebAuthnRelyingParty relyingParty(@NonNull WebAuthnSettings settings) {
		return WebAuthnRelyingParty.withRelyingPartyId(RP).relyingPartyName("Example")
				.allowedOrigins(Set.of("https://" + RP)).credentialNamespace("tenant").store(this.store)
				.stateSealer(sealer()).recoveryGate(remaining -> new Permit())
				.settings(settings).clockForTesting(this.clock).build();
	}

	private @NonNull StateSealer sealer() {
		return StateSealer.withActiveKey(TestSealers.fixedKey("k")).clock(this.clock).build();
	}

	private static final class Permit implements WebAuthnRecoveryGate.Permit {
		@Override public @NonNull Boolean isCurrent() { return true; }
		@Override public void close() { }
	}

	private @NonNull TestAuthenticator authenticator() {
		return new TestAuthenticator(RP, new byte[] {(byte) this.nextCredential++});
	}

	private @NonNull TestAuthenticator registered(@NonNull WebAuthnRegistrationMode mode, int flags) {
		return registered(mode, flags, HANDLE);
	}

	private @NonNull TestAuthenticator registered(@NonNull WebAuthnRegistrationMode mode, int flags,
			byte @NonNull [] handle) {
		return registered(authenticator(), mode, flags, handle);
	}

	private @NonNull TestAuthenticator registered(@NonNull TestAuthenticator authenticator,
			@NonNull WebAuthnRegistrationMode mode, int flags, byte @NonNull [] handle) {
		WebAuthnBrowserRequest request = begin(mode, handle);
		Response response = authenticator.registration(request);
		response.flags = (response.flags & ~(USER_PRESENT | USER_VERIFIED)) | flags;
		assertNull(reason(complete(Complete.REGISTRATION, request, response)));
		return authenticator;
	}

	private @NonNull WebAuthnAuthentication signIn(@NonNull TestAuthenticator authenticator) {
		WebAuthnBrowserRequest request = begin(Begin.SIGN_IN);
		return assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
				complete(Complete.SIGN_IN, request, authenticator.assertion(request, HANDLE))).getAuthentication();
	}

	private static @NonNull WebAuthnRegistrationOptions options(@NonNull WebAuthnRegistrationMode mode,
			byte @NonNull [] handle) {
		return WebAuthnRegistrationOptions.withUserHandle(handle).userName("alice").userDisplayName("Alice").mode(mode).build();
	}

	private @NonNull WebAuthnBrowserRequest begin(@NonNull WebAuthnRegistrationMode mode, byte @NonNull [] handle) {
		return assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.rp.beginRegistrationResult(options(mode, handle), BINDING)).getRequest();
	}

	private @NonNull WebAuthnBrowserRequest begin(@NonNull Begin begin) {
		if (begin.registers()) return begin(WebAuthnRegistrationMode.valueOf(begin.name()), HANDLE);
		if (begin == Begin.SECOND_FACTOR_AFTER_PASSKEY && !this.earlierPasskeyRegistered) {
			registered(new TestAuthenticator(RP, EARLIER_PASSKEY), WebAuthnRegistrationMode.PASSKEY_UPGRADE, 0, HANDLE);
			this.earlierPasskeyRegistered = true;
		}
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class, switch (begin) {
			case SIGN_IN -> this.rp.beginAuthenticationResult(BINDING);
			case REAUTHENTICATION -> this.rp.beginReauthenticationResult(HANDLE, PURPOSE, BINDING);
			case SECOND_FACTOR -> this.rp.beginSecondFactorResult(HANDLE, BINDING);
			default -> this.rp.beginSecondFactorResult(earlierSignIn(BINDING), BINDING);
		}).getRequest();
	}

	private @NonNull String earlierSignIn(@NonNull OperationBinding binding) {
		return this.rp.toSealedSignIn(claimed(HANDLE, EARLIER_PASSKEY), binding);
	}

	private @NonNull Object complete(@NonNull Complete complete, @NonNull WebAuthnBrowserRequest request,
			@NonNull Response response) {
		return complete(complete, request, response, BINDING);
	}

	private @NonNull Object complete(@NonNull Complete complete, @NonNull WebAuthnBrowserRequest request,
			@NonNull Response response, @NonNull OperationBinding binding) {
		String id = request.getCeremonyId();
		return switch (complete) {
			case REGISTRATION -> this.rp.completeRegistrationResult(id, response.json(), binding);
			case SIGN_IN -> this.rp.completeAuthenticationResult(id, response.json(), binding);
			case REAUTHENTICATION -> this.rp.completeReauthenticationResult(HANDLE, PURPOSE, id, response.json(), binding);
			case SECOND_FACTOR -> this.rp.completeSecondFactorResult(HANDLE, id, response.json(), binding);
			case SECOND_FACTOR_AFTER_PASSKEY ->
					this.rp.completeSecondFactorResult(earlierSignIn(binding), id, response.json(), binding);
		};
	}

	/** The refusal, or null for an accepted call. Any other outcome fails. */
	private static @Nullable WebAuthnRejectionReason reason(@NonNull Object result) {
		if (result instanceof WebAuthnRegistrationRequestResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnRegistrationResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnAuthenticationRequestResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnAuthenticationResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnReauthenticationResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnSecondFactorResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnUserVerificationResult.Rejected value) return value.getReason();
		assertTrue(result instanceof WebAuthnRegistrationRequestResult.Prepared
				|| result instanceof WebAuthnRegistrationResult.Succeeded
				|| result instanceof WebAuthnAuthenticationRequestResult.Prepared
				|| result instanceof WebAuthnAuthenticationResult.Succeeded
				|| result instanceof WebAuthnReauthenticationResult.Succeeded
				|| result instanceof WebAuthnSecondFactorResult.Succeeded, result.getClass().getName());
		return null;
	}

	private static @NonNull String withoutChallenge(@NonNull WebAuthnBrowserRequest request) {
		String challenge = ((JsonString) request.getPublicKeyOptions().find("challenge").orElseThrow()).getValue();
		return request.getPublicKeyOptions().toJson().replace(challenge, "C");
	}
}
