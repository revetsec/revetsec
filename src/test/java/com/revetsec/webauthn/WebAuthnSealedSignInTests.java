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
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.StateUnsealResult;
import com.revetsec.internal.encoding.Base64Url;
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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_DISABLED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CEREMONY_NOT_PENDING;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_REMOVED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_UNKNOWN;
import static com.revetsec.webauthn.WebAuthnRejectionReason.SIGN_IN_NOT_PENDING;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A passkey sign-in that waits for another factor between two requests. The first node seals it; every later call goes
 * to a relying party that was built anew, as after a restart or on another node. The nodes share the store and the key.
 */
final class WebAuthnSealedSignInTests {
	private static final String RP = "login.example.com";
	private static final OperationBinding BINDING = OperationBinding.fresh();
	private static final byte[] HANDLE = {4, 5, 6};
	private static final byte[] OTHER_HANDLE = {7, 8, 9};
	private static final Duration MAXIMUM_AGE = Duration.ofMinutes(10);
	private static final String COOKIE_CONTEXT = "pending-sign-in";

	private final @NonNull TestClock clock = TestClock.fromInstant(Instant.parse("2026-10-09T12:00:00Z"));
	private final @NonNull ScriptedWebAuthnStore store = new ScriptedWebAuthnStore(this.clock.instant());
	private final @NonNull WebAuthnRelyingParty firstNode = node("tenant", RP, "k");
	private final @NonNull TestAuthenticator passkey = new TestAuthenticator(RP, new byte[] {1});
	private final @NonNull TestAuthenticator securityKey = new TestAuthenticator(RP, new byte[] {2});

	// Finishing

	@Test void aSecondNodeFinishesTheSignInAfterAPassword() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		String sealed = sealedSignIn();
		assertNull(reason(establish(sealed)));
		assertTrue(signIn().isUserVerificationEstablished());
	}

	@Test void otherNodesFinishTheSignInWithASecurityKey() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		WebAuthnBrowserRequest request = begun(sealed);
		WebAuthnSecondFactor factor = assertInstanceOf(WebAuthnSecondFactorResult.Succeeded.class,
				complete(sealed, request)).getSecondFactor();
		assertFalse(signIn().isUserVerificationEstablished(), "Only the last call records it");
		assertEquals(ACCOUNT_MISMATCH, reason(node().establishUserVerificationResult(sealed, OTHER_HANDLE, BINDING)),
				"The result names no account, so it must not confirm another one");
		assertNull(reason(node().establishUserVerificationResult(sealed, factor.getUserHandle(), BINDING)));
		assertTrue(signIn().isUserVerificationEstablished());
	}

	/** For an application that keeps its sessions in cookies. Everything comes back as text, the binding too. */
	@Test void aCookieOfTheApplicationCanHoldTheWholePendingSignIn() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String cookie = pendingCookie(sealedSignIn(), HANDLE);
		assertInstanceOf(StateUnsealResult.Rejected.class, sealer("k").unsealResult(changed(cookie), COOKIE_CONTEXT));

		String[] kept = assertInstanceOf(StateUnsealResult.Succeeded.class,
				sealer("k").unsealResult(cookie, COOKIE_CONTEXT)).getValue().split("\\.", -1);
		OperationBinding restored = OperationBinding.fromTrustedPersistence(kept[1]);
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				node().beginSecondFactorResult(kept[0], restored)).getRequest();
		assertNull(reason(node().completeSecondFactorResult(kept[0], request.getCeremonyId(),
				this.securityKey.assertion(request, null).json(), restored)));
		assertNull(reason(node().establishUserVerificationResult(kept[0], Base64.getUrlDecoder().decode(kept[2]), restored)));
		assertTrue(signIn().isUserVerificationEstablished());
	}

	private @NonNull String pendingCookie(@NonNull String sealed, byte @NonNull [] handle) {
		return sealer("k").seal(String.join(".", sealed, BINDING.toSecretString(), Base64Url.encode(handle)),
				COOKIE_CONTEXT, MAXIMUM_AGE);
	}

	@Test void aStoreOutageLeavesTheSignInPending() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		String sealed = sealedSignIn();
		this.store.setHealthy(false);
		assertInstanceOf(WebAuthnUserVerificationResult.Unavailable.class, establish(sealed));
		this.store.setHealthy(true);
		assertNull(reason(establish(sealed)));
	}

	@Test void aRotatedSealingKeyOpensTheSignInUntilItIsRetired() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		String sealed = sealedSignIn();
		WebAuthnRelyingParty rotated = node("tenant", RP, "new", "k");
		assertNull(reason(rotated.establishUserVerificationResult(sealed, HANDLE, BINDING)));
		assertEquals(SIGN_IN_NOT_PENDING, reason(node("tenant", RP, "new")
				.establishUserVerificationResult(sealed, HANDLE, BINDING)));
	}

	// Values that this sign-in did not produce

	@TestFactory @NonNull Stream<@NonNull DynamicTest> aValueThatDoesNotOpenFinishesNothing() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		Map<String, String> values = new LinkedHashMap<>();
		values.put("empty", "");
		values.put("not sealed", "AAAA");
		values.put("truncated", sealed.substring(0, sealed.length() - 4));
		values.put("extended", sealed + "AAAA");
		values.put("too long", "A".repeat(3_801));
		values.put("changed", changed(sealed));
		values.put("of another browser", this.firstNode.toSealedSignIn(signIn(), OperationBinding.fresh()));
		values.put("of another namespace", foreign("other", RP, "k"));
		values.put("of another RP ID", foreign("tenant", "example.com", "k"));
		values.put("of another key with the same ID", foreign("tenant", RP, "other"));
		values.put("sealed by the application", sealer("k").seal("AwQFBgE", sealContext(), MAXIMUM_AGE));
		return values.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(),
				() -> assertNotPending(entry.getValue(), sealed)));
	}

	private void assertNotPending(@NonNull String value, @NonNull String sealed) {
		WebAuthnBrowserRequest request = begun(sealed);
		var stored = this.store.records();
		assertEquals(SIGN_IN_NOT_PENDING, reason(establish(value)));
		assertEquals(SIGN_IN_NOT_PENDING, reason(begin(value)));
		assertEquals(SIGN_IN_NOT_PENDING, reason(complete(value, request)));
		assertEquals(stored, this.store.records());
		assertFalse(signIn().isUserVerificationEstablished());
	}

	@Test void anotherBrowserCannotUseAStolenValue() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		WebAuthnBrowserRequest request = begun(sealed);
		OperationBinding thief = OperationBinding.fresh();
		assertEquals(SIGN_IN_NOT_PENDING, reason(node().establishUserVerificationResult(sealed, HANDLE, thief)));
		assertEquals(SIGN_IN_NOT_PENDING, reason(node().beginSecondFactorResult(sealed, thief)));
		assertEquals(SIGN_IN_NOT_PENDING, reason(node().completeSecondFactorResult(sealed, request.getCeremonyId(),
				this.securityKey.assertion(request, null).json(), thief)));
		assertNull(reason(complete(sealed, request)));
	}

	@Test void aSealedSignInIsNotApplicationState() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		assertInstanceOf(StateUnsealResult.Rejected.class, sealer("k").unsealResult(sealedSignIn(), sealContext()));
	}

	/** The library's own context, so that only the type of the value separates it from application state. */
	private static @NonNull String sealContext() {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			digest.update(WebAuthnStoreKey.forNamespaceClock("tenant", RP).getStorageKey().getBytes(StandardCharsets.US_ASCII));
			return Base64Url.encode(digest.digest(Base64.getUrlDecoder().decode(BINDING.toSecretString())));
		} catch (NoSuchAlgorithmException impossible) {
			throw new AssertionError(impossible);
		}
	}

	@Test void aRelyingPartySealsOnlyItsOwnSignIns() {
		for (WebAuthnAuthentication foreign : List.of(claimed("other", RP, new byte[] {1}),
				claimed("tenant", "example.com", new byte[] {1})))
			assertThrows(IllegalArgumentException.class, () -> this.firstNode.toSealedSignIn(foreign, BINDING));
	}

	// Age

	@Test void aSealedSignInLastsTenMinutesFromTheSignInHoweverOftenItIsSealed() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		WebAuthnAuthentication signIn = signIn();
		String early = this.firstNode.toSealedSignIn(signIn, BINDING);
		advance(MAXIMUM_AGE.minusSeconds(1));
		String late = this.firstNode.toSealedSignIn(signIn, BINDING);
		WebAuthnBrowserRequest request = begun(early);
		assertNull(reason(begin(late)));

		advance(Duration.ofSeconds(1));
		String expired = this.firstNode.toSealedSignIn(signIn, BINDING);
		for (String sealed : List.of(early, late, expired)) {
			assertEquals(SIGN_IN_NOT_PENDING, reason(establish(sealed)));
			assertEquals(SIGN_IN_NOT_PENDING, reason(begin(sealed)));
			assertEquals(SIGN_IN_NOT_PENDING, reason(complete(sealed, request)), "The ceremony itself is still pending");
		}
		assertNull(reason(establish(sealedSignIn())), "A new sign-in starts a new age");
	}

	/**
	 * The fast node's worker clock cannot add time to the sign-in. Only the opening clock lags by four seconds.
	 */
	@Test void differentNodeClocksExtendTheAgeByAFewSecondsOnly() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		Instant start = this.clock.instant();
		WebAuthnRelyingParty fast = node("tenant", RP, TestClock.fromInstant(start.plusMillis(4_500)), sealer("k"));
		WebAuthnAuthentication signIn = signIn(fast);
		assertEquals(start, signIn.signedInAt());
		String sealed = fast.toSealedSignIn(signIn, BINDING);
		TestClock slow = TestClock.fromInstant(start.plus(MAXIMUM_AGE).minusSeconds(1));
		WebAuthnRelyingParty opening = node("tenant", RP, slow, sealer("k"));

		advance(MAXIMUM_AGE.plusSeconds(3));
		assertNull(reason(opening.establishUserVerificationResult(sealed, HANDLE, BINDING)));
		advance(Duration.ofSeconds(1));
		slow.advance(Duration.ofSeconds(1));
		assertEquals(SIGN_IN_NOT_PENDING, reason(opening.establishUserVerificationResult(sealed, HANDLE, BINDING)));
	}

	@Test void aNodeWithAWrongClockFinishesNothing() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		String sealed = sealedSignIn();
		TestClock slow = TestClock.fromInstant(this.clock.instant());
		advance(MAXIMUM_AGE);
		assertInstanceOf(WebAuthnUserVerificationResult.Unavailable.class, node("tenant", RP, slow, sealer("k"))
				.establishUserVerificationResult(sealed, HANDLE, BINDING));
		assertFalse(signIn().isUserVerificationEstablished());
	}

	// What happened to the account since the sign-in

	@Test void theOtherFactorMustBelongToTheAccountOfTheSignIn() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		String sealed = sealedSignIn();
		for (byte[] handle : new byte[][] {OTHER_HANDLE, {}, {4, 5}})
			assertEquals(ACCOUNT_MISMATCH, reason(node().establishUserVerificationResult(sealed, handle, BINDING)));
		assertFalse(signIn().isUserVerificationEstablished());
	}

	@Test void aRemovedPasskeyFinishesNothing() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		WebAuthnBrowserRequest request = begun(sealed);
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				node().removeCredentialResult(HANDLE, this.passkey.credentialId));
		var stored = this.store.records();
		assertEquals(CREDENTIAL_REMOVED, reason(complete(sealed, request)));
		assertEquals(CREDENTIAL_REMOVED, reason(begin(sealed)));
		assertEquals(CREDENTIAL_REMOVED, reason(establish(sealed)));
		assertEquals(stored, this.store.records());
		// The security key itself is fine after a password.
		assertNull(reason(node().beginSecondFactorResult(HANDLE, BINDING)));
	}

	@Test void aDisabledAccountFinishesNothing() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		WebAuthnBrowserRequest request = begun(sealed);
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, node().disableAccountResult(HANDLE));
		assertEquals(ACCOUNT_DISABLED, reason(complete(sealed, request)));
		assertEquals(ACCOUNT_DISABLED, reason(begin(sealed)));
		assertEquals(ACCOUNT_DISABLED, reason(establish(sealed)));
	}

	@Test void aRepeatedValueChangesNothingAndNeedsANewSecondFactor() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		register(this.securityKey, WebAuthnRegistrationMode.SECURITY_KEY);
		String sealed = sealedSignIn();
		WebAuthnBrowserRequest request = begun(sealed);
		Response response = this.securityKey.assertion(request, null);
		assertNull(reason(node().completeSecondFactorResult(sealed, request.getCeremonyId(), response.json(), BINDING)));
		assertNull(reason(establish(sealed)));
		var stored = this.store.records();
		assertEquals(CEREMONY_NOT_PENDING, reason(node().completeSecondFactorResult(sealed, request.getCeremonyId(),
				response.json(), BINDING)));
		assertNull(reason(establish(sealed)));
		assertEquals(stored, this.store.records());
	}

	// Size

	@Test void theLongestCredentialIdFitsTheDefaultSealerButNotEverySmallerOne() {
		register(this.passkey, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
		byte[] handle = new byte[64];
		WebAuthnAuthentication longest = new WebAuthnAuthentication("tenant", RP, handle, new byte[1_023], false, false,
				false, this.clock.instant());
		String sealed = this.firstNode.toSealedSignIn(longest, BINDING);
		assertTrue(sealed.length() < 2_200, () -> "Sealed length " + sealed.length());
		String cookie = pendingCookie(sealed, handle);
		assertTrue(cookie.length() < 3_000, () -> "Cookie length " + cookie.length());
		assertEquals(CREDENTIAL_UNKNOWN, reason(node().establishUserVerificationResult(sealed, handle, BINDING)));

		StateSealer small = StateSealer.withActiveKey(TestSealers.fixedKey("k")).maximumSealedLength(1_024).build();
		WebAuthnRelyingParty limited = node("tenant", RP, this.clock, small);
		assertThrows(IllegalArgumentException.class, () -> limited.toSealedSignIn(longest, BINDING));
		String shorter = limited.toSealedSignIn(claimed("tenant", RP, new byte[64]), BINDING);
		assertEquals(CREDENTIAL_UNKNOWN, reason(limited.establishUserVerificationResult(shorter, HANDLE, BINDING)));
	}

	// Helpers

	private @NonNull WebAuthnRelyingParty node() { return node("tenant", RP, "k"); }

	private @NonNull WebAuthnRelyingParty node(@NonNull String namespace, @NonNull String relyingPartyId,
			@NonNull String activeKey, @NonNull String @NonNull ... olderKeys) {
		return node(namespace, relyingPartyId, this.clock, sealer(activeKey, olderKeys));
	}

	private @NonNull WebAuthnRelyingParty node(@NonNull String namespace, @NonNull String relyingPartyId,
			@NonNull Clock nodeClock, @NonNull StateSealer sealer) {
		return WebAuthnRelyingParty.withRelyingPartyId(relyingPartyId).relyingPartyName("Example")
				.allowedOrigins(Set.of("https://" + relyingPartyId)).credentialNamespace(namespace).store(this.store)
				.stateSealer(sealer).recoveryGate(remaining -> new Permit()).clockForTesting(nodeClock).build();
	}

	/** The key "other" is another key under the ID "k". */
	private @NonNull StateSealer sealer(@NonNull String activeKey, @NonNull String @NonNull ... olderKeys) {
		if (activeKey.equals("other")) return StateSealer.withActiveKey(SealingKey.fromBase64("k",
				Base64.getEncoder().encodeToString(TestSealers.fixedKeyBytes("other")))).clock(this.clock).build();
		return StateSealer.withActiveKey(TestSealers.fixedKey(activeKey))
				.verificationKeys(Stream.of(olderKeys).map(TestSealers::fixedKey).toList()).clock(this.clock).build();
	}

	private static final class Permit implements WebAuthnRecoveryGate.Permit {
		@Override public @NonNull Boolean isCurrent() { return true; }
		@Override public void close() { }
	}

	private void advance(@NonNull Duration amount) {
		this.store.advance(amount);
		this.clock.advance(amount);
	}

	private void register(@NonNull TestAuthenticator authenticator, @NonNull WebAuthnRegistrationMode mode) {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.firstNode.beginRegistrationResult(WebAuthnRegistrationOptions.withUserHandle(HANDLE).userName("alice")
						.userDisplayName("Alice").mode(mode).build(), BINDING)).getRequest();
		Response response = authenticator.registration(request);
		if (mode == WebAuthnRegistrationMode.PASSKEY_UPGRADE) response.flags &= ~TestAuthenticator.USER_VERIFIED;
		assertNull(reason(this.firstNode.completeRegistrationResult(request.getCeremonyId(), response.json(), BINDING)));
	}

	private @NonNull WebAuthnAuthentication signIn() { return signIn(this.firstNode); }

	private @NonNull WebAuthnAuthentication signIn(@NonNull WebAuthnRelyingParty node) {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				node.beginAuthenticationResult(BINDING)).getRequest();
		return assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, node.completeAuthenticationResult(
				request.getCeremonyId(), this.passkey.assertion(request, HANDLE).json(), BINDING)).getAuthentication();
	}

	private @NonNull String sealedSignIn() { return this.firstNode.toSealedSignIn(signIn(), BINDING); }

	/** What another relying party would seal for the same account, passkey and browser. */
	private @NonNull String foreign(@NonNull String namespace, @NonNull String relyingPartyId, @NonNull String key) {
		return node(namespace, relyingPartyId, key).toSealedSignIn(
				claimed(namespace, relyingPartyId, this.passkey.credentialId), BINDING);
	}

	private @NonNull WebAuthnAuthentication claimed(@NonNull String namespace, @NonNull String relyingPartyId,
			byte @NonNull [] credentialId) {
		return new WebAuthnAuthentication(namespace, relyingPartyId, HANDLE, credentialId, false, false, false,
				this.clock.instant());
	}

	/** Flips one bit of the authentication tag. */
	private static @NonNull String changed(@NonNull String sealed) {
		byte[] bytes = Base64.getUrlDecoder().decode(sealed);
		bytes[bytes.length - 1] ^= 1;
		return Base64Url.encode(bytes);
	}

	private @NonNull WebAuthnUserVerificationResult establish(@NonNull String sealed) {
		return node().establishUserVerificationResult(sealed, HANDLE, BINDING);
	}

	private @NonNull WebAuthnAuthenticationRequestResult begin(@NonNull String sealed) {
		return node().beginSecondFactorResult(sealed, BINDING);
	}

	private @NonNull WebAuthnBrowserRequest begun(@NonNull String sealed) {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class, begin(sealed)).getRequest();
	}

	private @NonNull WebAuthnSecondFactorResult complete(@NonNull String sealed, @NonNull WebAuthnBrowserRequest request) {
		return node().completeSecondFactorResult(sealed, request.getCeremonyId(),
				this.securityKey.assertion(request, null).json(), BINDING);
	}

	/** The refusal, or null for an accepted call. Any other outcome fails. */
	private static @Nullable WebAuthnRejectionReason reason(@NonNull Object result) {
		if (result instanceof WebAuthnAuthenticationRequestResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnSecondFactorResult.Rejected value) return value.getReason();
		if (result instanceof WebAuthnUserVerificationResult.Rejected value) return value.getReason();
		assertTrue(result instanceof WebAuthnAuthenticationRequestResult.Prepared
				|| result instanceof WebAuthnRegistrationResult.Succeeded
				|| result instanceof WebAuthnSecondFactorResult.Succeeded
				|| result instanceof WebAuthnUserVerificationResult.Established, result.getClass().getName());
		return null;
	}
}
