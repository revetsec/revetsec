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
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.ScriptedWebAuthnStore;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestCoseKeys;
import com.revetsec.testing.TestSealers;
import com.revetsec.webauthn.TestAuthenticator.Response;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static com.revetsec.webauthn.TestAuthenticator.BACKED_UP;
import static com.revetsec.webauthn.TestAuthenticator.BACKUP_ELIGIBLE;
import static com.revetsec.webauthn.WebAuthnRejectionReason.ACCOUNT_DISABLED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.BACKUP_ELIGIBILITY_CHANGED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.COUNTER_RISK;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_ALREADY_REGISTERED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_LIMIT_REACHED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_REMOVED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.CREDENTIAL_SECOND_FACTOR_ONLY;
import static com.revetsec.webauthn.WebAuthnRejectionReason.PUBLIC_KEY_NOT_SUPPORTED;
import static com.revetsec.webauthn.WebAuthnRejectionReason.RELYING_PARTY_ID_MISMATCH;
import static com.revetsec.webauthn.WebAuthnRejectionReason.SIGNATURE_INVALID;
import static com.revetsec.webauthn.WebAuthnRejectionReason.USER_VERIFICATION_NOT_ESTABLISHED;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Importing credentials that another library registered. The user's authenticator is simulated, so each test can check
 * what the imported record is worth: only a completed ceremony shows that.
 */
final class WebAuthnCredentialImportTests {
	private static final String RP = "login.example.com";
	private static final OperationBinding BINDING = OperationBinding.fresh();
	private static final byte[] HANDLE = {4, 5, 6};
	private static final byte[] OTHER_HANDLE = {7, 8, 9};
	private static final byte[] ID = {1, 2, 3};

	private final @NonNull TestClock clock = TestClock.fromInstant(Instant.parse("2026-10-09T12:00:00Z"));
	private final @NonNull ScriptedWebAuthnStore store = new ScriptedWebAuthnStore(this.clock.instant());
	private final @NonNull FaultyStore faults = new FaultyStore(this.store);
	private final @NonNull WebAuthnRelyingParty rp = relyingParty(this.faults, 64);
	private final @NonNull TestAuthenticator key = new TestAuthenticator(RP, ID);

	// An imported credential works

	@Test void anImportedKeyOfEverySupportedKindSignsIn() {
		byte next = 10;
		for (String algorithm : List.of("EC", "Ed25519", "RSA")) {
			KeyPair pair = TestCoseKeys.generate(algorithm);
			List<byte[]> reversed = new ArrayList<>(TestCoseKeys.members(pair.getPublic()));
			Collections.reverse(reversed);
			for (byte[] cose : List.of(TestCoseKeys.encode(pair.getPublic()), TestCoseKeys.map(reversed))) {
				TestAuthenticator old = new TestAuthenticator(RP, new byte[] {next++}, pair);
				assertImported(passkey(old).cosePublicKey(cose));
				WebAuthnAuthentication proof = signIn(old);
				assertArrayEquals(HANDLE, proof.getUserHandle(), algorithm);
				assertArrayEquals(old.credentialId, proof.getCredentialId(), algorithm);
			}
		}
	}

	@Test void aBrowserStillHasToSendTheCanonicalKeyOrder() {
		// The relaxed order is for the application's own table only: a stored key is never an input from the page.
		List<byte[]> reversed = new ArrayList<>(TestCoseKeys.members(this.key.pair.getPublic()));
		Collections.reverse(reversed);
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.rp.beginRegistrationResult(options(), BINDING)).getRequest();
		Response response = this.key.registration(request);
		response.coseKey = TestCoseKeys.map(reversed);
		assertEquals(WebAuthnRejectionReason.MALFORMED_RESPONSE, assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
				this.rp.completeRegistrationResult(request.getCeremonyId(), response.json(), BINDING)).getReason());
	}

	@Test void userVerificationStartsAsTheOldSystemRecordedItAndOtherwiseAsNotEstablished() {
		TestAuthenticator unrecorded = new TestAuthenticator(RP, new byte[] {1});
		TestAuthenticator cleared = new TestAuthenticator(RP, new byte[] {2});
		TestAuthenticator recorded = new TestAuthenticator(RP, new byte[] {3});
		assertImported(passkey(unrecorded));
		assertImported(passkey(cleared).userVerificationEstablished(true).userVerificationEstablished(null));
		assertImported(passkey(recorded).userVerificationEstablished(true));
		for (TestAuthenticator old : List.of(unrecorded, cleared)) {
			assertFalse(signIn(old).isUserVerificationEstablished());
			assertEquals(USER_VERIFICATION_NOT_ESTABLISHED, reauthenticate(old));
			assertInstanceOf(WebAuthnUserVerificationResult.Established.class,
					this.rp.establishUserVerificationResult(this.rp.toSealedSignIn(signIn(old), BINDING), HANDLE, BINDING));
			assertNull(reauthenticate(old));
		}
		assertTrue(signIn(recorded).isUserVerificationEstablished());
		assertNull(reauthenticate(recorded));
	}

	@Test void aKeyImportedAsASecondFactorNeverSignsIn() {
		// Recorded user verification does not make it more than a second factor.
		assertImported(passkey(this.key).mode(WebAuthnRegistrationMode.SECURITY_KEY)
				.userVerificationEstablished(true).transports(List.of("usb", "nfc")));
		assertEquals(CREDENTIAL_SECOND_FACTOR_ONLY, reason(trySignIn(this.key, 0)));
		assertEquals(CREDENTIAL_SECOND_FACTOR_ONLY, reauthenticate(this.key));
		WebAuthnBrowserRequest request = beginSecondFactor();
		assertTrue(request.getJson().contains("\"transports\":[\"nfc\",\"usb\"]"), request.getJson());
		assertInstanceOf(WebAuthnSecondFactorResult.Succeeded.class, this.rp.completeSecondFactorResult(HANDLE,
				request.getCeremonyId(), this.key.assertion(request, null).json(), BINDING));
	}

	@Test void unknownOrMissingTransportsLeaveTheChoiceToTheBrowser() {
		byte next = 1;
		for (List<String> names : Arrays.asList(null, List.<String>of(), List.of("usb", "future")))
			assertImported(passkey(new TestAuthenticator(RP, new byte[] {next++})).transports(names));
		WebAuthnBrowserRequest request = beginSecondFactor();
		assertEquals(3, ((JsonArray) request.getPublicKeyOptions().find("allowCredentials").orElseThrow())
				.getElements().stream().filter(entry -> ((JsonObject) entry).find("transports").isEmpty()).count());
	}

	@Test void aCredentialOfAnotherRelyingPartyIdIsStoredButNeverWorks() {
		TestAuthenticator foreign = new TestAuthenticator(RP, ID);
		assertImported(passkey(foreign));
		WebAuthnBrowserRequest request = beginSignIn();
		Response response = foreign.assertion(request, HANDLE);
		response.relyingPartyId = "example.com";
		assertEquals(RELYING_PARTY_ID_MISMATCH, reason(complete(request, response)));
	}

	// The signature counter and the backup flags

	@Test void theImportedCounterIsTheFloorForTheNextUse() {
		long[][] cases = {{0, 0, 1}, {0, 5, 1}, {1, 1, 0}, {1, 2, 1}, {7, 0, 0}, {0xffff_fffeL, 0xffff_ffffL, 1},
				{0xffff_ffffL, 0xffff_ffffL, 0}, {0xffff_ffffL, 0, 0}};
		byte next = 1;
		for (long[] value : cases) {
			TestAuthenticator old = new TestAuthenticator(RP, new byte[] {next++});
			assertImported(passkey(old).signatureCounter(value[0]));
			old.counter = (int) value[1];
			assertEquals(value[2] == 1 ? null : COUNTER_RISK, reason(trySignIn(old, 0)), Arrays.toString(value));
		}
	}

	@Test void unknownBackupEligibilityIsLearnedFromTheFirstValidUseAndThenFixed() {
		for (int first : new int[] {0, BACKUP_ELIGIBLE, BACKUP_ELIGIBLE | BACKED_UP}) {
			TestAuthenticator old = new TestAuthenticator(RP, new byte[] {(byte) (first + 1)});
			assertImported(passkey(old).signatureCounter(3L));
			int other = first == 0 ? BACKUP_ELIGIBLE : 0;

			// Neither a wrong signature nor a refused counter decides it.
			WebAuthnBrowserRequest forged = beginSignIn();
			Response wrong = old.assertion(forged, HANDLE);
			wrong.flags |= other;
			wrong.signer = this.key.pair;
			assertEquals(SIGNATURE_INVALID, reason(complete(forged, wrong)));
			old.counter = 3;
			assertEquals(COUNTER_RISK, reason(trySignIn(old, other)));

			old.counter = 4;
			WebAuthnAuthentication proof = assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
					trySignIn(old, first)).getAuthentication();
			assertEquals(first != 0, proof.isBackupEligible());
			assertEquals((first & BACKED_UP) != 0, proof.isBackedUp());
			old.counter = 5;
			assertEquals(BACKUP_ELIGIBILITY_CHANGED, reason(trySignIn(old, other)));
			assertNull(reason(trySignIn(old, first & BACKUP_ELIGIBLE)));
		}
	}

	@Test void establishingUserVerificationKeepsBackupEligibilityUnknown() {
		assertImported(passkey(this.key));
		String signIn = this.rp.toSealedSignIn(new WebAuthnAuthentication("tenant", RP, HANDLE, ID, false, false, false,
				this.clock.instant()), BINDING);
		assertInstanceOf(WebAuthnUserVerificationResult.Established.class,
				this.rp.establishUserVerificationResult(signIn, HANDLE, BINDING));
		assertNull(reason(trySignIn(this.key, BACKUP_ELIGIBLE)));
		assertEquals(BACKUP_ELIGIBILITY_CHANGED, reason(trySignIn(this.key, 0)));
	}

	@Test void recordedBackupEligibilityMustMatchTheAuthenticator() {
		for (boolean eligible : new boolean[] {false, true}) {
			TestAuthenticator old = new TestAuthenticator(RP, new byte[] {(byte) (eligible ? 1 : 2)});
			assertImported(passkey(old).backupEligible(eligible).backedUp(eligible));
			assertEquals(BACKUP_ELIGIBILITY_CHANGED, reason(trySignIn(old, eligible ? 0 : BACKUP_ELIGIBLE)));
			assertNull(reason(trySignIn(old, eligible ? BACKUP_ELIGIBLE : 0)));
		}
	}

	// An import only adds

	@Test void aRepeatedImportChangesNothing() {
		assertImported(passkey(this.key).signatureCounter(9L).transports(List.of("usb")));
		this.key.counter = 20;
		signIn(this.key);
		var stored = this.store.records();
		// A later export can carry older or newer facts; the record here has moved on and wins.
		for (WebAuthnCredentialImport.Builder row : List.of(passkey(this.key), passkey(this.key).signatureCounter(50L),
				passkey(this.key).backupEligible(true).backedUp(true), passkey(this.key).userVerificationEstablished(true),
				passkey(this.key).transports(List.of("nfc")), passkey(this.key).aaguid(new UUID(1, 2)))) {
			assertInstanceOf(WebAuthnCredentialImportResult.AlreadyPresent.class, this.rp.importCredentialResult(row.build()));
			assertEquals(stored, this.store.records());
		}
		assertEquals(COUNTER_RISK, reason(trySignIn(this.key, 0)));
	}

	@Test void anotherAccountKeyOrUseNeverReplacesARegisteredCredential() {
		register(this.key);
		TestAuthenticator other = new TestAuthenticator(RP, new byte[] {9});
		assertImported(passkey(other));
		TestAuthenticator second = new TestAuthenticator(RP, new byte[] {10});
		assertImported(passkey(second).mode(WebAuthnRegistrationMode.SECURITY_KEY));
		var stored = this.store.records();
		for (TestAuthenticator registered : List.of(this.key, other)) {
			assertRejected(CREDENTIAL_ALREADY_REGISTERED, passkey(registered, OTHER_HANDLE));
			assertRejected(CREDENTIAL_ALREADY_REGISTERED,
					passkey(registered).cosePublicKey(TestCoseKeys.encode(second.pair.getPublic())));
			assertRejected(CREDENTIAL_ALREADY_REGISTERED, passkey(registered).mode(WebAuthnRegistrationMode.SECURITY_KEY));
		}
		// Above all, no import turns a second factor into a passkey.
		assertRejected(CREDENTIAL_ALREADY_REGISTERED, passkey(second));
		assertEquals(stored, this.store.records());
		for (TestAuthenticator registered : List.of(this.key, other)) signIn(registered);
	}

	@Test void aRemovedCredentialCannotComeBack() {
		assertImported(passkey(this.key));
		assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class, this.rp.removeCredentialResult(HANDLE, ID));
		var stored = this.store.records();
		assertRejected(CREDENTIAL_REMOVED, passkey(this.key));
		assertRejected(CREDENTIAL_REMOVED, passkey(this.key, OTHER_HANDLE));
		assertEquals(stored, this.store.records());
		assertEquals(CREDENTIAL_REMOVED, reason(trySignIn(this.key, 0)));
	}

	@Test void aDisabledAccountAcceptsNoImport() {
		assertImported(passkey(this.key));
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, this.rp.disableAccountResult(HANDLE));
		assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, this.rp.disableAccountResult(OTHER_HANDLE));
		var stored = this.store.records();
		assertRejected(ACCOUNT_DISABLED, passkey(this.key));
		assertRejected(ACCOUNT_DISABLED, passkey(new TestAuthenticator(RP, new byte[] {9})));
		assertRejected(ACCOUNT_DISABLED, passkey(new TestAuthenticator(RP, new byte[] {9}), OTHER_HANDLE));
		assertEquals(stored, this.store.records());
	}

	@Test void anImportKeepsTheCredentialLimitOfTheAccount() {
		WebAuthnRelyingParty limited = relyingParty(this.store, 2);
		List<TestAuthenticator> keys = List.of(this.key, new TestAuthenticator(RP, new byte[] {9}));
		for (TestAuthenticator old : keys) assertInstanceOf(WebAuthnCredentialImportResult.Imported.class,
				limited.importCredentialResult(passkey(old).build()));
		TestAuthenticator third = new TestAuthenticator(RP, new byte[] {10});
		assertEquals(CREDENTIAL_LIMIT_REACHED, assertInstanceOf(WebAuthnCredentialImportResult.Rejected.class,
				limited.importCredentialResult(passkey(third).build())).getReason());
		for (TestAuthenticator old : keys) assertInstanceOf(WebAuthnCredentialImportResult.AlreadyPresent.class,
				limited.importCredentialResult(passkey(old).build()));
		assertInstanceOf(WebAuthnCredentialImportResult.Imported.class,
				limited.importCredentialResult(passkey(third, OTHER_HANDLE).build()));
	}

	@Test void aKeyOfAnotherKindIsReportedBeforeTheStoreIsRead() {
		this.store.setHealthy(false);
		byte[] good = TestCoseKeys.encode(this.key.pair.getPublic());
		byte[] es384 = good.clone();
		es384[4] = 0x22;
		for (byte[] unusable : new byte[][] {{1}, {(byte) 0xa0}, es384, this.key.pair.getPublic().getEncoded(),
				Arrays.copyOf(good, good.length + 1), Arrays.copyOf(good, good.length - 1), new byte[1_024]})
			assertRejected(PUBLIC_KEY_NOT_SUPPORTED, passkey(this.key).cosePublicKey(unusable));
		assertInstanceOf(WebAuthnCredentialImportResult.Unavailable.class,
				this.rp.importCredentialResult(passkey(this.key).build()));
		assertEquals(0, this.faults.reads - 1, "Only the usable key reached the store");
	}

	// One commit, whatever happens to it

	@Test void theFirstImportWritesEveryRecordOrNone() {
		this.faults.nextCommit = WebAuthnStoreCommitResult.CAPACITY;
		assertInstanceOf(WebAuthnCredentialImportResult.Unavailable.class,
				this.rp.importCredentialResult(passkey(this.key).build()));
		assertEquals(Set.of(), this.store.records().keySet());
		assertImported(passkey(this.key));
		assertEquals(Set.of(WebAuthnStoreKey.Kind.NAMESPACE_CLOCK, WebAuthnStoreKey.Kind.ACCOUNT_FENCE,
				WebAuthnStoreKey.Kind.ACCOUNT_CREDENTIAL_INDEX, WebAuthnStoreKey.Kind.CREDENTIAL),
				this.store.records().keySet().stream().map(WebAuthnStoreKey::getKind).collect(Collectors.toSet()));
		assertEquals(4, this.store.records().size());
		assertEquals(2, this.faults.commits);
	}

	@Test void anUncertainImportIsSettledByRunningItAgain() {
		this.faults.nextCommit = WebAuthnStoreCommitResult.UNKNOWN;
		assertInstanceOf(WebAuthnCredentialImportResult.Indeterminate.class,
				this.rp.importCredentialResult(passkey(this.key).build()));
		assertEquals(Set.of(), this.store.records().keySet());
		assertImported(passkey(this.key));

		TestAuthenticator second = new TestAuthenticator(RP, new byte[] {9});
		this.faults.unknownAfterCommit = true;
		assertInstanceOf(WebAuthnCredentialImportResult.Indeterminate.class,
				this.rp.importCredentialResult(passkey(second).build()));
		assertInstanceOf(WebAuthnCredentialImportResult.AlreadyPresent.class,
				this.rp.importCredentialResult(passkey(second).build()));
		signIn(second);

		TestAuthenticator third = new TestAuthenticator(RP, new byte[] {10});
		this.faults.afterCommit = () -> this.store.setHealthy(false);
		assertInstanceOf(WebAuthnCredentialImportResult.ReconciliationRequired.class,
				this.rp.importCredentialResult(passkey(third).build()));
		this.store.setHealthy(true);
		assertInstanceOf(WebAuthnCredentialImportResult.AlreadyPresent.class,
				this.rp.importCredentialResult(passkey(third).build()));
	}

	@Test void anImportThatLosesARaceReadsAgain() {
		// The same credential ID is registered by its user in between, with another key.
		TestAuthenticator registered = new TestAuthenticator(RP, ID);
		this.faults.afterRead = () -> register(registered);
		assertRejected(CREDENTIAL_ALREADY_REGISTERED, passkey(this.key));
		signIn(registered);

		// Another row of the same account is imported in between: both are kept.
		TestAuthenticator first = new TestAuthenticator(RP, new byte[] {20});
		TestAuthenticator second = new TestAuthenticator(RP, new byte[] {21});
		this.faults.afterRead = () -> assertImported(passkey(second));
		assertImported(passkey(first));
		assertEquals(3, assertInstanceOf(WebAuthnCredentialListResult.Listed.class,
				this.rp.listCredentialsResult(HANDLE)).getCredentialIds().size());
		signIn(first);
		signIn(second);

		// Removal wins over an import that started before it.
		this.faults.afterRead = () -> assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
				this.rp.removeCredentialResult(HANDLE, first.credentialId));
		assertRejected(CREDENTIAL_REMOVED, passkey(first));
	}

	@Test void recordsThatContradictEachOtherAreNotRepaired() {
		assertImported(passkey(this.key));
		for (WebAuthnStoreKey.Kind lost : List.of(WebAuthnStoreKey.Kind.ACCOUNT_FENCE,
				WebAuthnStoreKey.Kind.ACCOUNT_CREDENTIAL_INDEX, WebAuthnStoreKey.Kind.CREDENTIAL,
				WebAuthnStoreKey.Kind.NAMESPACE_CLOCK)) {
			var remaining = new HashMap<>(this.store.records());
			remaining.keySet().removeIf(entry -> entry.getKind() == lost);
			ScriptedWebAuthnStore damaged = new ScriptedWebAuthnStore(this.clock.instant());
			damaged.seedClosedMigration(remaining);
			assertInstanceOf(WebAuthnCredentialImportResult.Unavailable.class,
					relyingParty(damaged, 64).importCredentialResult(passkey(this.key).build()), lost.name());
			assertEquals(remaining, damaged.records());
		}
	}

	// What an import may contain

	@Test void eachFieldHasItsOwnBounds() {
		assertThrows(NullPointerException.class, () -> passkey(this.key).mode(null).build());
		assertThrows(NullPointerException.class, () -> passkey(this.key).credentialId(null).build());
		assertThrows(NullPointerException.class, () -> passkey(this.key).cosePublicKey(null).build());
		assertThrows(IllegalArgumentException.class, () -> passkey(this.key).mode(WebAuthnRegistrationMode.PASSKEY_UPGRADE));
		for (int length : new int[] {0, 65}) assertThrows(IllegalArgumentException.class,
				() -> WebAuthnCredentialImport.withUserHandle(new byte[length]));
		for (int length : new int[] {0, 1_024}) assertThrows(IllegalArgumentException.class,
				() -> passkey(this.key).credentialId(new byte[length]));
		for (int length : new int[] {0, 1_025}) assertThrows(IllegalArgumentException.class,
				() -> passkey(this.key).cosePublicKey(new byte[length]));
		for (long counter : new long[] {-1, 0x1_0000_0000L}) assertThrows(IllegalArgumentException.class,
				() -> passkey(this.key).signatureCounter(counter));
		assertThrows(IllegalArgumentException.class, () -> passkey(this.key).backedUp(true).build());
		assertThrows(IllegalArgumentException.class,
				() -> passkey(this.key).backupEligible(false).backedUp(true).build());
		assertThrows(IllegalArgumentException.class,
				() -> passkey(this.key).transports(Collections.nCopies(17, "usb")));
		assertThrows(IllegalArgumentException.class, () -> passkey(this.key).transports(List.of("u".repeat(65))));

		byte[] handle = new byte[64];
		byte[] id = new byte[1_023];
		WebAuthnCredentialImport largest = passkey(this.key, handle).credentialId(id)
				.transports(Collections.nCopies(16, "u".repeat(64))).build();
		handle[0] = 1;
		id[0] = 1;
		assertEquals(0, largest.getUserHandle()[0]);
		assertEquals(0, largest.getCredentialId()[0]);
		assertInstanceOf(WebAuthnCredentialImportResult.Imported.class, this.rp.importCredentialResult(largest));
	}

	@Test void anImportReturnsWhatTheRowSaidAndPrintsNone() {
		UUID model = new UUID(1, 2);
		WebAuthnCredentialImport full = passkey(this.key).signatureCounter(7L).backupEligible(true).backedUp(true)
				.userVerificationEstablished(true).aaguid(model).transports(List.of("usb")).build();
		assertEquals(WebAuthnRegistrationMode.PASSKEY, full.getMode());
		assertArrayEquals(TestCoseKeys.encode(this.key.pair.getPublic()), full.getCosePublicKey());
		assertEquals(7L, full.getSignatureCounter());
		assertEquals(Optional.of(true), full.isBackupEligible());
		assertTrue(full.isBackedUp());
		assertTrue(full.isUserVerificationEstablished());
		assertEquals(Optional.of(model), full.getAaguid());
		assertEquals(List.of("usb"), full.getTransports());
		assertEquals("WebAuthnCredentialImport{credential=<redacted>}", full.toString());

		WebAuthnCredentialImport bare = passkey(this.key).signatureCounter(null).backupEligible(null).backedUp(null)
				.userVerificationEstablished(null).aaguid(new UUID(0, 0)).transports(null).build();
		assertEquals(0L, bare.getSignatureCounter());
		assertEquals(Optional.empty(), bare.isBackupEligible());
		assertFalse(bare.isBackedUp());
		assertFalse(bare.isUserVerificationEstablished());
		assertEquals(Optional.empty(), bare.getAaguid());
		assertEquals(List.of(), bare.getTransports());
		assertEquals("WebAuthnCredentialImport.Builder{<redacted>}", passkey(this.key).toString());
	}

	// Helpers

	private @NonNull WebAuthnRelyingParty relyingParty(@NonNull WebAuthnStore store, int limit) {
		return WebAuthnRelyingParty.withRelyingPartyId(RP).relyingPartyName("Example")
				.allowedOrigins(Set.of("https://" + RP)).credentialNamespace("tenant").store(store)
				.stateSealer(StateSealer.withActiveKey(TestSealers.fixedKey("k")).clock(this.clock).build())
				.recoveryGate(remaining -> new Permit())
				.settings(WebAuthnSettings.builder().maximumExcludedCredentials(limit).build())
				.clockForTesting(this.clock).build();
	}

	private static WebAuthnCredentialImport.@NonNull Builder passkey(@NonNull TestAuthenticator old) {
		return passkey(old, HANDLE);
	}

	private static WebAuthnCredentialImport.@NonNull Builder passkey(@NonNull TestAuthenticator old,
			byte @NonNull [] handle) {
		return WebAuthnCredentialImport.withUserHandle(handle).mode(WebAuthnRegistrationMode.PASSKEY)
				.credentialId(old.credentialId).cosePublicKey(TestCoseKeys.encode(old.pair.getPublic()));
	}

	private void assertImported(WebAuthnCredentialImport.@NonNull Builder row) {
		WebAuthnCredentialImportResult result = this.rp.importCredentialResult(row.build());
		assertInstanceOf(WebAuthnCredentialImportResult.Imported.class, result,
				() -> result instanceof WebAuthnCredentialImportResult.Rejected rejected ? rejected.getReason().name() : "");
	}

	private void assertRejected(@NonNull WebAuthnRejectionReason expected, WebAuthnCredentialImport.@NonNull Builder row) {
		assertEquals(expected, assertInstanceOf(WebAuthnCredentialImportResult.Rejected.class,
				this.rp.importCredentialResult(row.build())).getReason());
	}

	private static @NonNull WebAuthnRegistrationOptions options() {
		return WebAuthnRegistrationOptions.withUserHandle(HANDLE).userName("alice").userDisplayName("Alice").build();
	}

	private void register(@NonNull TestAuthenticator authenticator) {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
				this.rp.beginRegistrationResult(options(), BINDING)).getRequest();
		assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class, this.rp.completeRegistrationResult(
				request.getCeremonyId(), authenticator.registration(request).json(), BINDING));
	}

	private @NonNull WebAuthnBrowserRequest beginSignIn() {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginAuthenticationResult(BINDING)).getRequest();
	}

	private @NonNull WebAuthnBrowserRequest beginSecondFactor() {
		return assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginSecondFactorResult(HANDLE, BINDING)).getRequest();
	}

	private @NonNull WebAuthnAuthenticationResult complete(@NonNull WebAuthnBrowserRequest request,
			@NonNull Response response) {
		return this.rp.completeAuthenticationResult(request.getCeremonyId(), response.json(), BINDING);
	}

	private @NonNull WebAuthnAuthenticationResult trySignIn(@NonNull TestAuthenticator old, int backupFlags) {
		WebAuthnBrowserRequest request = beginSignIn();
		Response response = old.assertion(request, HANDLE);
		response.flags |= backupFlags;
		return complete(request, response);
	}

	private @NonNull WebAuthnAuthentication signIn(@NonNull TestAuthenticator old) {
		return assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, trySignIn(old, 0)).getAuthentication();
	}

	private static @Nullable WebAuthnRejectionReason reason(@NonNull WebAuthnAuthenticationResult result) {
		if (result instanceof WebAuthnAuthenticationResult.Rejected rejected) return rejected.getReason();
		assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class, result);
		return null;
	}

	private @Nullable WebAuthnRejectionReason reauthenticate(@NonNull TestAuthenticator old) {
		WebAuthnBrowserRequest request = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginReauthenticationResult(HANDLE, "transfer", BINDING)).getRequest();
		WebAuthnReauthenticationResult result = this.rp.completeReauthenticationResult(HANDLE, "transfer",
				request.getCeremonyId(), old.assertion(request, HANDLE).json(), BINDING);
		if (result instanceof WebAuthnReauthenticationResult.Rejected rejected) return rejected.getReason();
		assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class, result);
		return null;
	}

	private static final class Permit implements WebAuthnRecoveryGate.Permit {
		@Override public @NonNull Boolean isCurrent() { return true; }
		@Override public void close() { }
	}

	/** Interferes with one read or commit; the test owns the order of events, so no thread or wait is needed. */
	private static final class FaultyStore implements WebAuthnStore {
		private final @NonNull WebAuthnStore target;
		private @Nullable WebAuthnStoreCommitResult nextCommit;
		private @Nullable Runnable afterRead;
		private @Nullable Runnable afterCommit;
		private boolean unknownAfterCommit;
		private int reads;
		private int commits;

		private FaultyStore(@NonNull WebAuthnStore target) { this.target = target; }

		@Override public @NonNull WebAuthnStoreReadResult read(@NonNull Set<@NonNull WebAuthnStoreKey> keys,
				@NonNull Duration budget) {
			this.reads++;
			WebAuthnStoreReadResult result = this.target.read(keys, budget);
			Runnable action = this.afterRead;
			this.afterRead = null;
			if (action != null) action.run();
			return result;
		}

		@Override public @NonNull WebAuthnStoreCommitReceipt compareAndCommit(@NonNull WebAuthnStoreWrite write,
				@NonNull Duration budget) {
			this.commits++;
			WebAuthnStoreCommitResult refusal = this.nextCommit;
			this.nextCommit = null;
			if (refusal != null) return refusal == WebAuthnStoreCommitResult.UNKNOWN
					? WebAuthnStoreCommitReceipt.unknownInstance() : WebAuthnStoreCommitReceipt.fromRefusal(refusal);
			WebAuthnStoreCommitReceipt result = this.target.compareAndCommit(write, budget);
			Runnable action = this.afterCommit;
			this.afterCommit = null;
			if (action != null) action.run();
			if (!this.unknownAfterCommit) return result;
			this.unknownAfterCommit = false;
			return WebAuthnStoreCommitReceipt.unknownInstance();
		}
	}
}
