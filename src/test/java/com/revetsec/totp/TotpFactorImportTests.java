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

package com.revetsec.totp;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.crypto.TotpPrimitives;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import javax.annotation.concurrent.NotThreadSafe;
import java.lang.reflect.Field;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static com.revetsec.totp.TotpRejectionReason.ALREADY_ENROLLED;
import static com.revetsec.totp.TotpRejectionReason.ENROLLMENT_CONFLICT;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Imports of authenticator-app secrets from another system. */
final class TotpFactorImportTests {
	private static final String NAMESPACE = "accounts";
	private static final String EPOCH = "epoch";
	private static final String ACCOUNT = "account-1";
	private static final String BROWSER = "browser";
	private static final String LOGIN = "login";
	private static final Instant START = Instant.ofEpochSecond(1_700_000_010);

	private final Fixture fixture = new Fixture();

	@Test void anImportedSecretSignsInOnceTheOldSystemsCodesHaveExpired() throws GeneralSecurityException {
		byte[] secret = secret(20);
		TotpFactor factor = imported(secret);
		assertEquals(ACCOUNT, factor.getAccountId());
		assertEquals(NAMESPACE, factor.getCredentialNamespace());
		assertEquals(EPOCH, factor.getRecoveryEpoch());
		assertEquals(START, factor.getEnrolledAt());

		// The old system accepts one step of tolerance, so these three codes may have been used there.
		for (int delta : List.of(-1, 0, 1)) {
			Fixture fresh = new Fixture();
			assertInstanceOf(TotpFactorImportResult.Imported.class, fresh.totp.importFactorResult(row(secret).build()));
			assertEquals(TotpRejectionReason.INVALID_CODE, fresh.refused(fresh.code(secret, delta)));
		}
		this.fixture.advance(30);
		assertEquals(TotpRejectionReason.INVALID_CODE, this.fixture.refused(this.fixture.code(secret, 0)));
		TotpVerification proof = assertInstanceOf(TotpVerificationResult.Succeeded.class,
				this.fixture.totp.verifyResult(ACCOUNT, this.fixture.code(secret, 1), LOGIN)).getVerification();
		assertEquals(factor.getFactorId(), proof.getFactorId());
	}

	@Test void anImportGivesNoProofAndNoRecoveryCodes() {
		TotpFactor factor = imported(secret(20));
		TotpStatus status = this.fixture.status();
		assertEquals(factor.getFactorId(), status.getActiveFactor().orElseThrow().getFactorId());
		assertTrue(status.getPendingEnrollment().isEmpty());
		assertEquals(0, status.getRemainingRecoveryCodeCount());
		assertInstanceOf(RecoveryCodeUseResult.Rejected.class, this.fixture.totp.consumeRecoveryCodeResult(ACCOUNT,
				TotpPrimitives.recoveryCode(new byte[16]), LOGIN));

		RecoveryCodes codes = assertInstanceOf(RecoveryCodeRotationResult.Succeeded.class,
				this.fixture.totp.rotateRecoveryCodesResult(ACCOUNT, factor.getFactorId(),
						status.getRecoveryBatchId().orElseThrow())).getRecoveryCodes();
		assertEquals(10, codes.getCodes().size());
		assertInstanceOf(RecoveryCodeUseResult.Succeeded.class,
				this.fixture.totp.consumeRecoveryCodeResult(ACCOUNT, codes.getCodes().get(0), LOGIN));
	}

	@Test void anActiveFactorIsNeverReplaced() throws GeneralSecurityException {
		byte[] enrolled = this.fixture.enroll();
		byte[] before = this.fixture.accountBytes();
		assertEquals(ALREADY_ENROLLED, rejected(row(secret(20))));
		assertEquals(ALREADY_ENROLLED, rejected(row(Arrays.copyOf(enrolled, 16))));
		assertEquals(ALREADY_ENROLLED, rejected(row(Arrays.copyOf(enrolled, 21))));
		assertArrayEquals(before, this.fixture.accountBytes());
	}

	@Test void theSameSecretIsAlreadyPresentAndKeepsItsUsedStepAndRecoveryCodes() throws GeneralSecurityException {
		byte[] enrolled = this.fixture.enroll();
		byte[] before = this.fixture.accountBytes();
		TotpFactor present = assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class,
				this.fixture.totp.importFactorResult(row(enrolled).build())).getFactor();
		assertEquals(this.fixture.status().getActiveFactor().orElseThrow().getFactorId(), present.getFactorId());
		assertArrayEquals(before, this.fixture.accountBytes());
		assertEquals(10, this.fixture.status().getRemainingRecoveryCodeCount());

		this.fixture.advance(30);
		String code = this.fixture.code(enrolled, 0);
		assertInstanceOf(TotpVerificationResult.Succeeded.class, this.fixture.totp.verifyResult(ACCOUNT, code, LOGIN));
		assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class,
				this.fixture.totp.importFactorResult(row(enrolled).build()));
		assertEquals(TotpRejectionReason.INVALID_CODE, this.fixture.refused(code));
	}

	@Test void aPendingEnrollmentIsKept() throws GeneralSecurityException {
		TotpEnrollment pending = this.fixture.begin(null);
		byte[] chosen = decoded(pending.getManualEntryKey());
		byte[] before = this.fixture.accountBytes();
		assertEquals(ENROLLMENT_CONFLICT, rejected(row(secret(20))));
		assertEquals(ENROLLMENT_CONFLICT, rejected(row(chosen)));
		assertArrayEquals(before, this.fixture.accountBytes());

		this.fixture.advance(300);
		assertInstanceOf(TotpFactorImportResult.Imported.class,
				this.fixture.totp.importFactorResult(row(secret(20)).build()));
	}

	@Test void theUserCanReplaceOrRemoveAnImportedFactor() throws GeneralSecurityException {
		byte[] secret = secret(64);
		TotpFactor factor = imported(secret);
		TotpEnrollment replacement = this.fixture.begin(factor.getFactorId());
		assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class,
				this.fixture.totp.importFactorResult(row(secret).build()));
		TotpFactor current = assertInstanceOf(TotpEnrollmentResult.Succeeded.class,
				this.fixture.totp.confirmEnrollmentResult(ACCOUNT, replacement.getEnrollmentId(),
						this.fixture.code(decoded(replacement.getManualEntryKey()), 0), BROWSER)).getFactor();
		assertEquals(ALREADY_ENROLLED, rejected(row(secret)));
		assertInstanceOf(TotpFactorRemovalResult.Succeeded.class,
				this.fixture.totp.removeFactorResult(ACCOUNT, current.getFactorId()));
	}

	@Test void anImportKeepsTheFailedAttemptsOfTheAccount() throws GeneralSecurityException {
		for (int attempt = 0; attempt < 5; attempt++)
			assertEquals(TotpRejectionReason.NOT_ENROLLED, this.fixture.refused("000000"));
		byte[] secret = secret(20);
		imported(secret);
		this.fixture.advance(60);
		assertInstanceOf(TotpVerificationResult.Throttled.class,
				this.fixture.totp.verifyResult(ACCOUNT, this.fixture.code(secret, 0), LOGIN));
	}

	@Test void aCodeCheckThatBeganBeforeTheImportFails() {
		byte[] secret = secret(20);
		this.fixture.store.afterNextCommit = () -> imported(secret);
		assertEquals(TotpRejectionReason.REJECTED, this.fixture.refused("000000"));
	}

	@Test void shortSecretsNeedTheirOwnPermission() throws GeneralSecurityException {
		for (int length : List.of(10, 15)) {
			assertThrows(IllegalArgumentException.class, () -> row(secret(length)).build());
			assertThrows(IllegalArgumentException.class,
					() -> row(secret(length)).allowShortSecret(true).allowShortSecret(null).build());
		}
		for (int length : List.of(0, 1, 9))
			assertThrows(IllegalArgumentException.class, () -> row(secret(length)).allowShortSecret(true).build());
		assertThrows(IllegalArgumentException.class, () -> row(secret(65)));
		assertThrows(IllegalArgumentException.class,
				() -> TotpFactorImport.withAccountId(ACCOUNT).base32Secret(TotpPrimitives.base32(secret(65))));

		for (int length : List.of(10, 15, 16, 20, 64)) {
			Fixture fresh = new Fixture();
			assertInstanceOf(TotpFactorImportResult.Imported.class,
					fresh.totp.importFactorResult(row(secret(length)).allowShortSecret(length < 16).build()));
			fresh.advance(60);
			assertInstanceOf(TotpVerificationResult.Succeeded.class,
					fresh.totp.verifyResult(ACCOUNT, fresh.code(secret(length), 0), LOGIN));
		}
	}

	@Test void base32TextIsReadAsAuthenticatorAppsReadIt() {
		// RFC 4648, section 10.
		for (List<String> vector : List.of(List.of("f", "MY======"), List.of("fo", "MZXQ===="),
				List.of("foo", "MZXW6==="), List.of("foob", "MZXW6YQ="), List.of("fooba", "MZXW6YTB"),
				List.of("foobar", "MZXW6YTBOI======"))) {
			byte[] expected = vector.get(0).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
			String text = vector.get(1);
			String bare = text.replace("=", "");
			for (String accepted : List.of(text, bare, text.toLowerCase(java.util.Locale.ROOT),
					" " + String.join(" ", text.split("(?<=\\G.{4})")) + " "))
				assertArrayEquals(expected, TotpPrimitives.decodeBase32(accepted), accepted);
			if (!text.equals(bare)) for (String refused : List.of(bare + "=".repeat(9 - bare.length() % 8), "=" + text,
					text + "A", bare.substring(0, 1) + "=" + bare.substring(1)))
				assertNull(TotpPrimitives.decodeBase32(refused), refused);
		}
		// Leftover bits that do not fill a byte are dropped.
		assertArrayEquals(new byte[] {'f'}, TotpPrimitives.decodeBase32("MZ"));
		assertArrayEquals(new byte[] {'f', 'o', 'o'}, TotpPrimitives.decodeBase32("MZXW7"));
		for (String refused : List.of("", " ", "=", "========", "M", "MZX", "MZXW6Y", "MZXW6YTBM", "MZXW6YTB========",
				"MZXW6YT1", "MZXW6YT0", "MZXW6YT8", "MZXW6YT-", "MZXW-6YTB", "MZXW\t6YTB", "MZXW6YT\u0131", "\uFF2DZXW6YTB"))
			assertNull(TotpPrimitives.decodeBase32(refused), refused);
	}

	@Test void base32AndRawFormsImportTheSameSecret() throws GeneralSecurityException {
		byte[] secret = secret(20);
		imported(secret);
		String text = TotpPrimitives.base32(secret);
		for (String form : List.of(text, text.toLowerCase(java.util.Locale.ROOT), text.replaceAll("(.{4})", "$1 ")))
			assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class, this.fixture.totp.importFactorResult(
					TotpFactorImport.withAccountId(ACCOUNT).base32Secret(form).build()));
		for (String refused : List.of("", "not base32!", text + " ".repeat(257 - text.length()), "A".repeat(264),
				"\u0410".repeat(26))) {
			IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
					() -> TotpFactorImport.withAccountId(ACCOUNT).base32Secret(refused));
			assertEquals("Invalid Base32 TOTP secret", failure.getMessage());
		}
		assertNotNull(TotpFactorImport.withAccountId(ACCOUNT).base32Secret(text + " ".repeat(256 - text.length())).build());
	}

	@Test void theLaterSecretWinsAndNothingIsShared() {
		byte[] source = secret(20);
		byte[] kept = source.clone();
		TotpFactorImport.Builder builder = row(secret(32)).secret(source);
		Arrays.fill(source, (byte) 0);
		TotpFactorImport first = builder.build();
		TotpFactorImport second = builder.base32Secret(TotpPrimitives.base32(secret(16))).build();
		assertArrayEquals(kept, first.copySecret());
		assertArrayEquals(secret(16), second.copySecret());
		assertTrue(first.isSecret(kept));
		assertFalse(first.isSecret(secret(16)));
		Arrays.fill(first.copySecret(), (byte) 0);
		assertArrayEquals(kept, first.copySecret());

		assertEquals(ACCOUNT, first.getAccountId());
		assertEquals("TotpFactorImport{<redacted>}", first.toString());
		assertEquals("TotpFactorImport.Builder{<redacted>}", builder.toString());
		for (TotpFactorImport.Builder missing : List.of(TotpFactorImport.withAccountId(ACCOUNT),
				row(kept).secret(null), row(kept).base32Secret(null)))
			assertThrows(NullPointerException.class, missing::build);
		for (String account : List.of("", "a".repeat(1025), "bad\uD800"))
			assertThrows(IllegalArgumentException.class, () -> TotpFactorImport.withAccountId(account));
	}

	@Test void aReplacedSecretIsWiped() throws ReflectiveOperationException {
		TotpFactorImport.Builder builder = row(secret(20));
		Field field = TotpFactorImport.Builder.class.getDeclaredField("secret");
		field.setAccessible(true);
		byte[] first = (byte[]) field.get(builder);
		byte[] second = (byte[]) field.get(builder.base32Secret(TotpPrimitives.base32(secret(32))));
		assertArrayEquals(new byte[20], first);
		assertArrayEquals(secret(32), second);
		assertNull(field.get(builder.secret(null)));
		assertArrayEquals(new byte[32], second);
	}

	@Test void anImportWithAnUnknownOutcomeCanRunAgain() {
		TotpFactorImport row = row(secret(20)).build();
		this.fixture.store.afterNextCommit = () -> { throw new IllegalStateException("Lost answer"); };
		assertInstanceOf(TotpFactorImportResult.Indeterminate.class, this.fixture.totp.importFactorResult(row));
		byte[] stored = this.fixture.accountBytes();
		assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class, this.fixture.totp.importFactorResult(row));
		assertArrayEquals(stored, this.fixture.accountBytes());

		Fixture lost = new Fixture();
		lost.store.beforeNextCommit = () -> { throw new IllegalStateException("Lost write"); };
		assertInstanceOf(TotpFactorImportResult.Indeterminate.class, lost.totp.importFactorResult(row));
		assertInstanceOf(TotpFactorImportResult.Imported.class, lost.totp.importFactorResult(row));
	}

	@Test void anImportWhoseAdmissionEndsIsReportedAsDone() {
		TotpFactorImport row = row(secret(20)).build();
		this.fixture.store.afterNextCommit = () -> this.fixture.open = false;
		assertInstanceOf(TotpFactorImportResult.ReconciliationRequired.class, this.fixture.totp.importFactorResult(row));
		assertEquals(TotpUnavailableReason.ADMISSION_CLOSED, assertInstanceOf(TotpFactorImportResult.Unavailable.class,
				this.fixture.totp.importFactorResult(row)).getReason());
		this.fixture.open = true;
		assertInstanceOf(TotpFactorImportResult.AlreadyPresent.class, this.fixture.totp.importFactorResult(row));
	}

	@Test void anImportThatLosesARaceReadsAgain() {
		this.fixture.store.beforeNextCommit = () -> this.fixture.begin(null);
		assertEquals(ENROLLMENT_CONFLICT, rejected(row(secret(20))));

		Fixture other = new Fixture();
		other.store.beforeNextCommit = () -> assertInstanceOf(TotpFactorImportResult.Imported.class,
				other.totp.importFactorResult(row(secret(32)).build()));
		assertEquals(ALREADY_ENROLLED, assertInstanceOf(TotpFactorImportResult.Rejected.class,
				other.totp.importFactorResult(row(secret(20)).build())).getReason());
	}

	@Test void anImportNeedsAnInitializedNamespaceAndFreeCapacity() {
		Fixture empty = new Fixture(false, 1);
		assertEquals(TotpUnavailableReason.NAMESPACE_NOT_INITIALIZED, assertInstanceOf(
				TotpFactorImportResult.Unavailable.class, empty.totp.importFactorResult(row(secret(20)).build())).getReason());
		assertInstanceOf(TotpNamespaceInitializationResult.Initialized.class, empty.totp.initializeNamespaceResult());
		assertEquals(TotpUnavailableReason.CAPACITY_REFUSED, assertInstanceOf(
				TotpFactorImportResult.Unavailable.class, empty.totp.importFactorResult(row(secret(20)).build())).getReason());
		assertInstanceOf(TotpStatusResult.Absent.class, empty.totp.getStatusResult(ACCOUNT));
	}

	@Test void outcomesShowNothingSecret() {
		TotpFactorImportResult result = this.fixture.totp.importFactorResult(row(secret(20)).build());
		assertEquals("TotpFactorImportResult{<redacted>}", result.toString());
		assertNotEquals(0, this.fixture.accountBytes().length);
	}

	private @NonNull TotpFactor imported(byte @NonNull [] secret) {
		return assertInstanceOf(TotpFactorImportResult.Imported.class,
				this.fixture.totp.importFactorResult(row(secret).build())).getFactor();
	}

	private @NonNull TotpRejectionReason rejected(TotpFactorImport.@NonNull Builder row) {
		return assertInstanceOf(TotpFactorImportResult.Rejected.class,
				this.fixture.totp.importFactorResult(row.build())).getReason();
	}

	private static TotpFactorImport.@NonNull Builder row(byte @NonNull [] secret) {
		return TotpFactorImport.withAccountId(ACCOUNT).secret(secret);
	}

	private static byte @NonNull [] secret(int length) {
		byte[] secret = new byte[length];
		for (int index = 0; index < length; index++) secret[index] = (byte) (index * 7 + length);
		return secret;
	}

	private static byte @NonNull [] decoded(@NonNull String base32) {
		byte[] secret = TotpPrimitives.decodeBase32(base32);
		if (secret == null) throw new AssertionError("Not Base32");
		return secret;
	}

	@NotThreadSafe
	private static final class Fixture {
		private @NonNull Instant now = START;
		private boolean open = true;
		private final @NonNull ScriptedTotpStore authority;
		private final @NonNull Hooks store;
		private final @NonNull TotpAuthenticator totp;

		private Fixture() { this(true, 16); }

		private Fixture(boolean initialize, int entries) {
			this.authority = new ScriptedTotpStore(NAMESPACE, EPOCH, START, entries, 1_000_000L);
			this.store = new Hooks(this.authority);
			byte[] key = new byte[32];
			Arrays.fill(key, (byte) 5); key[0] = 1;
			this.totp = TotpAuthenticator.withIssuer("Example").credentialNamespace(NAMESPACE).recoveryEpoch(EPOCH)
					.store(this.store).clock(new Clock() {
						@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
						@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
						@Override public @NonNull Instant instant() { return Fixture.this.now; }
					}).recoveryGate((context, budget) -> !this.open ? null : new TotpRecoveryGate.Permit() {
						@Override public @NonNull Boolean isCurrent() { return Fixture.this.open; }
						@Override public void close() { }
					}).stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("key",
							Base64.getEncoder().encodeToString(key))).build()).build();
			if (initialize) assertInstanceOf(TotpNamespaceInitializationResult.Initialized.class,
					this.totp.initializeNamespaceResult());
		}

		private void advance(long seconds) {
			this.now = this.now.plusSeconds(seconds);
			this.authority.advance(Duration.ofSeconds(seconds));
		}

		private @NonNull String code(byte @NonNull [] secret, int delta) throws GeneralSecurityException {
			return TotpPrimitives.hotp(secret, this.now.getEpochSecond() / 30 + delta, "HmacSHA1", 6);
		}

		private @NonNull TotpRejectionReason refused(@NonNull String code) {
			return assertInstanceOf(TotpVerificationResult.Rejected.class,
					this.totp.verifyResult(ACCOUNT, code, LOGIN)).getReason();
		}

		private @NonNull TotpEnrollment begin(@Nullable String replacing) {
			return assertInstanceOf(TotpEnrollmentRequestResult.Prepared.class, this.totp.beginEnrollmentResult(
					TotpEnrollmentOptions.withAccountId(ACCOUNT).accountName("person").replacingFactorId(replacing).build(),
					BROWSER)).getEnrollment();
		}

		private byte @NonNull [] enroll() throws GeneralSecurityException {
			TotpEnrollment pending = begin(null);
			byte[] secret = decoded(pending.getManualEntryKey());
			assertInstanceOf(TotpEnrollmentResult.Succeeded.class, this.totp.confirmEnrollmentResult(ACCOUNT,
					pending.getEnrollmentId(), code(secret, 0), BROWSER));
			return secret;
		}

		private @NonNull TotpStatus status() {
			return assertInstanceOf(TotpStatusResult.Present.class, this.totp.getStatusResult(ACCOUNT)).getStatus();
		}

		private byte @NonNull [] accountBytes() {
			TotpStoreKey key = TotpStoreKey.forAccount(NAMESPACE, EPOCH, ACCOUNT);
			TotpStoreEntry entry = assertInstanceOf(TotpStoreReadResult.Available.class,
					this.authority.read(Set.of(key), Duration.ofSeconds(1))).getSnapshot().getEntry(key);
			return assertInstanceOf(TotpStoreEntry.Present.class, entry).getRecord().getSealedBytes();
		}
	}

	/** Runs one action before or after the next commit. */
	@NotThreadSafe
	private static final class Hooks implements TotpStore {
		private final @NonNull TotpStore delegate;
		private @Nullable Runnable beforeNextCommit;
		private @Nullable Runnable afterNextCommit;

		private Hooks(@NonNull TotpStore delegate) { this.delegate = delegate; }

		@Override public @NonNull TotpStoreReadResult read(@NonNull Set<@NonNull TotpStoreKey> keys,
				@NonNull Duration budget) {
			return this.delegate.read(keys, budget);
		}

		@Override public @NonNull TotpStoreCommitReceipt compareAndCommit(@NonNull TotpStoreWrite write,
				@NonNull Duration budget) {
			Runnable before = this.beforeNextCommit;
			Runnable after = this.afterNextCommit;
			this.beforeNextCommit = null;
			this.afterNextCommit = null;
			if (before != null) before.run();
			TotpStoreCommitReceipt receipt = this.delegate.compareAndCommit(write, budget);
			if (after != null) after.run();
			return receipt;
		}
	}
}
