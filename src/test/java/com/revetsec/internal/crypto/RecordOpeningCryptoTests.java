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

package com.revetsec.internal.crypto;

import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Map;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Restricted authenticated record paths; old opening semantics remain separately pinned by existing KATs. */
final class RecordOpeningCryptoTests {
	private static final Instant EXPIRY = Instant.parse("2026-10-29T12:00:00Z");
	private static final Instant PERMANENT = Instant.ofEpochSecond(Instant.MAX.getEpochSecond());
	private static final String ID = Base64Url.encode(new byte[32]);
	private static final String STORAGE = "revetsec:as:1:" + ID + ":ISSUER_STATE:" + ID;
	private static final String CONTEXT = "revetsec/as-record/v2:" + STORAGE;

	@Test
	void ordinaryMetadataOpenRetainsExactExpiryAndRefusesAtEquality() throws Exception {
		StateSealer sealer = sealer();
		String sealed = SealedStateAccess.get().seal(sealer, SealedStateType.AS_RECORD, "payload", CONTEXT, EXPIRY);
		try (AuthenticatedRecord opened = SealedStateAccess.get().openRecord(sealer, SealedStateType.AS_RECORD,
				sealed, CONTEXT, fixed(EXPIRY.minusNanos(1)))) {
			assertEquals("payload", opened.getPlaintext());
			assertEquals(EXPIRY, opened.getNotAfter());
		}
		UnsealException failure = assertThrows(UnsealException.class, () -> SealedStateAccess.get().openRecord(sealer,
				SealedStateType.AS_RECORD, sealed, CONTEXT, fixed(EXPIRY)));
		assertEquals(UnsealException.Kind.EXPIRED, failure.getKind());
		assertEquals(UnsealException.Kind.EXPIRED, assertThrows(UnsealException.class,
				() -> SealedStateAccess.get().unseal(sealer, SealedStateType.AS_RECORD, sealed, CONTEXT,
						fixed(EXPIRY))).getKind());
	}

	@Test
	void webauthnMetadataUsesOnlyItsCurrentDomainAndCeilingExpiry() throws Exception {
		StateSealer sealer = sealer();
		String context = "revetsec/wa-record/v2:" + ID + ":record:1:1:0";
		String sealed = SealedStateAccess.get().seal(sealer, SealedStateType.WEBAUTHN_RECORD,
				"AA", context, EXPIRY.plusNanos(1));
		try (AuthenticatedRecord opened = SealedStateAccess.get().openRecord(sealer,
				SealedStateType.WEBAUTHN_RECORD, sealed, context, fixed(EXPIRY.plusSeconds(1).minusNanos(1)))) {
			assertEquals(EXPIRY.plusSeconds(1), opened.getNotAfter());
			assertEquals("AA", opened.getPlaintext());
		}
		assertEquals(UnsealException.Kind.EXPIRED, assertThrows(UnsealException.class, () -> SealedStateAccess.get()
				.openRecord(sealer, SealedStateType.WEBAUTHN_RECORD, sealed, context, fixed(EXPIRY.plusSeconds(1)))).getKind());
		String removed = "revetsec/wa-record/v1:" + ID + ":record:1:1:0";
		String retired = SealedStateAccess.get().seal(sealer, SealedStateType.WEBAUTHN_RECORD, "AA", removed, EXPIRY);
		assertThrows(IllegalArgumentException.class, () -> SealedStateAccess.get().openRecord(sealer,
				SealedStateType.WEBAUTHN_RECORD, retired, removed, fixed(EXPIRY.minusSeconds(1))));
	}

	@Test
	void permanentFenceOpeningRequiresExactEncryptedSentinelAndOnlyNewFenceAddresses() throws Exception {
		StateSealer sealer = sealer();
		for (String kind : Set.of("ISSUER_STATE", "SUBJECT_STATE")) {
			String context = "revetsec/as-record/v2:revetsec:as:1:" + ID + ":" + kind + ":" + ID;
			String sealed = SealedStateAccess.get().seal(sealer, SealedStateType.AS_RECORD, "fence", context, PERMANENT);
			try (AuthenticatedRecord opened = SealedStateAccess.get().openPermanentFence(sealer, sealed, context)) {
				assertEquals(PERMANENT, opened.getNotAfter());
				assertEquals("fence", opened.getPlaintext());
			}
			String finite = SealedStateAccess.get().seal(sealer, SealedStateType.AS_RECORD,
					"fence", context, PERMANENT.minusSeconds(1));
			assertInvalid(() -> SealedStateAccess.get().openPermanentFence(sealer, finite, context));
		}
		String old = CONTEXT.replace("/v2:", "/v1:");
		assertThrows(IllegalArgumentException.class, () -> SealedStateAccess.get().openPermanentFence(sealer, "x", old));
		String code = CONTEXT.replace("ISSUER_STATE", "CODE");
		assertThrows(IllegalArgumentException.class, () -> SealedStateAccess.get().openPermanentFence(sealer, "x", code));
	}

	@Test
	void permanentFenceAddressGrammarRejectsEveryIndependentComponent() {
		StateSealer sealer = sealer(); byte[] otherBytes = new byte[32]; otherBytes[0] = 1;
		String other = Base64Url.encode(otherBytes), prefix = "revetsec/as-record/v2:";
		for (String address : List.of(
			"revetsec:as:1", "other:as:1:" + ID + ":ISSUER_STATE:" + ID,
			"revetsec:other:1:" + ID + ":ISSUER_STATE:" + ID,
			"revetsec:as:2:" + ID + ":ISSUER_STATE:" + ID,
			"revetsec:as:1:" + ID + ":CODE:" + ID,
			"revetsec:as:1:" + "A".repeat(42) + ":SUBJECT_STATE:" + ID,
			"revetsec:as:1:" + ID + ":SUBJECT_STATE:" + "A".repeat(42),
			"revetsec:as:1:" + "!".repeat(43) + ":SUBJECT_STATE:" + ID,
			"revetsec:as:1:" + ID + ":ISSUER_STATE:" + other))
			assertThrows(IllegalArgumentException.class,
				() -> SealedStateAccess.get().openPermanentFence(sealer, "untrusted", prefix + address), address);
	}

	@Test
	void authenticatedRecordFrameGrammarAndRuntimeFailuresAreUniformlyInvalid() throws Exception {
		byte[] master = new byte[32]; SealerV1.Key key = SealerV1.Key.fromMasterKey("k", master);
		String sealed = SealerV1.seal(key, SealedStateType.AS_RECORD, CONTEXT, EXPIRY.getEpochSecond(),
			"payload".getBytes(StandardCharsets.UTF_8), new byte[16], new byte[12]);
		byte[] authentic = Base64Url.decode(sealed);
		byte[] version = authentic.clone(); version[0] = 2;
		byte[] zeroKey = authentic.clone(); zeroKey[1] = 0;
		byte[] longKey = authentic.clone(); longKey[1] = 65;
		byte[] truncatedKey = Arrays.copyOf(authentic, SealerV1.FIXED_OVERHEAD + 1); truncatedKey[1] = 64;
		byte[] invalidKey = authentic.clone(); invalidKey[2] = '/';
		for (byte[] malformed : List.of(Arrays.copyOf(authentic, SealerV1.FIXED_OVERHEAD), version, zeroKey, longKey, truncatedKey, invalidKey))
			assertInvalid(() -> SealerV1.openRecord(Base64Url.encode(malformed), 3800, Map.of("k", key),
				SealedStateType.AS_RECORD, CONTEXT, EXPIRY.minusSeconds(1)));
		assertThrows(IllegalArgumentException.class, () -> SealerV1.openRecord(sealed, 0, Map.of("k", key),
			SealedStateType.AS_RECORD, CONTEXT, EXPIRY.minusSeconds(1)));
		Map<String,SealerV1.Key> throwingKeys = new java.util.AbstractMap<>() {
			@Override public @NonNull Set<@NonNull Entry<@NonNull String,SealerV1.@NonNull Key>> entrySet() {
				throw new IllegalStateException("synthetic");
			}
		};
		assertInvalid(() -> SealerV1.openRecord(sealed, 3800, throwingKeys, SealedStateType.AS_RECORD,
			CONTEXT, EXPIRY.minusSeconds(1)));
		Arrays.fill(master, (byte) 0);
	}

	@Test
	void ownedPlaintextIsErasedAndClosedHolderCannotBeReused() throws Exception {
		StateSealer sealer = sealer();
		String sealed = SealedStateAccess.get().seal(sealer, SealedStateType.AS_RECORD, "private", CONTEXT, EXPIRY);
		AuthenticatedRecord opened = SealedStateAccess.get().openRecord(sealer, SealedStateType.AS_RECORD,
				sealed, CONTEXT, fixed(EXPIRY.minusSeconds(1)));
		Field field = AuthenticatedRecord.class.getDeclaredField("plaintext"); field.setAccessible(true);
		byte[] retained = (byte[]) field.get(opened);
		assertTrue(retained.length > 0);
		assertFalse(opened.toString().contains("private"));
		opened.close(); opened.close();
		assertArrayEquals(new byte[retained.length], retained);
		assertThrows(IllegalStateException.class, opened::getPlaintext);
		assertThrows(IllegalStateException.class, opened::getNotAfter);
	}

	@Test
	void authenticatedMalformedUtf8AndUnrepresentableExpiryAreRejected() throws Exception {
		byte[] master = new byte[32];
		for (int i = 0; i < master.length; i++) master[i] = (byte) i;
		SealerV1.Key key = SealerV1.Key.fromMasterKey("k", master);
		String malformed = SealerV1.seal(key, SealedStateType.AS_RECORD, CONTEXT, EXPIRY.getEpochSecond(),
				new byte[]{(byte) 0xc0, (byte) 0xaf}, new byte[16], new byte[12]);
		assertInvalid(() -> SealerV1.openRecord(malformed, 3800, Map.of("k", key), SealedStateType.AS_RECORD,
				CONTEXT, EXPIRY.minusSeconds(1)));
		String impossible = SealerV1.seal(key, SealedStateType.AS_RECORD, CONTEXT, Long.MAX_VALUE,
				"{}".getBytes(StandardCharsets.UTF_8), new byte[16], new byte[12]);
		assertInvalid(() -> SealerV1.openRecord(impossible, 3800, Map.of("k", key), SealedStateType.AS_RECORD,
				CONTEXT, EXPIRY.minusSeconds(1)));
		String beforeInstant = SealerV1.seal(key, SealedStateType.AS_RECORD, CONTEXT, Long.MIN_VALUE,
				"{}".getBytes(StandardCharsets.UTF_8), new byte[16], new byte[12]);
		assertInvalid(() -> SealerV1.openRecord(beforeInstant, 3800, Map.of("k", key), SealedStateType.AS_RECORD,
				CONTEXT, EXPIRY.minusSeconds(1)));
		Arrays.fill(master, (byte) 0);
	}

	@Test
	void issuerRecordOpeningRefusesUnknownRecordDomainVersionsBeforeAuthentication() {
		StateSealer sealer = sealer();
		String unknown = "revetsec/as-record/v3:" + STORAGE;
		assertThrows(IllegalArgumentException.class, () -> SealedStateAccess.get().openRecord(sealer,
				SealedStateType.AS_RECORD, "untrusted", unknown, fixed(EXPIRY)));
	}

	private static @NonNull StateSealer sealer() { return TestSealers.fromFixedKey(); }
	private static @NonNull Clock fixed(@NonNull Instant at) { return Clock.fixed(at, ZoneOffset.UTC); }
	private static void assertInvalid(@NonNull Open operation) {
		assertEquals(UnsealException.Kind.INVALID, assertThrows(UnsealException.class, () -> {
			try (AuthenticatedRecord opened = operation.open()) {
				assertNotNull(opened.getPlaintext());
				fail("Unexpected authenticated open");
			}
		}).getKind());
	}
	private interface Open { @NonNull AuthenticatedRecord open() throws Exception; }
}
