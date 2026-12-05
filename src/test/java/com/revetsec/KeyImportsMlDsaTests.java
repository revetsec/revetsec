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

package com.revetsec;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link KeyImports} with ML-DSA keys, which 1.1.0 deliberately leaves unchanged: its public-key and private-container
 * profiles stay RSA, EC P-256 and P-384, and Ed25519. An ML-DSA SubjectPublicKeyInfo (RFC 9881 section 4) and an
 * ML-DSA PKCS#8 key in each of RFC 9881's three private-key forms (seed, expandedKey and both), as DER or PEM, are
 * {@code UNSUPPORTED_KEY} on every runtime, also while a JCA provider that decodes them is installed.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class KeyImportsMlDsaTests {
	private static final int SEQUENCE = 0x30;
	private static final int INTEGER = 0x02;
	private static final int OCTET_STRING = 0x04;
	private static final int SEED_CHOICE = 0x80;

	// Every structural form RFC 9881 defines, with the set's exact sizes, is refused before any JCA lookup.
	@Test
	void everyMlDsaKeyFormIsUnsupported() {
		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] spki = set.encode(MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 1)));
			assertUnsupportedPublic(set + " SubjectPublicKeyInfo", spki);

			for (Map.Entry<String, byte[]> form : privateKeyForms(set).entrySet())
				assertUnsupportedPrivate(set + " " + form.getKey(), pkcs8(set, form.getValue()));
		}
	}

	// Real encodings from whichever provider generates ML-DSA keys first: the runtime's own on the provided branch,
	// Bouncy Castle otherwise. KeyImports refuses them while that provider is installed, and after it is removed.
	@Test
	void generatedMlDsaKeysAreUnsupportedOnEveryRuntime(@NonNull TestReporter reporter) throws GeneralSecurityException {
		MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			KeyPair pair;
			try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
				pair = KeyPairGenerator.getInstance(set.getStandardName()).generateKeyPair();
				assertUnsupportedPublic(set + " generated", pair.getPublic().getEncoded());
				assertUnsupportedPrivate(set + " generated", pair.getPrivate().getEncoded());
			}
			assertUnsupportedPublic(set + " generated, provider removed", pair.getPublic().getEncoded());
			assertUnsupportedPrivate(set + " generated, provider removed", pair.getPrivate().getEncoded());
		}
	}

	private static void assertUnsupportedPublic(@NonNull String label,
																							byte @NonNull [] spki) {
		assertUnsupported(label + " DER", () -> KeyImports.publicKeyFromSpkiDer(spki));
		assertUnsupported(label + " PEM", () -> KeyImports.publicKeyFromPem(armor("PUBLIC KEY", spki)));
	}

	private static void assertUnsupportedPrivate(@NonNull String label,
																							 byte @NonNull [] pkcs8) {
		assertUnsupported(label + " PKCS#8 DER", () -> KeyImports.privateKeyFromPkcs8Der(pkcs8));
		assertUnsupported(label + " PKCS#8 PEM", () -> KeyImports.privateKeyFromPem(armor("PRIVATE KEY", pkcs8)));
	}

	private static void assertUnsupported(@NonNull String label,
																				@NonNull Executable operation) {
		Assertions.assertEquals(KeyImportException.Reason.UNSUPPORTED_KEY, Assertions.assertThrows(
				KeyImportException.class, operation, label).getReason(), label);
	}

	/**
	 * The three {@code ML-DSA-PrivateKey} choices of RFC 9881 section 6, with the set's sizes and fixed content: the
	 * 32-octet {@code seed} ({@code [0]} implicit), the {@code expandedKey} octet string, and {@code both}.
	 */
	private static @NonNull Map<@NonNull String, byte @NonNull []> privateKeyForms(@NonNull MlDsaParameterSet set) {
		byte[] seed = MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 1);
		byte[] expanded = new byte[switch (set) {
			case ML_DSA_44 -> 2_560;
			case ML_DSA_65 -> 4_032;
			case ML_DSA_87 -> 4_896;
		}];
		Arrays.fill(expanded, (byte) 0x5A);

		Map<String, byte[]> forms = new LinkedHashMap<>();
		forms.put("seed", tlv(SEED_CHOICE, List.of(seed)));
		forms.put("expandedKey", tlv(OCTET_STRING, List.of(expanded)));
		forms.put("both", tlv(SEQUENCE, List.of(tlv(OCTET_STRING, List.of(seed)), tlv(OCTET_STRING,
				List.of(expanded)))));
		return forms;
	}

	/**
	 * A version 0 {@code PrivateKeyInfo} with the set's AlgorithmIdentifier (absent parameters) around
	 * {@code privateKey}.
	 */
	private static byte @NonNull [] pkcs8(@NonNull MlDsaParameterSet set,
																				byte @NonNull [] privateKey) {
		byte[] algorithm = HexFormat.of().parseHex("300b06096086480165030403" + switch (set) {
			case ML_DSA_44 -> "11";
			case ML_DSA_65 -> "12";
			case ML_DSA_87 -> "13";
		});
		return tlv(SEQUENCE, List.of(new byte[]{INTEGER, 1, 0}, algorithm, tlv(OCTET_STRING, List.of(privateKey))));
	}

	/**
	 * One DER element: {@code tag}, the definite length of the joined {@code contents} and the contents.
	 */
	private static byte @NonNull [] tlv(int tag,
																			@NonNull List<byte @NonNull []> contents) {
		ByteArrayOutputStream value = new ByteArrayOutputStream();
		contents.forEach(value::writeBytes);
		int length = value.size();

		ByteArrayOutputStream element = new ByteArrayOutputStream();
		element.write(tag);
		if (length < 0x80) {
			element.write(length);
		} else if (length < 0x100) {
			element.write(0x81);
			element.write(length);
		} else {
			element.write(0x82);
			element.write(length >>> 8);
			element.write(length & 0xFF);
		}
		element.writeBytes(value.toByteArray());
		return element.toByteArray();
	}

	/**
	 * A strict RFC 7468 block: 64-character lines.
	 */
	private static @NonNull String armor(@NonNull String label,
																			 byte @NonNull [] der) {
		String body = new String(Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encode(der),
				StandardCharsets.US_ASCII);
		return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
	}
}
