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

package com.revetsec.testing;

import org.jspecify.annotations.NonNull;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.List;

/** COSE_Key encodings of JDK keys, one encoded member at a time, so that a test can reorder or change them. */
public final class TestCoseKeys {
	private TestCoseKeys() { }

	/** Returns a new pair for {@code EC}, {@code Ed25519} or {@code RSA}. */
	public static @NonNull KeyPair generate(@NonNull String algorithm) {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
			if (algorithm.equals("EC")) generator.initialize(new ECGenParameterSpec("secp256r1"));
			if (algorithm.equals("RSA")) generator.initialize(2_048);
			return generator.generateKeyPair();
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException(failure);
		}
	}

	/** Returns the members in canonical order: labels 1, 3, -1, -2 and -3. */
	public static @NonNull List<byte @NonNull []> members(@NonNull PublicKey key) {
		if (key instanceof ECPublicKey ec) return List.of(new byte[] {1, 2}, new byte[] {3, 0x26},
				new byte[] {0x20, 1}, bytes(0x21, unsigned(ec.getW().getAffineX(), 32)),
				bytes(0x22, unsigned(ec.getW().getAffineY(), 32)));
		if (key instanceof RSAPublicKey rsa) return List.of(new byte[] {1, 3}, new byte[] {3, 0x39, 1, 0},
				bytes(0x20, unsigned(rsa.getModulus(), (rsa.getModulus().bitLength() + 7) / 8)),
				bytes(0x21, rsa.getPublicExponent().toByteArray()));
		byte[] spki = key.getEncoded();
		return List.of(new byte[] {1, 1}, new byte[] {3, 0x27}, new byte[] {0x20, 6},
				bytes(0x21, Arrays.copyOfRange(spki, spki.length - 32, spki.length)));
	}

	/** Returns the canonical encoding that an authenticator sends. */
	public static byte @NonNull [] encode(@NonNull PublicKey key) { return map(members(key)); }

	/** Returns a definite-length map of already encoded members, in the given order. */
	public static byte @NonNull [] map(@NonNull List<byte @NonNull []> members) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(0xa0 | members.size());
		members.forEach(out::writeBytes);
		return out.toByteArray();
	}

	/** Returns one member whose value is a byte string. */
	public static byte @NonNull [] bytes(int label, byte @NonNull [] value) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(label);
		if (value.length < 24) out.write(0x40 | value.length);
		else if (value.length < 256) out.writeBytes(new byte[] {0x58, (byte) value.length});
		else out.writeBytes(new byte[] {0x59, (byte) (value.length >>> 8), (byte) value.length});
		out.writeBytes(value);
		return out.toByteArray();
	}

	private static byte @NonNull [] unsigned(@NonNull BigInteger value, int length) {
		byte[] signed = value.toByteArray();
		byte[] result = new byte[length];
		int copied = Math.min(signed.length, length);
		System.arraycopy(signed, signed.length - copied, result, length - copied, copied);
		return result;
	}
}
