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

package com.revetsec.internal.webauthn;

import com.revetsec.testing.TestCoseKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The one thing an import relaxes is the order of the members of a stored public key. */
final class WebAuthnImportedCoseKeyTests {
	@Test void everyOrderOfTheMembersGivesTheCanonicalKey() throws Exception {
		for (String algorithm : List.of("EC", "Ed25519", "RSA")) {
			var key = TestCoseKeys.generate(algorithm).getPublic();
			byte[] canonical = TestCoseKeys.encode(key);
			List<List<byte[]>> orders = orders(TestCoseKeys.members(key));
			assertEquals(algorithm.equals("EC") ? 120 : 24, orders.size());
			for (List<byte[]> order : orders)
				assertArrayEquals(canonical, WebAuthnCoseKey.canonical(TestCoseKeys.map(order)));
			WebAuthnCoseKey.parse(canonical);
			for (List<byte[]> order : orders.subList(1, orders.size()))
				assertThrows(WebAuthnCborException.class, () -> WebAuthnCoseKey.parse(TestCoseKeys.map(order)));
		}
	}

	@Test void nothingElseAboutAKeyIsRepaired() {
		for (String algorithm : List.of("EC", "Ed25519", "RSA")) {
			List<byte[]> members = TestCoseKeys.members(TestCoseKeys.generate(algorithm).getPublic());
			int last = members.size() - 1;
			for (int index = 0; index <= last; index++) {
				List<byte[]> missing = new ArrayList<>(members);
				missing.remove(index);
				assertRefused(TestCoseKeys.map(missing), "missing member " + index);
				List<byte[]> duplicate = new ArrayList<>(missing);
				duplicate.add(members.get(index == 0 ? 1 : 0));
				assertRefused(TestCoseKeys.map(duplicate), "duplicate in place of member " + index);
			}
			for (byte[] extra : List.of(new byte[] {2, 1}, new byte[] {4, 1}, new byte[] {0x23, 1}, members.get(last))) {
				List<byte[]> more = new ArrayList<>(members);
				more.add(extra);
				assertRefused(TestCoseKeys.map(more), "extra member");
			}
			byte[] map = TestCoseKeys.map(members);
			byte[] body = Arrays.copyOfRange(map, 1, map.length);
			assertRefused(join(new byte[] {(byte) 0xbf}, body, new byte[] {(byte) 0xff}), "indefinite length");
			assertRefused(join(new byte[] {(byte) 0xb8, (byte) members.size()}, body), "long map header");
			assertRefused(join(map, new byte[] {0}), "trailing byte");
			assertRefused(join(new byte[] {(byte) 0xd8, 0x40}, map), "tag");
			assertRefused(Arrays.copyOf(map, map.length - 1), "truncated");
			assertRefused(join(Arrays.copyOf(map, 1), new byte[] {0x18, 1}, Arrays.copyOfRange(map, 2, map.length)),
					"long form of a label");
			// Another kind of value in the place of the key bytes.
			for (byte[] value : new byte[][] {{0x60}, {(byte) 0x80}, {(byte) 0xa0}, {(byte) 0xf5}, {0x5f, (byte) 0xff}, {0}}) {
				List<byte[]> changed = new ArrayList<>(members);
				changed.set(last, join(Arrays.copyOf(members.get(last), 1), value));
				assertRefused(TestCoseKeys.map(changed), "value " + value[0]);
			}
		}
		assertRefused(new byte[0], "empty");
		assertRefused(new byte[1_025], "oversized");
		assertRefused(new byte[] {(byte) 0xa1}, "no member");
		assertRefused(new byte[] {(byte) 0xa1, 1}, "no value");
	}

	@Test void aSortedKeyStillPassesEveryKeyCheck() {
		// Weak or unsupported keys keep their place in the strict parser, whatever the order of their members.
		List<byte[]> rsa = new ArrayList<>(TestCoseKeys.members(TestCoseKeys.generate("RSA").getPublic()));
		rsa.set(3, TestCoseKeys.bytes(0x21, new byte[] {3}));
		assertRefused(TestCoseKeys.map(List.of(rsa.get(3), rsa.get(2), rsa.get(0), rsa.get(1))), "exponent 3");
		List<byte[]> ec = new ArrayList<>(TestCoseKeys.members(TestCoseKeys.generate("EC").getPublic()));
		ec.set(4, TestCoseKeys.bytes(0x22, new byte[32]));
		assertRefused(TestCoseKeys.map(List.of(ec.get(4), ec.get(3), ec.get(2), ec.get(1), ec.get(0))), "point not on the curve");
		List<byte[]> ed = new ArrayList<>(TestCoseKeys.members(TestCoseKeys.generate("Ed25519").getPublic()));
		ed.set(3, TestCoseKeys.bytes(0x21, new byte[32]));
		assertRefused(TestCoseKeys.map(List.of(ed.get(3), ed.get(0), ed.get(1), ed.get(2))), "small-order point");
		ed = new ArrayList<>(TestCoseKeys.members(TestCoseKeys.generate("Ed25519").getPublic()));
		ed.set(2, new byte[] {0x20, 7});
		assertRefused(TestCoseKeys.map(ed), "Ed448 curve");
	}

	private static void assertRefused(byte @NonNull [] encoding, @NonNull String reason) {
		assertThrows(WebAuthnCborException.class,
				() -> WebAuthnCoseKey.parse(WebAuthnCoseKey.canonical(encoding)), reason);
	}

	private static byte @NonNull [] join(byte @NonNull [] @NonNull ... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] part : parts) out.writeBytes(part);
		return out.toByteArray();
	}

	/** Every permutation; the given order comes first. */
	private static @NonNull List<@NonNull List<byte @NonNull []>> orders(@NonNull List<byte @NonNull []> members) {
		if (members.isEmpty()) return List.of(List.of());
		List<List<byte[]>> result = new ArrayList<>();
		for (int index = 0; index < members.size(); index++) {
			byte[] first = members.get(index);
			List<byte[]> rest = new ArrayList<>(members);
			rest.remove(index);
			for (List<byte[]> order : orders(rest))
				result.add(Stream.concat(Stream.of(first), order.stream()).toList());
		}
		return List.copyOf(result);
	}
}
