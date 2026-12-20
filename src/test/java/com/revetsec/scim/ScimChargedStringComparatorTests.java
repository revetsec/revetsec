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

package com.revetsec.scim;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.TreeSet;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exact identity, its charge for ordinary and for hash-colliding keys, and what a spent budget does. */
class ScimChargedStringComparatorTests {
	@Test
	void distinctKeysCostOneUnitHoweverLongAPrefixTheyShare() {
		for (int shared : new int[]{0, 1, 14, 1_000}) {
			String left = "x".repeat(shared) + "a", right = "x".repeat(shared) + "b";
			assertNotEquals(left.hashCode(), right.hashCode());
			assertEquals(1, cost(left, right), "shared=" + shared);
		}
	}

	@Test
	void equalAndCollidingKeysAreChargedForEveryCharacterRead() {
		assertEquals(2 * 36 + 1, cost("a".repeat(36), new String("a".repeat(36).toCharArray())));
		assertEquals("Aa".hashCode(), "BB".hashCode());
		assertEquals(2, cost("Aa", "BB"));
		String prefix = "p".repeat(100);
		assertEquals((prefix + "Aa").hashCode(), (prefix + "BB").hashCode());
		assertEquals(2 * 101, cost(prefix + "Aa", prefix + "BB"));
		assertEquals("".hashCode(), "\0".hashCode());
		assertEquals(1, cost("", "\0"));
	}

	@Test
	void theOrderIsTotalAndOnlyEqualStringsCompareAsEqual() {
		List<String> keys = new ArrayList<>(colliding(4));
		keys.addAll(List.of("", "\0", "a", "A", "é", "e\u0301", "Aa1", "BB1", "pAa", "pBB", "1", "10", "\uD83D\uDE00"));
		Comparator<String> comparator = new ScimChargedStringComparator(new ScimWork(Long.MAX_VALUE));
		for (String left : keys)
			for (String right : keys) {
				int order = comparator.compare(left, right);
				assertEquals(left.equals(right), order == 0, left + " / " + right);
				assertEquals(Integer.signum(order), -Integer.signum(comparator.compare(right, left)));
				for (String third : keys)
					if (order < 0 && comparator.compare(right, third) < 0)
						assertTrue(comparator.compare(left, third) < 0, "transitive order");
			}
	}

	/** The client picks IDs, so it can make every hash equal. The work must still grow with n log n and be charged. */
	@Test
	void collidingKeysStayLogarithmicAndCannotOutrunTheBudget() {
		long small = build(colliding(10)), large = build(colliding(11));
		assertTrue(large <= small * 5 / 2, "2,048 colliding keys cost " + large + ", 1,024 cost " + small);
		assertTrue(small >= 1_024L * 2, "each colliding insertion is charged: " + small);

		ScimWork limited = new ScimWork(small / 2);
		TreeSet<String> index = new TreeSet<>(new ScimChargedStringComparator(limited));
		int admitted = 0;
		for (String key : colliding(10)) {
			index.add(key);
			if (limited.wasExceeded()) break;
			admitted++;
		}
		assertTrue(limited.wasExceeded());
		assertTrue(admitted > 0 && admitted < 1_024, "stopped after " + admitted);
		assertEquals(admitted + 1, index.size(), "the key that spent the budget is the last one read");
		assertFalse(limited.spend(1));
	}

	private static long cost(@NonNull String left, @NonNull String right) {
		return minimum(work -> new ScimChargedStringComparator(work).compare(left, right));
	}

	private static long build(@NonNull List<@NonNull String> keys) {
		return minimum(work -> assertTrue(new TreeSet<>(new ScimChargedStringComparator(work)).addAll(keys)));
	}

	/** Returns the smallest budget that the action does not exceed. */
	private static long minimum(@NonNull Consumer<@NonNull ScimWork> action) {
		long low = 0, high = 1;
		while (exceeds(action, high)) high *= 2;
		while (low < high) {
			long middle = (low + high) >>> 1;
			if (exceeds(action, middle)) low = middle + 1; else high = middle;
		}
		return low;
	}

	private static boolean exceeds(@NonNull Consumer<@NonNull ScimWork> action, long budget) {
		ScimWork work = new ScimWork(budget);
		action.accept(work);
		return work.wasExceeded();
	}

	/** Returns 2^bits distinct strings that all have the same hash. */
	private static @NonNull List<@NonNull String> colliding(int bits) {
		List<String> keys = new ArrayList<>();
		for (int value = 0; value < 1 << bits; value++) {
			StringBuilder key = new StringBuilder();
			for (int bit = 0; bit < bits; bit++) key.append((value & 1 << bit) == 0 ? "Aa" : "BB");
			keys.add(key.toString());
		}
		assertEquals(1, keys.stream().map(String::hashCode).distinct().count());
		return keys;
	}
}
