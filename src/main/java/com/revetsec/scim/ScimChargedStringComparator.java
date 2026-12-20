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
import java.util.Comparator;

/** Exact string identity for ordered lookups of client-supplied keys; charges every comparison.
 * Keys order by {@link String#hashCode()} first, so telling two keys apart normally costs one unit, however long a
 * prefix they share. Time-ordered identifiers share long prefixes. A client can choose keys whose hashes collide:
 * those fall back to character order, charged for each character inspected, so they still take a logarithmic number of
 * comparisons and still run out of budget. A hash table would need its own bound for such keys, and would not let the
 * budget see every step.
 * <p>
 * The order is not lexical, so callers may rely only on equality. Hashing is not charged here: {@code String} caches
 * its hash, and every caller passes keys whose characters were already charged when they were validated or built.
 */
final class ScimChargedStringComparator implements Comparator<@NonNull String> {
    private final @NonNull ScimWork work;
    ScimChargedStringComparator(@NonNull ScimWork work) { this.work = work; }

    @Override public int compare(@NonNull String left, @NonNull String right) {
        int order = Integer.compare(left.hashCode(), right.hashCode());
        if (order != 0) {
            work.spend(1);
            return order;
        }
        int shared = Math.min(left.length(), right.length());
        for (int index = 0; index < shared; index++) {
            char a = left.charAt(index), b = right.charAt(index);
            if (a != b) {
                work.spend(2L * (index + 1L));
                return Character.compare(a, b);
            }
        }
        work.spend(2L * shared + 1L);
        return Integer.compare(left.length(), right.length());
    }
}
