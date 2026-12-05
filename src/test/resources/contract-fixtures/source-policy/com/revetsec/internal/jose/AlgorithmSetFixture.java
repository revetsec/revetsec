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

package com.revetsec.internal.jose;

import com.revetsec.jose.JwsAlgorithm;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static com.revetsec.jose.JwsAlgorithm.values;

/**
 * Seeded violations (R-PROT-3): sets of every JwsAlgorithm through values (a static import, a call, a fully qualified
 * call split across lines and a method reference), allOf (simple, and fully qualified split across lines) and range
 * (simple and fully qualified), each reported where its expression starts; and a complement of an allowlist
 * (algorithm-set-complement). In controls(), named members, allOf, range and values over another enum, valueOf,
 * IntStream.range, the names in a string and a comment are not reported.
 */
final class AlgorithmSetFixture {
	enum Other {
		FIRST,
		SECOND
	}

	int seeded() {
		Set<JwsAlgorithm> listed = EnumSet.copyOf(List.of(JwsAlgorithm.values()));
		JwsAlgorithm[] qualified = com.revetsec.jose.JwsAlgorithm
				.values();
		java.util.function.Supplier<JwsAlgorithm[]> reference = JwsAlgorithm::values;
		Set<JwsAlgorithm> all = EnumSet.allOf(JwsAlgorithm.class);
		Set<JwsAlgorithm> allQualified = EnumSet.allOf(
				com.revetsec.jose.JwsAlgorithm.class);
		Set<JwsAlgorithm> range = EnumSet.range(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_87);
		Set<JwsAlgorithm> rangeQualified = EnumSet.range(com.revetsec.jose.JwsAlgorithm.ES256, JwsAlgorithm.ML_DSA_44);
		Set<JwsAlgorithm> complement = EnumSet.complementOf(EnumSet.of(JwsAlgorithm.RS256));
		return values().length;
	}

	int controls() {
		Set<JwsAlgorithm> named = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256);
		Set<JwsAlgorithm> mlDsa = EnumSet.of(JwsAlgorithm.ML_DSA_65);
		Set<Other> others = EnumSet.allOf(Other.class);
		Set<Other> otherRange = EnumSet.range(Other.FIRST, Other.SECOND);
		JwsAlgorithm parsed = JwsAlgorithm.valueOf("RS256");
		String text = "EnumSet.allOf(JwsAlgorithm.class) and JwsAlgorithm.values()";
		// EnumSet.range(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_87) in a comment is not code
		return Other.values().length + (int) java.util.stream.IntStream.range(0, 3).count();
	}
}
