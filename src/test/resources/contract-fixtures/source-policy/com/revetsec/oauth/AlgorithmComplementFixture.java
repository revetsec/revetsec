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

package com.revetsec.oauth;

import com.revetsec.jose.JwsAlgorithm;

import java.util.EnumSet;
import java.util.Set;

/**
 * Seeded violations in oauth (R-PROT-3): a complement of an allowlist (algorithm-set-complement), and a set of every
 * JwsAlgorithm (jws-algorithm-enumeration, which applies outside OidcLogoutSupport.java everywhere).
 */
final class AlgorithmComplementFixture {
	Set<JwsAlgorithm> seeded(Set<JwsAlgorithm> allowed) {
		Set<JwsAlgorithm> every = EnumSet.allOf(JwsAlgorithm.class);
		return EnumSet.complementOf(EnumSet.copyOf(allowed));
	}
}
