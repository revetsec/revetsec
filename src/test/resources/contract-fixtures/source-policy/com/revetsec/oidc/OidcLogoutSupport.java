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

package com.revetsec.oidc;

import com.revetsec.jose.JwsAlgorithm;

import java.util.EnumSet;
import java.util.Set;

/**
 * Control: the one file exempt from jws-algorithm-enumeration, whose structural pre-parse of a stored ID token hint
 * admits every algorithm, so its allOf, values and range are not reported. The exemption is that rule's alone:
 * algorithm-set-complement applies in oidc (seeded).
 */
final class OidcLogoutSupport {
	int controls() {
		Set<JwsAlgorithm> structural = EnumSet.allOf(JwsAlgorithm.class);
		Set<JwsAlgorithm> range = EnumSet.range(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_87);
		return JwsAlgorithm.values().length;
	}

	Set<JwsAlgorithm> seeded(Set<JwsAlgorithm> allowed) {
		return EnumSet.complementOf(EnumSet.copyOf(allowed));
	}
}
