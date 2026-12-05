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

package com.revetsec.jose;

/**
 * The algorithms that the 1.1.0 fixtures name. This file is one of ml-dsa-engine-name's two exempt files, so its ML-DSA
 * wire values, in the constants and in the switch, are not reported; the rule's expression still applies here, and a
 * wire value handed to getInstance is reported (seeded). algorithm-set-complement applies in jose too (seeded).
 */
public enum JwsAlgorithm {
	RS256("RS256"),
	ES256("ES256"),
	ML_DSA_44("ML-DSA-44"),
	ML_DSA_65("ML-DSA-65"),
	ML_DSA_87("ML-DSA-87");

	private final String wireValue;

	JwsAlgorithm(String wireValue) {
		this.wireValue = wireValue;
	}

	public String getWireValue() {
		return this.wireValue;
	}

	static boolean isMlDsa(String wireValue) {
		return switch (wireValue) {
			case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" -> true;
			default -> false;
		};
	}

	java.security.Signature seeded() throws java.security.GeneralSecurityException {
		java.util.Set<JwsAlgorithm> others = java.util.EnumSet.complementOf(java.util.EnumSet.of(RS256));
		return java.security.Signature.getInstance(getWireValue());
	}
}
