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

import com.revetsec.jose.JwsAlgorithm;

/**
 * Seeded violations of ml-dsa-engine-name (R-PROT-5), beside the exempt MlDsaParameterSet.java, because the exemption
 * is the file's, not the package's. The expression finds a JOSE wire value handed to getInstance, on one line and
 * split across lines. The attributed check finds a constant that holds the family name, where it is declared; the
 * family name; a parameter set's name in lower case, with underscores, without dashes, and with a long s spelled as a
 * Unicode escape; the exempt file's constant joined to a literal; a literal joined to an int; a literal joined to a
 * run-time suffix, whose constant run is the family name with a dash; a text block; and each OID, with and without the
 * JCA's OID. prefix in either case. Each run is reported where it starts. In controls(), the standard name accessor,
 * the exempt file's constant alone, messages that mention ML-DSA, longer and other algorithm names, other OIDs and a
 * comment are not reported.
 */
final class MlDsaNameFixture {
	private static final String FAMILY = "ML-DSA";

	void seeded(JwsAlgorithm algorithm, String size) throws java.security.GeneralSecurityException {
		java.security.Signature.getInstance(algorithm.getWireValue());
		java.security.KeyFactory.getInstance(
				algorithm
						.getWireValue());
		java.security.Signature.getInstance("ML-DSA");
		java.security.Signature.getInstance("ml-dsa-65");
		java.security.Signature.getInstance("ML_DSA_44");
		java.security.Signature.getInstance("MLDSA87");
		java.security.Signature.getInstance("ML-D\u017FA-65");
		java.security.Signature.getInstance(MlDsaParameterSet.FAMILY_NAME + "-44");
		java.security.Signature.getInstance("ML-DSA-" + 87);
		java.security.Signature.getInstance("ML-DSA-" + size);
		java.security.KeyFactory.getInstance("2.16.840.1.101.3.4.3.17");
		java.security.KeyFactory.getInstance("OID.2.16.840.1.101.3.4.3.18");
		java.security.KeyFactory.getInstance("oid.2.16.840.1.101.3.4.3.19");
		String block = """
				ML-DSA-65""";
	}

	void controls(MlDsaParameterSet set, String size) throws java.security.GeneralSecurityException {
		java.security.Signature.getInstance(set.getStandardName());
		java.security.KeyFactory.getInstance(MlDsaParameterSet.FAMILY_NAME);
		String message = "Client assertions do not support ML-DSA signers.";
		String unavailable = "The Java runtime does not provide " + set.getStandardName() + ".";
		java.security.Signature.getInstance("ML-DSA-65-ctx");
		java.security.Signature.getInstance("HashML-DSA-44");
		java.security.Signature.getInstance("ML-DSA-128");
		java.security.Signature.getInstance("ML-KEM-768");
		java.security.MessageDigest.getInstance("SHAKE256-512");
		java.security.KeyFactory.getInstance("2.16.840.1.101.3.4.3.20");
		java.security.KeyFactory.getInstance("1.2.16.840.1.101.3.4.3.17");
		java.security.Signature.getInstance(size + "-" + set.getOid());
		// java.security.Signature.getInstance("ML-DSA-65") in a comment is not code
	}
}
