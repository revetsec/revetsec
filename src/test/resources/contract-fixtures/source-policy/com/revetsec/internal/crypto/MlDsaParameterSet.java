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

/**
 * Control: the parameter sets' JCA names, the family name and the OIDs, as literals, a joined constant and a text
 * block, are spelled here, one of ml-dsa-engine-name's two exempt files, so none is reported.
 */
enum MlDsaParameterSet {
	ML_DSA_44("ML-DSA-44", "2.16.840.1.101.3.4.3.17"),
	ML_DSA_65("ML-DSA-" + 65, "OID.2.16.840.1.101.3.4.3.18"),
	ML_DSA_87("""
			ML-DSA-87""", "2.16.840.1.101.3.4.3.19");

	static final String FAMILY_NAME = "ML-DSA";

	private final String standardName;
	private final String oid;

	MlDsaParameterSet(String standardName, String oid) {
		this.standardName = standardName;
		this.oid = oid;
	}

	String getStandardName() {
		return this.standardName;
	}

	String getOid() {
		return this.oid;
	}
}
