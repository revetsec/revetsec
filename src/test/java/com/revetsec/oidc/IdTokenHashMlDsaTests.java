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
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.util.List;

/**
 * {@link IdTokenHash} for ML-DSA (INV-C2): {@code at_hash} and {@code c_hash} are the base64url of the left 256 bits
 * of SHAKE256 with a 512-bit output, as the OpenID Foundation Token Hash Algorithm Implementer's Guide (draft 00)
 * gives them. A Java runtime without that digest throws the fixed message instead of using another hash. With Bouncy
 * Castle installed last the same lookup finds its digest, so the known answer runs on every JDK.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class IdTokenHashMlDsaTests {
	/**
	 * The guide's example access token and its ML-DSA hash.
	 */
	private static final String GUIDE_ACCESS_TOKEN =
			"YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL";
	private static final String GUIDE_HASH = "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I";
	private static final List<JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65,
			JwsAlgorithm.ML_DSA_87);

	// INV-C2: all three ML-DSA algorithms give the guide's hash, 43 characters for 32 octets, where the runtime
	// provides SHAKE256-512; elsewhere the fixed ISE. Bouncy Castle's digest gives the same known answer.
	@Test
	void mlDsaHashesMatchTheTokenHashGuideExample(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);
		boolean provided = MlDsaRuntime.providesShake256();

		for (JwsAlgorithm algorithm : ML_DSA) {
			if (provided)
				Assertions.assertEquals(GUIDE_HASH, IdTokenHash.hash(algorithm, GUIDE_ACCESS_TOKEN), algorithm.name());
			else
				Assertions.assertEquals("The required ID token hash is unavailable.", Assertions.assertThrows(
						IllegalStateException.class, () -> IdTokenHash.hash(algorithm, GUIDE_ACCESS_TOKEN)).getMessage());
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			for (JwsAlgorithm algorithm : ML_DSA) {
				Assertions.assertEquals(GUIDE_HASH, IdTokenHash.hash(algorithm, GUIDE_ACCESS_TOKEN), algorithm.name());
				Assertions.assertEquals(43, IdTokenHash.hash(algorithm, "").length());
			}
		}
	}
}
