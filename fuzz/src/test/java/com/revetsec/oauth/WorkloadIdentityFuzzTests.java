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

import com.code_intelligence.jazzer.junit.FuzzTest;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;

/**
 * Platform-issued client assertions and token exchange. Defers record types to the model, for ClusterFuzzLite's early
 * method reflection.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public class WorkloadIdentityFuzzTests {
	/**
	 * A supplied assertion is used unchanged only with exactly the configured audience and before its expiry (INV-O11).
	 *
	 * @param input a mode byte, then a compact token or the claims of one
	 */
	@FuzzTest(maxDuration = "5m")
	public void suppliedAssertionIsUsedOnlyForItsAudienceBeforeItExpires(byte @NonNull [] input) throws Exception {
		WorkloadIdentityFuzzModel.suppliedAssertion(input);
	}

	/**
	 * An exchange result is an access token only when issued_token_type says so and matches the request (INV-O12).
	 *
	 * @param input a byte that selects the requested type, then a token-response body
	 */
	@FuzzTest(maxDuration = "5m")
	public void issuedTokenKeepsItsReportedType(byte @NonNull [] input) throws Exception {
		WorkloadIdentityFuzzModel.issuedToken(input);
	}

	/**
	 * A claims challenge is one bounded printable JSON object beside interaction_required, or it is absent.
	 *
	 * @param input a byte that selects the status, then an error body
	 */
	@FuzzTest(maxDuration = "5m")
	public void claimsChallengeIsOneBoundedObjectOrAbsent(byte @NonNull [] input) throws Exception {
		WorkloadIdentityFuzzModel.claimsChallenge(input);
	}
}
