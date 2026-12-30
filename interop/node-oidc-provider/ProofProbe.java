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

import com.revetsec.internal.http.Deadline;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

/** Generates ephemeral test inputs for verify-dpop.mjs on a private pipe. */
public final class ProofProbe {
	public static void main(String[] args) {
		var random = new SecureRandom();
		var key = DpopKey.generate(random);
		var clock = Clock.fixed(Instant.ofEpochSecond(1800000000), ZoneOffset.UTC);
		System.out.println(key.getThumbprint());
		for (int i = 0; i < 3; i++) {
			var target = URI.create("https://idp.example/" + (i == 0 ? "par" : "token"));
			System.out.println(DpopProofWriter.write(key, "POST", target, false, i == 2 ? "challenge" : null,
					null, null, clock, random, Deadline.fromNow(Duration.ofSeconds(3))));
		}
	}
}
