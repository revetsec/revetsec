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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class PendingRound {
	public static void main(String[] args) throws Exception {
		for (String mode : List.of("oauth", "oidc")) {
			var original = Files.readString(Path.of("fixtures", mode + ".json"));
			var decoded = PendingAuthorizationCodec.decode(original);
			if (!original.equals(PendingAuthorizationCodec.encode(decoded.pending(), decoded.bindingDigest())))
				throw new AssertionError("Pending encoding changed for " + mode);
			System.out.println(mode + " exact pending encoding passed");
		}
	}
}
