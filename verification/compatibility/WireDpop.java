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

package com.revetsec.oauth.server;

import java.util.List;
import java.util.Map;

import static com.revetsec.oauth.server.OAuthMachineClientFixture.SCIM;

/** Run the same form checks with issuer proof support enabled on the current version. */
final class WireDpop {
	public static void main(String[] args) {
		for (String suffix : List.of("", "&unrelated=ok", "&dpop_jkt=" + "A".repeat(43))) {
			var policy = OAuthIssuerDpopPolicy.withReplayCache((id, lifetime, budget) -> {
				throw new AssertionError("No proof was submitted");
			}).publicOriginsByResource(Map.of(SCIM, java.net.URI.create("https://scim.example"))).build();
			var fixture = new OAuthMachineClientFixture(builder -> builder.dpopPolicy(policy));
			WireCompare.checkForms(fixture, suffix, suffix.startsWith("&dpop"));
		}
		System.out.println("current DPoP-enabled form cases passed");
	}
}
