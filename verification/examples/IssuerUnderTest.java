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

import com.revetsec.oauth.DpopIssuerFixture;
import com.revetsec.oauth.InMemoryDpopReplayCache;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.*;

/** Public bridge between two test packages. No application credential leaves this JVM. */
public final class IssuerUnderTest {
	private static final URI ORIGIN = URI.create("https://api.example");
	private final DpopIssuerFixture key = new DpopIssuerFixture();
	private final OAuthMachineClientFixture app = new OAuthMachineClientFixture(b ->
			b.sharedResources(Set.of(RESOURCE)).clientCredentialsResources(Map.of(RESOURCE, Set.of("provision")))
					.dpopPolicy(OAuthIssuerDpopPolicy.withReplayCache(InMemoryDpopReplayCache.fromLimit(128))
							.publicOriginsByResource(Map.of(RESOURCE, ORIGIN)).build()));
	private final String token;

	public IssuerUnderTest() {
		this.app.register(this.app.machine().allowedScopesByResource(Map.of(RESOURCE, Set.of("provision"))).requireDpop(true).build());
		var fields = headers(MACHINE + ":secret");
		fields.put("DPoP", List.of(this.key.sign(at("/token"), null, this.app.clock)));
		var result = (OAuthTokenResult.Succeeded) this.app.server.tokenResult("POST", null, bytes("grant_type=client_credentials"), fields);
		this.token = text(json(result.getResponse()), "access_token");
	}

	public @NonNull String authorization() { return "DPoP " + this.token; }
	public @NonNull String proof(@NonNull String path) { return this.key.sign(ORIGIN.resolve(path), this.token, this.app.clock); }

	public @NonNull OAuthIssuerCallerResult check(@NonNull String method, @NonNull String path,
			@NonNull List<@NonNull String> credentials, @NonNull List<@NonNull String> proofs) {
		return this.app.server.validateDpopCallerResult(RESOURCE, method, path, credentials, proofs);
	}
}
