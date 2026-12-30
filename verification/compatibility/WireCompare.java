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

import com.revetsec.json.JsonBoolean;
import java.util.List;
import java.util.Map;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.*;

/** Check ordinary requests on both releases and the intentional change for explicit proof signals. */
final class WireCompare {
	public static void main(String[] args) {
		boolean current = args[0].equals("current");
		for (String suffix : List.of("", "&unrelated=ok", "&dpop_jkt=" + "A".repeat(43))) {
			checkForms(new OAuthMachineClientFixture(), suffix, current && suffix.startsWith("&dpop"));
			var fixture = new OAuthMachineClientFixture();
			var query = form(Map.of("client_id", "browser", "response_type", "code", "redirect_uri", REDIRECT,
					"resource", RESOURCE, "code_challenge_method", "S256", "code_challenge", CHALLENGE)) + suffix;
			var result = fixture.server.beginAuthorizationResult("GET", query, new byte[0], Map.of(), BROWSER);
			if (current && suffix.startsWith("&dpop")) {
				if (!(result instanceof OAuthAuthorizationResult.Rejected rejected) || fixture.store.commits != 0)
					throw new AssertionError("A disabled server must refuse authorization before writing");
				var response = rejected.getResponse();
				boolean invalid = response.getLocationWithCredentials()
						.map(uri -> uri.getRawQuery().contains("error=invalid_request"))
						.orElseGet(() -> "invalid_request".equals(text(json(response), "error")));
				if (!invalid) throw new AssertionError("Unexpected authorization refusal");
			} else if (fixture.store.commits != 1 || !(result instanceof OAuthAuthorizationResult.InteractionRequired))
				throw new AssertionError("Expected a single new interaction");
		}

		for (boolean explicit : List.of(false, true)) {
			var fixture = new OAuthMachineClientFixture();
			var fields = headers(MACHINE + ":secret");
			if (explicit) fields.put("DPoP", List.of("synthetic"));
			var result = fixture.server.tokenResult("POST", null, bytes("grant_type=client_credentials&unrelated=ok"), fields);
			if (current && explicit) {
				if (!(result instanceof OAuthTokenResult.Rejected rejected) || rejected.getResponse().getStatusCode() != 400
						|| !"invalid_request".equals(text(json(rejected.getResponse()), "error")) || fixture.store.commits != 0)
					throw new AssertionError("Expected refusal before token issuance");
			} else if (fixture.store.commits != 1 || !(result instanceof OAuthTokenResult.Succeeded ok)
					|| !"Bearer".equalsIgnoreCase(text(json(ok.getResponse()), "token_type")))
				throw new AssertionError("Expected ordinary bearer issuance");
		}
		System.out.println(args[0] + " authorization, token, introspection and revocation cases passed");
	}

	private static void invalid(OAuthServerResponse response) {
		if (response.getStatusCode() != 400 || !"invalid_request".equals(text(json(response), "error")))
			throw new AssertionError("Expected invalid_request");
	}

	static void checkForms(OAuthMachineClientFixture fixture, String suffix, boolean reject) {
		var auth = headers(MACHINE + ":secret");
		var issue = fixture.server.tokenResult("POST", null, bytes("grant_type=client_credentials" + suffix), auth);
		if (reject) {
			if (!(issue instanceof OAuthTokenResult.Rejected error) || fixture.store.commits != 0)
				throw new AssertionError("Expected refusal before issuance");
			invalid(error.getResponse());
		} else if (!(issue instanceof OAuthTokenResult.Succeeded ok) || ok.getResponse().getStatusCode() != 200)
			throw new AssertionError("Expected token issuance");

		String token = fixture.token();
		if (!fixture.active(token, SCIM)) throw new AssertionError("Expected an active token");
		var check = fixture.server.introspectionResult("POST", null,
				bytes(form(Map.of("token", token, "resource", SCIM)) + suffix), headers("gateway:secret"));
		if (reject) {
			if (!(check instanceof OAuthIntrospectionResult.Rejected error)) throw new AssertionError("Expected introspection refusal");
			invalid(error.getResponse());
		} else if (!(check instanceof OAuthIntrospectionResult.Succeeded ok) || ok.getResponse().getStatusCode() != 200
				|| !((JsonBoolean) json(ok.getResponse()).find("active").orElseThrow()).getValue())
			throw new AssertionError("Expected active introspection");

		var revoke = fixture.server.revokeResult("POST", null, bytes(form(Map.of("token", token)) + suffix), auth);
		if (reject) {
			if (!(revoke instanceof OAuthRevocationResult.Rejected error)) throw new AssertionError("Expected revocation refusal");
			invalid(error.getResponse());
		} else if (!(revoke instanceof OAuthRevocationResult.Succeeded ok) || ok.getResponse().getStatusCode() != 200)
			throw new AssertionError("Expected successful revocation");
		if (fixture.active(token, SCIM) != reject || fixture.accepts(token) != reject)
			throw new AssertionError("Wrong token state after revocation request");
	}
}
