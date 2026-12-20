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

package example.workload;

import com.revetsec.oauth.AccessToken;
import com.revetsec.oauth.AccessTokenAcquisitionResult;
import com.revetsec.oauth.ClientAssertionProvider;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.ClientCredentialsTokenSource;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Gets an access token with the identity that the platform gave this process. There is no client secret. */
@ThreadSafe
public final class WorkloadIdentityExample {
	private WorkloadIdentityExample() { }

	/** Runs one token request. See the README for the arguments and environment. */
	public static void main(@NonNull String @NonNull [] args) {
		if (args.length < 4) {
			System.err.println("Usage: ISSUER CLIENT_ID ASSERTION_AUDIENCE SCOPE [SCOPE ...]");
			System.exit(2);
		}
		try {
			ClientCredentialsTokenSource tokens = tokenSource(OAuthClient.withIssuer(args[0]), args[1],
					identity(System.getenv(), args[2]), args[2], Set.copyOf(Arrays.asList(args).subList(3, args.length)));
			System.out.println(describe(tokens.getAccessTokenResult()));
		} catch (IllegalArgumentException configuration) {
			System.err.println(configuration.getMessage());
			System.exit(2);
		} catch (OAuthException failure) {
			System.err.println("No token (" + failure.getReason() + ").");
			System.exit(1);
		}
	}

	/** Reads a token file where the platform provides one, and otherwise asks the GitHub Actions runner. */
	static @NonNull ClientAssertionProvider identity(@NonNull Map<@NonNull String, @NonNull String> environment, @NonNull String audience) {
		for (String name : List.of("CLIENT_ASSERTION_FILE", "AZURE_FEDERATED_TOKEN_FILE")) {
			@Nullable String file = environment.get(name);
			if (file != null) return ClientAssertionProvider.fromFile(Path.of(file));
		}
		@Nullable String url = environment.get("ACTIONS_ID_TOKEN_REQUEST_URL");
		@Nullable String token = environment.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
		if (url == null || token == null)
			throw new IllegalArgumentException("This process has no platform identity. See the README.");
		return new GitHubActionsIdentity(HttpClient.newHttpClient(), url, token, audience);
	}

	/**
	 * Share the returned thread-safe source across requests. It keeps the access token in memory, and asks for a new
	 * assertion only when it needs a new access token.
	 */
	static @NonNull ClientCredentialsTokenSource tokenSource(OAuthClient.@NonNull Builder client, @NonNull String clientId,
			@NonNull ClientAssertionProvider identity, @NonNull String audience, @NonNull Set<@NonNull String> scopes) {
		OAuthClient built = client.clientId(clientId)
				.clientAuthentication(ClientAuthentication.fromClientAssertion(identity, audience)).build();
		return ClientCredentialsTokenSource.withClient(built).scopes(scopes).build();
	}

	/** A real application sends the token to its API. It is a credential, so this prints only that it exists. */
	private static @NonNull String describe(@NonNull AccessTokenAcquisitionResult result) {
		if (result instanceof AccessTokenAcquisitionResult.Succeeded succeeded) {
			AccessToken token = succeeded.getAccessToken();
			return "Received an access token of type " + token.getTokenType() + ".";
		}
		if (result instanceof AccessTokenAcquisitionResult.Rejected rejected)
			return "The authorization server refused this workload (" + rejected.getError() + ").";
		return "This example does not know the outcome.";
	}
}
