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
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.SecurityToken;
import com.revetsec.oauth.TokenRequestOptions;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

/**
 * An API that calls a second API for the user who called it, with Microsoft Entra's on-behalf-of flow. Nothing is
 * cached here: a token issued for one user must never reach another.
 */
@ThreadSafe
public final class DownstreamTokens {
	private final @NonNull JwtAccessTokenValidator validator;
	private final @NonNull OAuthClient client;
	private final @NonNull TokenRequestOptions options;

	/**
	 * Both services are thread-safe: share one instance across requests. The validator checks JWTs locally, so every result
	 * except Succeeded is about the caller's token. An introspection endpoint can also refuse this API itself, which is not
	 * a reason to answer 401.
	 */
	public DownstreamTokens(@NonNull JwtAccessTokenValidator validator, @NonNull OAuthClient client, @NonNull Set<@NonNull String> scopes) {
		this.validator = validator;
		this.client = client;
		this.options = TokenRequestOptions.builder().scopes(scopes)
				.additionalParameters(Map.of("requested_token_use", "on_behalf_of")).build();
	}

	/**
	 * Validates the caller's token and presents the same token for one that the second API accepts. A token that this API
	 * does not accept is never sent.
	 */
	public @NonNull Outcome forCaller(@NonNull BearerToken caller) {
		if (!(this.validator.validateResult(caller) instanceof AccessTokenValidationResult.Succeeded)) return new Unauthorized();
		// Check here that this user may use the feature, before asking for a token.
		OAuthTokenRequestResult result = this.client.requestJwtBearerResult(SecurityToken.fromBearerToken(caller), this.options);
		if (result instanceof OAuthTokenRequestResult.Succeeded succeeded)
			return new Issued(succeeded.getTokens().getAccessToken());
		if (result instanceof OAuthTokenRequestResult.Rejected rejected) {
			if (rejected.getClaimsChallenge().isPresent()) return new SignInAgain(challenge(rejected.getClaimsChallenge().get()));
			return new Refused(rejected.getError());
		}
		throw new IllegalStateException("This example does not know the outcome.");
	}

	/** The challenge is text from the provider. Base64 keeps it from changing the header. */
	private static @NonNull String challenge(@NonNull String claims) {
		return "Bearer error=\"insufficient_claims\", claims=\""
				+ Base64.getEncoder().encodeToString(claims.getBytes(StandardCharsets.US_ASCII)) + "\"";
	}

	/** What the API does next. */
	public sealed interface Outcome permits Issued, Unauthorized, SignInAgain, Refused { }

	/** Call the second API with this token, for this request only. */
	@Immutable public record Issued(@NonNull AccessToken token) implements Outcome { }

	/** Answer 401: the caller's token was not accepted. */
	@Immutable public record Unauthorized() implements Outcome { }

	/** Answer 401 with this WWW-Authenticate value: the user must sign in again, for example with a second factor. */
	@Immutable public record SignInAgain(@NonNull String wwwAuthenticate) implements Outcome { }

	/** Answer 403 or 502, depending on the error: for example, nobody consented to the second API. */
	@Immutable public record Refused(@NonNull OAuthEndpointError error) implements Outcome { }
}
