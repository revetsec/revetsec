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

import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;

import static java.util.Objects.requireNonNull;

/**
 * A token and its type, to exchange for another token or to present as a JWT bearer grant. Creating one checks
 * nothing about the token: an API must validate the caller's access token before it exchanges it. The value is secret
 * and is only ever sent to the token endpoint. Equality is reference identity.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class SecurityToken {
	private final @NonNull SecurityTokenType type;
	private final @NonNull String value;

	private SecurityToken(@NonNull SecurityTokenType type, @NonNull String value) {
		this.type = requireNonNull(type);
		this.value = value;
	}

	/**
	 * Uses an access token that this application obtained.
	 *
	 * @param token the access token
	 * @return the token with the access token type
	 * @since 1.2.0
	 */
	public static @NonNull SecurityToken fromAccessToken(@NonNull AccessToken token) {
		if (token.getDpopKey().isPresent() || token.getTokenType().equalsIgnoreCase("DPoP"))
			throw new IllegalArgumentException("A sender-constrained token cannot be exchanged.");
		return new SecurityToken(SecurityTokenType.accessTokenInstance(), token.getValue());
	}

	/**
	 * Uses the access token that a caller presented to this API, to call another API for the same user.
	 * <p>
	 * Validate the same {@code token} first, with {@link AccessTokenValidator#validateResult}, and continue only after
	 * it succeeds. A token that was rejected, or that was issued for another API, must never be exchanged.
	 *
	 * @param token the token of the request being served
	 * @return the token with the access token type
	 * @since 1.2.0
	 */
	public static @NonNull SecurityToken fromBearerToken(@NonNull BearerToken token) {
		return new SecurityToken(SecurityTokenType.accessTokenInstance(), token.value());
	}

	/**
	 * Uses a token of any type, such as an ID token.
	 *
	 * @param type the kind of token
	 * @param value the nonempty token, in printable ASCII characters
	 * @return the token
	 * @throws IllegalArgumentException if {@code value} is empty or contains another character, such as a line ending
	 * @since 1.2.0
	 */
	public static @NonNull SecurityToken fromValue(@NonNull SecurityTokenType type, @NonNull String value) {
		requireNonNull(type);
		if (requireNonNull(value).isEmpty() || value.chars().anyMatch(c -> c < 0x20 || c > 0x7E))
			throw new IllegalArgumentException("A security token must be nonempty printable ASCII.");
		return new SecurityToken(type, value);
	}

	/**
	 * Returns the kind of token.
	 *
	 * @return the token type
	 * @since 1.2.0
	 */
	public @NonNull SecurityTokenType getType() { return this.type; }

	@NonNull String value() { return this.value; }

	/**
	 * Redacts the token.
	 *
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "SecurityToken{value=<redacted>}"; }
}
