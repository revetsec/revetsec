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

import java.net.URI;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/**
 * An RFC 8693 token type identifier: it says what kind of token a value is, not what the token permits. Identifiers
 * are compared as exact strings.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class SecurityTokenType {
	private static final int MAXIMUM_URI_LENGTH = 255;
	private static final SecurityTokenType ACCESS_TOKEN = new SecurityTokenType("urn:ietf:params:oauth:token-type:access_token");
	private static final SecurityTokenType ID_TOKEN = new SecurityTokenType("urn:ietf:params:oauth:token-type:id_token");
	private final @NonNull String uri;

	private SecurityTokenType(@NonNull String uri) { this.uri = uri; }

	/**
	 * Returns the type of an OAuth access token, {@code urn:ietf:params:oauth:token-type:access_token}.
	 *
	 * @return the access token type
	 * @since 1.2.0
	 */
	public static @NonNull SecurityTokenType accessTokenInstance() { return ACCESS_TOKEN; }

	/**
	 * Returns the type of an OpenID Connect ID token, {@code urn:ietf:params:oauth:token-type:id_token}.
	 *
	 * @return the ID token type
	 * @since 1.2.0
	 */
	public static @NonNull SecurityTokenType idTokenInstance() { return ID_TOKEN; }

	/**
	 * Names any other type, such as {@code urn:ietf:params:oauth:token-type:jwt} or one that a provider defines.
	 *
	 * @param uri an absolute URI of at most 255 printable ASCII characters
	 * @return the type
	 * @throws IllegalArgumentException if {@code uri} is not such a URI
	 * @since 1.2.0
	 */
	public static @NonNull SecurityTokenType fromUri(@NonNull String uri) {
		if (requireNonNull(uri).length() > MAXIMUM_URI_LENGTH || uri.chars().anyMatch(c -> c <= 0x20 || c > 0x7E)
				|| !URI.create(uri).isAbsolute())
			throw new IllegalArgumentException("A token type must be an absolute ASCII URI of at most 255 characters.");
		return new SecurityTokenType(uri);
	}

	/**
	 * Returns the identifier exactly as sent and received.
	 *
	 * @return the token type URI
	 * @since 1.2.0
	 */
	public @NonNull String getUri() { return this.uri; }

	/**
	 * Compares identifiers as exact strings.
	 *
	 * @param other the other object
	 * @return whether both name the same type
	 * @since 1.2.0
	 */
	@Override public boolean equals(@Nullable Object other) {
		return other instanceof SecurityTokenType type && this.uri.equals(type.uri);
	}

	/**
	 * Returns a hash consistent with {@link #equals}.
	 *
	 * @return the hash
	 * @since 1.2.0
	 */
	@Override public int hashCode() { return this.uri.hashCode(); }

	/**
	 * Describes the type. It is not secret.
	 *
	 * @return a description with the identifier
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "SecurityTokenType{uri=" + this.uri + "}"; }
}
