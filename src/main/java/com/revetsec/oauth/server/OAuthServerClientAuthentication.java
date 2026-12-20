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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import static java.util.Objects.requireNonNull;

/**
 * Trusted registered-client authentication policy: public, confidential with a client secret, or confidential with the
 * client's own key. Construction performs no callback or I/O. The verifier must be thread safe.
 * <p>
 * At the token and revocation endpoints a client may send its secret in the Basic Authorization header
 * (client_secret_basic) or in the form body (client_secret_post). Introspection accepts only the header. A client with a key
 * sends a signed assertion in the form body instead (private_key_jwt). A request with
 * more than one form of authentication is refused as {@link OAuthServerException.Reason#MALFORMED_REQUEST} before the
 * client repository or the verifier is called. Keep request bodies of these endpoints out of your logs.
 * <p>
 * With the header, the form body may also carry the client_id parameter. It must equal the decoded client ID
 * from the header exactly; a different or empty value is refused in the same way.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class OAuthServerClientAuthentication {
	private static final @NonNull OAuthServerClientAuthentication PUBLIC = new OAuthServerClientAuthentication(null, null, null);
	private final @Nullable OAuthClientSecretVerifier verifier;
	private final @Nullable JwksSource jwksSource;
	private final @Nullable JwsAlgorithm assertionAlgorithm;
	private OAuthServerClientAuthentication(@Nullable OAuthClientSecretVerifier verifier, @Nullable JwksSource jwksSource,
			@Nullable JwsAlgorithm assertionAlgorithm) {
		this.verifier = verifier; this.jwksSource = jwksSource; this.assertionAlgorithm = assertionAlgorithm;
	}
	/**
	 * Selects public-client authentication (none).
	 * @return the public-client policy
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull OAuthServerClientAuthentication publicClientInstance() { return PUBLIC; }
	/**
	 * Selects a confidential client whose secret the application verifies, from the header or the form body.
	 * @param verifier the application callback; never called during construction
	 * @return the confidential policy
	 * @throws NullPointerException if verifier is null
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull OAuthServerClientAuthentication fromClientSecretVerifier(@NonNull OAuthClientSecretVerifier verifier) {
		return new OAuthServerClientAuthentication(requireNonNull(verifier), null, null);
	}
	/**
	 * Selects a confidential client that signs an assertion with its private key (private_key_jwt, RFC 7523). Its public keys come
	 * from a fixed {@link com.revetsec.jose.StaticJwksSource}, or from a {@link com.revetsec.jose.RemoteJwksSource} for a
	 * key-set address that you chose. Keep one remote source for each client and reuse it in every registration you return,
	 * because it holds the cached keys.
	 * <p>
	 * {@link OAuthAuthorizationServer.Builder#clientAssertionAlgorithms(java.util.Set)} turns this method on and describes
	 * which assertions are accepted. While it is off, every request of this client is refused as
	 * {@link OAuthServerException.Reason#INVALID_CLIENT}. The client can replace its keys without losing its grants.
	 * @param jwksSource the client's public keys; nothing is fetched during construction
	 * @return the confidential policy
	 * @throws NullPointerException if jwksSource is null
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public static @NonNull OAuthServerClientAuthentication fromJwksSource(@NonNull JwksSource jwksSource) {
		return fromJwksSource(jwksSource, null);
	}
	/** Also fixes the one algorithm that the client's metadata document names, if it names one. */
	static @NonNull OAuthServerClientAuthentication fromJwksSource(@NonNull JwksSource jwksSource, @Nullable JwsAlgorithm algorithm) {
		return new OAuthServerClientAuthentication(null, requireNonNull(jwksSource), algorithm);
	}
	boolean isConfidential() { return method() != OAuthServerClientIdentity.Method.NONE; }
	OAuthServerClientIdentity.@NonNull Method method() {
		if (this.jwksSource != null) return OAuthServerClientIdentity.Method.PRIVATE_KEY_JWT;
		return this.verifier == null ? OAuthServerClientIdentity.Method.NONE : OAuthServerClientIdentity.Method.CLIENT_SECRET;
	}
	@Nullable OAuthClientSecretVerifier verifier() { return this.verifier; }
	@Nullable JwksSource jwksSource() { return this.jwksSource; }
	@Nullable JwsAlgorithm assertionAlgorithm() { return this.assertionAlgorithm; }
	/**
	 * Redacts the strategy and callback from diagnostics.
	 * @return a fixed description
	 * @since 1.0.0
	 */
	@Override public @NonNull String toString() { return "OAuthServerClientAuthentication{configuration=<redacted>}"; }
}
