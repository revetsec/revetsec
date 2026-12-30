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

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;

/**
 * Errors of the DPoP authentication scheme (RFC 9449 section 7.1) and their HTTP status codes.
 * A request without a DPoP credential gets a 401 challenge without an error; application permission decisions
 * select insufficient_scope. Later releases may add values, so switches need a default branch.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public enum DpopError {
	/** The Authorization header is malformed or repeated. */
	INVALID_REQUEST(400, "invalid_request"),
	/** The access token was refused, or is not bound to the key that signed the proof. */
	INVALID_TOKEN(401, "invalid_token"),
	/** The DPoP proof is missing, malformed, refused, for another request, not current or already used. */
	INVALID_DPOP_PROOF(401, "invalid_dpop_proof"),
	/** The app requires permissions not granted by the token. */
	INSUFFICIENT_SCOPE(403, "insufficient_scope"),
	/** The authenticated user needs a stronger or more recent login.
	 * @since 1.3.0
	 */
	INSUFFICIENT_USER_AUTHENTICATION(401, "insufficient_user_authentication");

	private final @NonNull Integer statusCode;
	private final @NonNull String wireValue;
	DpopError(@NonNull Integer statusCode, @NonNull String wireValue) {
		this.statusCode = statusCode; this.wireValue = wireValue;
	}
	/**
	 * Returns the HTTP status code to answer with.
	 * @return the status code
	 * @since 1.2.0
	 */
	public @NonNull Integer getStatusCode() { return this.statusCode; }
	/**
	 * Returns the protocol error value.
	 * @return the wire value
	 * @since 1.2.0
	 */
	public @NonNull String getWireValue() { return this.wireValue; }

	static @NonNull DpopError fromReason(AccessTokenValidationException.@NonNull Reason reason) {
		return switch (reason) {
			case MALFORMED_REQUEST -> INVALID_REQUEST;
			case PROOF_MISSING, PROOF_MALFORMED, PROOF_JWS_REJECTED, PROOF_METHOD_MISMATCH, PROOF_URI_MISMATCH,
					PROOF_NOT_CURRENT, PROOF_TOKEN_HASH_MISMATCH, PROOF_REPLAYED -> INVALID_DPOP_PROOF;
			default -> INVALID_TOKEN;
		};
	}
}
