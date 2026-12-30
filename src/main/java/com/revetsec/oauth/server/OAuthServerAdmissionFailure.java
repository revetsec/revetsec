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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** Internal fixed classification; the future endpoint boundary translates it without retaining remote data. */
final class OAuthServerAdmissionFailure extends RuntimeException {
	private static final long serialVersionUID = 1L;
	enum Reason { INVALID_DPOP_PROOF, INVALID_TOKEN, INVALID_GRANT, PKCE_MISMATCH, REFRESH_REUSE, INVALID_REQUEST, REDIRECT_NOT_TRUSTED, PKCE_REQUIRED, INTERACTION_REUSED,
		UNKNOWN_CLIENT, INVALID_CLIENT, UNAUTHORIZED_CLIENT, INVALID_SCOPE, INVALID_TARGET, ACCESS_DENIED,
		UNSUPPORTED_RESPONSE_TYPE, UNSUPPORTED_GRANT_TYPE, INFRASTRUCTURE, CONFIGURATION }
	private final @NonNull Reason reason;
	private final @Nullable AssertionRejection assertion;
	OAuthServerAdmissionFailure(@NonNull Reason reason) { this(reason, null); }
	private OAuthServerAdmissionFailure(@NonNull Reason reason, @Nullable AssertionRejection assertion) {
		super("OAuth server admission failed.", null, false, false);
		this.reason = java.util.Objects.requireNonNull(reason); this.assertion = assertion;
	}
	/** A refused identity assertion. The observer learns why; the client learns only as much as its fixed error text says. */
	static @NonNull OAuthServerAdmissionFailure identityAssertion(OAuthServerObserver.@NonNull AssertionRejectionReason reason) {
		return new OAuthServerAdmissionFailure(Reason.INVALID_GRANT, new AssertionRejection(OAuthServerObserver.AssertionKind.IDENTITY_ASSERTION, reason));
	}
	/** A refused client assertion. The client learns only that it is not authenticated; the observer learns why. */
	static @NonNull OAuthServerAdmissionFailure clientAssertion(OAuthServerObserver.@NonNull AssertionRejectionReason reason) {
		return new OAuthServerAdmissionFailure(Reason.INVALID_CLIENT, new AssertionRejection(OAuthServerObserver.AssertionKind.CLIENT_AUTHENTICATION, reason));
	}
	record AssertionRejection(OAuthServerObserver.@NonNull AssertionKind kind, OAuthServerObserver.@NonNull AssertionRejectionReason reason) implements java.io.Serializable {}
	@NonNull Reason reason() { return this.reason; }
	@Nullable AssertionRejection assertion() { return this.assertion; }
}
