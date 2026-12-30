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
import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import java.util.Optional;
import static java.util.Objects.requireNonNull;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;

/**
 * Safe synchronous caller-thread issuer events. Hooks run outside held locks and transactions and must be fast
 * and thread-safe. Failures are contained except VirtualMachineError; interruption is restored. No event includes
 * a client, subject, grant, credential, key identifier, URL, request or claims. Exactly one terminal hook follows
 * each will hook during ordinary completion; status is absent only for validation or trusted management work.
 * Terminal events describe the processing checkpoint before that hook runs. A hook that delays return or
 * changes admission/clock health can still cause a subsequent release check to withhold normal output;
 * that withholding does not emit a second terminal event. A successful event is not a delivery receipt.
 * @since 1.0.0
 */
@ThreadSafe
public interface OAuthServerObserver {
	/** Returns the shared observer whose hooks do nothing.
	 * @return disabled observer
	 * @since 1.0.0
	 */
	@CheckReturnValue static @NonNull OAuthServerObserver disabledInstance() { return DisabledOAuthServerObserver.INSTANCE; }
	/** Called once after successful construction when the port-less HTTP localhost any-port option is enabled.
	 * This event carries no configuration or request data.
	 * @since 1.0.0
	 */
	default void didEnableLocalhostAnyPortRedirects() {}
	/** Called once per authorization operation that relies on port-less HTTP localhost any-port matching.
	 * It runs before store work, even if a later admission check rejects the request. Exact matches allowed by
	 * the separate exact-localhost option do not use this relaxation. This event carries no request data.
	 * @since 1.0.0
	 */
	default void didUseLocalhostAnyPortRedirects() {}
	/** Called before handling an operation.
	 * @param endpoint fixed operation kind
	 * @since 1.0.0
	 */
	default void willHandleEndpoint(@NonNull Endpoint endpoint) {}
	/** Called after ordinary successful completion.
	 * @param endpoint fixed operation kind
	 * @param statusCode HTTP status or null for non-HTTP work
	 * @param elapsed monotonic elapsed duration
	 * @since 1.0.0
	 */
	default void didHandleEndpoint(@NonNull Endpoint endpoint, @Nullable Integer statusCode, @NonNull Duration elapsed) {}
	/** Called after an expected rejection, including explicit application denial.
	 * Called once for each operation, after any store retries. The reason can say more than the HTTP response. For
	 * example, token requests rejected with {@link OAuthServerException.Reason#REFRESH_REUSE} or
	 * {@link OAuthServerException.Reason#PKCE_MISMATCH} get the ordinary {@code invalid_grant} answer, and
	 * {@link OAuthServerException.Reason#REDIRECT_NOT_TRUSTED} gets the ordinary {@code invalid_request} answer. Keep the
	 * reason in server logs and metrics, and do not return it to the client.
	 * @param endpoint fixed operation kind
	 * @param reason fixed rejection reason
	 * @param statusCode HTTP status or null for non-HTTP work
	 * @param elapsed monotonic elapsed duration
	 * @since 1.0.0
	 */
	default void didRejectEndpoint(@NonNull Endpoint endpoint, OAuthServerException.@NonNull Reason reason,
		@Nullable Integer statusCode, @NonNull Duration elapsed) {}
	/** Called before {@link #didRejectEndpoint} when a signed assertion is the cause of the rejection.
	 * The client gets only the ordinary error, so this is where an operator sees why an assertion does not work. Anyone can
	 * send a wrong assertion, so one such event is not an attack, and a missing event does not mean that none was sent.
	 * @param kind what the assertion was presented for
	 * @param reason why it was refused
	 * @since 1.2.0
	 */
	default void didRejectAssertion(@NonNull AssertionKind kind, @NonNull AssertionRejectionReason reason) {}
	/** Called after infrastructure failure; the same fixed exception reaches the caller.
	 * @param endpoint fixed operation kind
	 * @param failure fixed exception without external causes
	 * @param elapsed monotonic elapsed duration
	 * @since 1.0.0
	 */
	default void didFailToHandleEndpoint(@NonNull Endpoint endpoint, @NonNull OAuthServerException failure, @NonNull Duration elapsed) {}
	/** What a signed assertion was presented for.
	 * @since 1.2.0
	 */
	@Immutable enum AssertionKind {
		/** To authenticate the client itself (private_key_jwt). */ CLIENT_AUTHENTICATION,
		/** To get a token for a user whom an identity provider vouches for (ID-JAG). */ IDENTITY_ASSERTION
	}
	/** Why a signed assertion was refused, in terms of what to check.
	 * @since 1.2.0
	 */
	@Immutable enum AssertionRejectionReason {
		/** Not a JWT of the expected type with the required claims, a claim that this issuer cannot honor, such as {@code cnf}, or a wrong {@code client_assertion_type}. */ MALFORMED,
		/** The application does not trust this identity provider, or not for the {@code tenant} that the assertion names. */ ISSUER_NOT_TRUSTED,
		/** It names another client than the request, its issuer and subject differ, or this client does not authenticate with a key. */ CLIENT_MISMATCH,
		/** Its audience is not exactly this issuer, or its {@code aud_tenant} is not the one that the application expects. */ AUDIENCE,
		/** It has expired, is not valid yet, or is valid for too long. Check the clocks of both sides. */ TIME,
		/** The signing algorithm is not allowed, or no current key of the signer verifies the signature. For an identity provider also: its discovery document or key set is wrong. */ KEY_OR_SIGNATURE,
		/** It names a resource that this issuer does not serve to users. */ RESOURCE,
		/** It was used before. Each request needs a new assertion. */ REPLAYED
	}
	/** Fixed operation kinds, without request or application data.
	 * @since 1.0.0
	 */
	@Immutable enum Endpoint {
		/** Browser interaction work. */ AUTHORIZATION,
		/** Token request, for any grant type. */ TOKEN,
		/** Explicit fresh deployment initialization. */ ISSUER_INITIALIZATION,
		/** Explicit first subject registration. */ SUBJECT_REGISTRATION,
		/** Credential revocation. */ REVOCATION,
		/** Registered-resource introspection. */ INTROSPECTION,
		/** Public issuer metadata. */ METADATA,
		/** Public verification keys. */ JWKS,
		/** Online issuer access-token validation. */ ACCESS_TOKEN_VALIDATION,
		/** Online validation of an access token that a client got for itself.
		 * @since 1.2.0
		 */ CLIENT_ACCESS_TOKEN_VALIDATION,
		/** Online validation for either kind of caller.
		 * @since 1.3.0
		 */ CALLER_VALIDATION,
		/** Trusted grant invalidation. */ GRANT_REVOCATION,
		/** Trusted subject invalidation. */ SUBJECT_REVOCATION,
		/** Trusted issuer-wide invalidation. */ ISSUER_REVOCATION,
		/** Trusted store maintenance. */ STORE_RESEAL
	}
}
final class DisabledOAuthServerObserver implements OAuthServerObserver {
	static final @NonNull OAuthServerObserver INSTANCE=new DisabledOAuthServerObserver();
	private DisabledOAuthServerObserver() {}
}
