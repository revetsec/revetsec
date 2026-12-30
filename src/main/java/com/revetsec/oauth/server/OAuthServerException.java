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
import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import static java.util.Objects.requireNonNull;
import com.revetsec.RevetsecException;
import com.revetsec.ErrorCategory;
import javax.annotation.concurrent.NotThreadSafe;

/**
 * The sealed issuer exception family. Fixed reasons and messages contain no request or application data.
 * External causes and suppressed exceptions are never retained. Transience is not permission to retransmit
 * a code, refresh or revocation request. An unknown commit outcome is always nontransient and needs reconciliation.
 * @since 1.0.0
 */
@NotThreadSafe
public abstract sealed class OAuthServerException extends RevetsecException permits OAuthServerValidationException,
	OAuthServerStoreException, OAuthServerTransportException, OAuthServerConfigurationException, OAuthServerSigningException {
	private static final long serialVersionUID=1L;
	/** The fixed classification.
	 * @serial
	 */
	private final @NonNull Reason reason;
	OAuthServerException(@NonNull Reason reason, boolean transientFailure) {
		super(requireNonNull(reason).category,transientFailure,reason.message,null); this.reason=reason;
	}
	/** Returns the fixed issuer reason; it is not an external OAuth error string.
	 * @return fixed issuer reason
	 * @since 1.0.0
	 */
	@CheckReturnValue public final @NonNull Reason getReason() { return this.reason; }
	/** Returns a fixed description without causes, credentials or application data.
	 * @return fixed description
	 * @since 1.0.0
	 */
	@SuppressWarnings("OverrideThrowableToString") // The exact redacted diagnostic is part of the public safety contract.
	@Override public final @NonNull String toString() { return "OAuthServerException{"+this.reason+"}"; }
	enum Kind { VALIDATION, STORE, TRANSPORT, CONFIGURATION, SIGNING }
	/** Fixed classifications; a later release may add values. Callers must include a default branch rather than
	 * switching exhaustively. Different reasons may deliberately share the same safe wire error.
	 * @since 1.0.0
	 */
	@Immutable public enum Reason {
		/** The OAuth server request is malformed. */
		MALFORMED_REQUEST(Kind.VALIDATION,ErrorCategory.MALFORMED_INPUT,"The OAuth server request is malformed."),
		/** The OAuth server request method is not supported. */
		METHOD_NOT_ALLOWED(Kind.VALIDATION,ErrorCategory.UNSUPPORTED,"The OAuth server request method is not supported."),
		/** The OAuth server grant type is not supported. */
		UNSUPPORTED_GRANT_TYPE(Kind.VALIDATION,ErrorCategory.UNSUPPORTED,"The OAuth server grant type is not supported."),
		/** The OAuth server response type is not supported. */
		UNSUPPORTED_RESPONSE_TYPE(Kind.VALIDATION,ErrorCategory.UNSUPPORTED,"The OAuth server response type is not supported."),
		/**
		 * The OAuth server client is not recognized. The client repository has no registration for the client ID, and it is
		 * not the URL of a client metadata document that this server may fetch. A revocation request only needs a
		 * well-formed metadata URL for this. The HTTP response is the same as for {@link #INVALID_CLIENT}.
		 */
		UNKNOWN_CLIENT(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server client is not recognized."),
		/** The OAuth server client authentication failed. */
		INVALID_CLIENT(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server client authentication failed."),
		/**
		 * The OAuth server client is not authorized. Its registration does not permit authorization codes, tokens for the
		 * client itself or identity assertions, whichever the request needs, its metadata document does not list the grant
		 * type for identity assertions, or, at the introspection endpoint, its registration does not permit the resource.
		 * The authorization endpoint, which anyone can ask, gives the same HTTP
		 * response as for {@link #UNKNOWN_CLIENT}, so that it does not show that such a client exists.
		 */
		UNAUTHORIZED_CLIENT(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server client is not authorized."),
		/**
		 * The OAuth server redirect is not trusted. The authorization request names a redirect URI that the client's
		 * registration or metadata document does not list, or a loopback redirect that this server does not allow. A
		 * pending interaction has this reason when the client no longer lists its redirect URI. The HTTP response is the
		 * same as for {@link #MALFORMED_REQUEST}, and the browser is not sent to the redirect URI.
		 */
		REDIRECT_NOT_TRUSTED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server redirect is not trusted."),
		/**
		 * The OAuth server request requires PKCE. The authorization request has no S256 code challenge, or the code
		 * exchange has no code verifier. The HTTP response is the same as for {@link #MALFORMED_REQUEST}, which is also the
		 * reason for a challenge or verifier with invalid syntax.
		 */
		PKCE_REQUIRED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server request requires PKCE."),
		/**
		 * The OAuth server PKCE check failed. The authorization code matches the client, resource and redirect of the
		 * request, but the code verifier does not match the challenge from the authorization request. The code is not used
		 * and no grant ends. The HTTP response is the same {@code invalid_grant} answer as for {@link #INVALID_GRANT}.
		 */
		PKCE_MISMATCH(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server PKCE check failed."),
		/** The OAuth server resource is not permitted. */
		INVALID_RESOURCE(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server resource is not permitted."),
		/** The OAuth server scope is not permitted. */
		INVALID_SCOPE(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server scope is not permitted."),
		/** The OAuth server interaction has expired. */
		INTERACTION_EXPIRED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server interaction has expired."),
		/**
		 * The OAuth server interaction is no longer pending. The browser that owns the interaction had already completed or
		 * denied it, for example with a second click or the back button. The HTTP response is the same as for
		 * {@link #MALFORMED_REQUEST}.
		 */
		INTERACTION_REUSED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server interaction is no longer pending."),
		/**
		 * The OAuth server grant is invalid. The authorization code or refresh token is unknown, has expired, belongs to
		 * another client, resource or redirect, its grant has ended, or the grant policy, the server configuration or the
		 * client's registration or metadata document no longer allows it. An authorization code that is presented a second time also has this reason, and that request ends its grant.
		 */
		INVALID_GRANT(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server grant is invalid."),
		/** A required DPoP proof was missing or invalid.
		 * @since 1.3.0 */
		INVALID_DPOP_PROOF(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The DPoP proof was missing or invalid."),
		/**
		 * The OAuth server refresh credential was reused. The authenticated client presented a refresh token that had
		 * already been exchanged for another one. The grant has ended, with every access token and refresh token issued
		 * from it. This can be theft, or an honest client that sent the same token twice. The HTTP response is the same
		 * {@code invalid_grant} answer as for {@link #INVALID_GRANT}.
		 */
		REFRESH_REUSE(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server refresh credential was reused."),
		/** The OAuth server token is not active. */
		TOKEN_REVOKED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server token is not active."),
		/**
		 * The OAuth server authorization was denied. The user or the application denied it, or the client may use none of the
		 * resources that a good identity assertion names.
		 */
		ACCESS_DENIED(Kind.VALIDATION,ErrorCategory.VALIDATION_FAILURE,"The OAuth server authorization was denied."),
		/** The OAuth server store is unavailable. */
		STORE_UNAVAILABLE(Kind.STORE,ErrorCategory.TRANSPORT,"The OAuth server store is unavailable."),
		/**
		 * The OAuth server store state is invalid. A record is damaged or missing that must exist, for example because
		 * {@link OAuthAuthorizationServer#establishNewSubject(String)} was never called for the user.
		 */
		STORE_CORRUPT(Kind.STORE,ErrorCategory.CONFIGURATION,"The OAuth server store state is invalid."),
		/** The OAuth server commit outcome is unknown. */
		COMMIT_OUTCOME_UNKNOWN(Kind.STORE,ErrorCategory.TRANSPORT,"The OAuth server commit outcome is unknown."),
        /** The OAuth server transition committed but its result was not admitted. */
        COMMIT_CONFIRMED_NOT_ADMITTED(Kind.STORE,ErrorCategory.TRANSPORT,"The OAuth server transition committed but its result was not admitted."),
		/** The OAuth server client metadata is unavailable. */
		CLIENT_METADATA_UNAVAILABLE(Kind.TRANSPORT,ErrorCategory.TRANSPORT,"The OAuth server client metadata is unavailable."),
		/**
		 * An identity provider's discovery document or keys could not be fetched, so an identity assertion could not be
		 * checked. The assertion is not used up; the client may send it again.
		 * @since 1.2.0
		 */
		IDENTITY_ISSUER_UNAVAILABLE(Kind.TRANSPORT,ErrorCategory.TRANSPORT,"The identity provider's keys are unavailable."),
		/** The OAuth server configuration is invalid. */
		CONFIGURATION_INVALID(Kind.CONFIGURATION,ErrorCategory.CONFIGURATION,"The OAuth server configuration is invalid."),
		/** The OAuth server response could not be signed. */
		SIGNING_FAILED(Kind.SIGNING,ErrorCategory.CONFIGURATION,"The OAuth server response could not be signed."),
		/** The OAuth server is unavailable. Generic dependency/budget failure does not establish transience. */
		SERVICE_UNAVAILABLE(Kind.TRANSPORT,ErrorCategory.TRANSPORT,"The OAuth server is unavailable.");
		private final @NonNull Kind kind;
		private final @NonNull ErrorCategory category;
		private final @NonNull String message;
		Reason(@NonNull Kind kind, @NonNull ErrorCategory category, @NonNull String message) { this.kind=kind; this.category=category; this.message=message; }
		void requireKind(@NonNull Kind expected) { if(this.kind!=requireNonNull(expected)) throw OAuthStoreFormat.invalid(); }
	}
}
