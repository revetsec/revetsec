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
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.List;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;

/** Fixed local HTTP translation, independent of untrusted redirect/state/description or exception text. */
final class OAuthServerFailureBoundary {
	private OAuthServerFailureBoundary() {}
	static @NonNull OAuthServerException admission(@NonNull OAuthServerAdmissionFailure failure) {
		return switch(requireNonNull(failure).reason()) {
			case INVALID_TOKEN -> OAuthServerValidationException.fromReason(TOKEN_REVOKED);
			case INVALID_GRANT -> OAuthServerValidationException.fromReason(INVALID_GRANT);
			case INVALID_DPOP_PROOF -> OAuthServerValidationException.fromReason(INVALID_DPOP_PROOF);
			case PKCE_MISMATCH -> OAuthServerValidationException.fromReason(PKCE_MISMATCH);
			case REFRESH_REUSE -> OAuthServerValidationException.fromReason(REFRESH_REUSE);
			case INVALID_REQUEST -> OAuthServerValidationException.fromReason(MALFORMED_REQUEST);
			case REDIRECT_NOT_TRUSTED -> OAuthServerValidationException.fromReason(REDIRECT_NOT_TRUSTED);
			case PKCE_REQUIRED -> OAuthServerValidationException.fromReason(PKCE_REQUIRED);
			case INTERACTION_REUSED -> OAuthServerValidationException.fromReason(INTERACTION_REUSED);
			case UNKNOWN_CLIENT -> OAuthServerValidationException.fromReason(UNKNOWN_CLIENT);
			case INVALID_CLIENT -> OAuthServerValidationException.fromReason(INVALID_CLIENT);
			case UNAUTHORIZED_CLIENT -> OAuthServerValidationException.fromReason(UNAUTHORIZED_CLIENT);
			case INVALID_SCOPE -> OAuthServerValidationException.fromReason(INVALID_SCOPE);
			case INVALID_TARGET -> OAuthServerValidationException.fromReason(INVALID_RESOURCE);
			case ACCESS_DENIED -> OAuthServerValidationException.fromReason(ACCESS_DENIED);
			case UNSUPPORTED_RESPONSE_TYPE -> OAuthServerValidationException.fromReason(UNSUPPORTED_RESPONSE_TYPE);
			case UNSUPPORTED_GRANT_TYPE -> OAuthServerValidationException.fromReason(UNSUPPORTED_GRANT_TYPE);
			case INFRASTRUCTURE -> OAuthServerTransportException.fromReason(SERVICE_UNAVAILABLE,false);
			case CONFIGURATION -> OAuthServerConfigurationException.fromReason(CONFIGURATION_INVALID);
		};
	}
	static @NonNull OAuthServerStoreException store(@NonNull OAuthStoreFailure failure) {
		return OAuthServerStoreException.fromReason(switch(requireNonNull(failure).reason()) {
			case UNAVAILABLE -> STORE_UNAVAILABLE; case CORRUPT_STATE -> STORE_CORRUPT; case COMMIT_OUTCOME_UNKNOWN -> COMMIT_OUTCOME_UNKNOWN; case COMMIT_CONFIRMED_NOT_ADMITTED -> COMMIT_CONFIRMED_NOT_ADMITTED;
		},false);
	}
	static @NonNull OAuthServerResponse failure(@NonNull OAuthServerException failure, int bodyCap, int headerCap) {
		requireNonNull(failure); return local(503,"server_error",null,null,false,bodyCap,headerCap);
	}
	/** What the client of a refused identity assertion is told, for the administrator who tests the connection; null for nothing. */
	static @Nullable String identityAssertionDescription(@NonNull OAuthServerAdmissionFailure failure) {
		OAuthServerAdmissionFailure.AssertionRejection assertion = failure.assertion();
		if (assertion != null && assertion.kind() != OAuthServerObserver.AssertionKind.IDENTITY_ASSERTION) return null;
		if (assertion == null) return switch (failure.reason()) {
			case INVALID_TARGET -> "The requested resource is not available.";
			case ACCESS_DENIED -> "The user or the client may not use this resource.";
			default -> null;
		};
		return switch (assertion.reason()) {
			// One text for all of these, because the difference would tell which identity providers are trusted.
			case MALFORMED, ISSUER_NOT_TRUSTED, KEY_OR_SIGNATURE -> "The identity assertion was not accepted.";
			case CLIENT_MISMATCH, AUDIENCE -> "The identity assertion is for another server, client or organization.";
			case TIME -> "The identity assertion has expired, is not valid yet, or is valid for too long.";
			case RESOURCE -> "The requested resource is not available.";
			case REPLAYED -> "The identity assertion was already used.";
		};
	}
	static @NonNull OAuthServerResponse rejection(OAuthServerRequest.@NonNull Endpoint endpoint,
		OAuthServerException.@NonNull Reason reason, boolean basicAuthenticationUsed, int bodyCap, int headerCap) {
		return rejection(endpoint, reason, basicAuthenticationUsed, null, bodyCap, headerCap);
	}
	/** @param description one of this issuer's own fixed sentences, never request data; null for an error without one */
	static @NonNull OAuthServerResponse rejection(OAuthServerRequest.@NonNull Endpoint endpoint,
		OAuthServerException.@NonNull Reason reason, boolean basicAuthenticationUsed, @Nullable String description, int bodyCap, int headerCap) {
		requireNonNull(endpoint); requireNonNull(reason).requireKind(OAuthServerException.Kind.VALIDATION);
		String error=switch(reason) {
			case INVALID_CLIENT,UNKNOWN_CLIENT -> "invalid_client";
			// Anyone can ask the authorization endpoint, without a secret. It must not show that a machine or resource server exists.
			case UNAUTHORIZED_CLIENT -> endpoint==OAuthServerRequest.Endpoint.AUTHORIZATION ? "invalid_client" : "unauthorized_client";
			case UNSUPPORTED_GRANT_TYPE -> "unsupported_grant_type";
			case UNSUPPORTED_RESPONSE_TYPE -> "unsupported_response_type";
			case INVALID_SCOPE -> "invalid_scope";
			case INVALID_RESOURCE -> "invalid_target";
			case INVALID_GRANT,REFRESH_REUSE,PKCE_MISMATCH -> "invalid_grant";
			case INVALID_DPOP_PROOF -> "invalid_dpop_proof";
			case ACCESS_DENIED -> "access_denied";
			default -> "invalid_request";
		};
		boolean challenge=error.equals("invalid_client") && endpoint!=OAuthServerRequest.Endpoint.AUTHORIZATION
			&& (basicAuthenticationUsed || endpoint==OAuthServerRequest.Endpoint.INTROSPECTION);
		String allow=reason==METHOD_NOT_ALLOWED ? endpoint==OAuthServerRequest.Endpoint.AUTHORIZATION ? "GET" : "POST" : null;
		return local(allow!=null ? 405 : challenge ? 401 : 400,error,description,allow,challenge,bodyCap,headerCap);
	}
	private static @NonNull OAuthServerResponse local(int status, @NonNull String error, @Nullable String description, @Nullable String allow,
		boolean challenge, int bodyCap, int headerCap) {
		byte[] body=("{\"error\":\""+error+(description==null ? "" : "\",\"error_description\":\""+description)+"\"}").getBytes(StandardCharsets.US_ASCII);
		Map<String,List<String>> headers=OAuthServerResponse.privateHeaders(body.length);
		if(allow!=null) headers.put("Allow",List.of(allow));
		if(challenge) headers.put("WWW-Authenticate",List.of("Basic realm=\"oauth\""));
		return OAuthServerResponse.prepare(status,headers,null,body,bodyCap,headerCap);
	}
}
