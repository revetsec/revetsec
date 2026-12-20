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

import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.encoding.StandardBase64;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import java.util.function.Function;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;

/** Registry-only lookup/authentication. OAuthServerClientSelection owns eligible metadata fallback. */
final class OAuthServerClientAdmission {
	private OAuthServerClientAdmission() {}
	static @NonNull OAuthServerClientRegistration registered(@NonNull String id,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline, @NonNull OAuthServerIngressLimits limits) {
		return findRegistered(id, repository, deadline, limits).orElseThrow(() -> failure(UNKNOWN_CLIENT));
	}
	static @NonNull Optional<@NonNull OAuthServerClientRegistration> findRegistered(@NonNull String id,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline, @NonNull OAuthServerIngressLimits limits) {
		requireNonNull(repository); requireNonNull(deadline); requireNonNull(limits);
		requireClientId(id, limits);
		Optional<OAuthServerClientRegistration> found;
		try { found = repository.findRegisteredClient(id, remaining(deadline)); }
		catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable exception) { throw infrastructure(exception); }
		remaining(deadline);
		if (found == null) throw failure(INFRASTRUCTURE);
		if (found.isEmpty()) return Optional.empty();
		OAuthServerClientRegistration client = found.orElseThrow();
		if (!id.equals(client.getClientId())) throw failure(INFRASTRUCTURE);
		if (client.getRedirectUris().size() > limits.redirects || client.getAllowedScopesByResource().size() > limits.resources
				|| client.getIntrospectionResources().size() > limits.resources) throw failure(INFRASTRUCTURE);
		for (var scopes : client.getAllowedScopesByResource().values()) {
			if (scopes.size() > limits.scopes) throw failure(INFRASTRUCTURE);
			for (String scope : scopes) if (scope.length() > limits.scopeLength) throw failure(INFRASTRUCTURE);
		}
		return Optional.of(client);
	}
	/** The registration that this request proves to be, in the way that the registration requires. */
	static @NonNull OAuthServerClientRegistration authenticate(@NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline, @NonNull OAuthServerIngressLimits limits) {
		requireNonNull(request);
		if (request.endpoint() == OAuthServerRequest.Endpoint.AUTHORIZATION) throw OAuthServerRequest.invalid();
		// OAuthServerClientSelection checks an assertion. It must never count as no authentication here.
		if (request.clientMethod() == OAuthServerClientIdentity.Method.PRIVATE_KEY_JWT) throw failure(INVALID_CLIENT);
		String header = request.authorization();
		if (header != null) return basic(header, request, repository, deadline, limits);
		String id = request.value("client_id"); if (id == null || id.isEmpty()) throw failure(INVALID_CLIENT);
		byte[] secret = request.clientSecret();
		if (secret != null) {
			try { return verified(id, secret, repository, deadline, limits); } finally { Arrays.fill(secret, (byte) 0); }
		}
		OAuthServerClientRegistration client = registered(id, repository, deadline, limits);
		if (client.getAuthentication().isConfidential() || request.endpoint() == OAuthServerRequest.Endpoint.INTROSPECTION)
			throw failure(INVALID_CLIENT);
		return client;
	}
	private static @NonNull OAuthServerClientRegistration basic(@NonNull String header, @NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline, @NonNull OAuthServerIngressLimits limits) {
		byte[] decoded = basic(header);
		byte @Nullable [] secret = null;
		try {
			int colon = 0; while (colon < decoded.length && decoded[colon] != ':') colon++;
			if (colon == decoded.length || colon > limits.clientIdLength) throw failure(INVALID_CLIENT);
			byte[] idBytes = FormUrlEncoding.decodeSecret(decoded, 0, colon);
			String id;
			try { id = StrictUtf8.decode(idBytes); } finally { Arrays.fill(idBytes, (byte) 0); }
			secret = FormUrlEncoding.decodeSecret(decoded, colon + 1, decoded.length);
			// Any defect in the header itself is reported first, as a failed authentication.
			requireClientId(id, limits);
			// RFC 6749 section 3.2.1 lets the body name the client that Basic authenticates. It carries no
			// credential, so only an exact copy of the decoded ID passes, before any lookup or secret check.
			String named = request.value("client_id");
			if (named != null && !named.equals(id)) throw OAuthServerRequest.invalid();
			return verified(id, secret, repository, deadline, limits);
		} catch (EncodingException exception) { throw failure(INVALID_CLIENT); }
		finally { Arrays.fill(decoded, (byte) 0); if (secret != null) Arrays.fill(secret, (byte) 0); }
	}
	/** The one secret check, wherever the request carried the secret. */
	private static @NonNull OAuthServerClientRegistration verified(@NonNull String id, byte @NonNull [] secret,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline, @NonNull OAuthServerIngressLimits limits) {
		OAuthServerClientRegistration client = registered(id, repository, deadline, limits);
		OAuthClientSecretVerifier verifier = client.getAuthentication().verifier();
		if (verifier == null) throw failure(INVALID_CLIENT);
		Boolean accepted;
		try { accepted = verifier.verifiesClientSecret(id, secret, remaining(deadline)); }
		catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable exception) { throw infrastructure(exception); }
		remaining(deadline);
		if (accepted == null) throw failure(INFRASTRUCTURE);
		if (!accepted) throw failure(INVALID_CLIENT);
		return client;
	}
	private static void requireClientId(@NonNull String id, @NonNull OAuthServerIngressLimits limits) {
		try { OAuthServerConfiguration.text(id, limits.clientIdLength); }
		catch (IllegalArgumentException failure) { throw failure(INVALID_CLIENT); }
	}
	private static byte @NonNull [] basic(@NonNull String header) {
		// Basic is case-insensitive; exactly one SP and canonical padded Base64, no OWS/comma combination.
		if (header.length() <= 6 || !header.regionMatches(true, 0, "Basic ", 0, 6)) throw failure(INVALID_CLIENT);
		try { return StandardBase64.decode(header.substring(6)); }
		catch (EncodingException exception) { throw failure(INVALID_CLIENT); }
	}
	/** Asks the application. A null answer, an exception or a used-up deadline is a fault of this issuer, not of the request. */
	static <T> @NonNull T callback(@NonNull Deadline deadline, @NonNull Function<@NonNull Duration, @Nullable T> question) {
		T answer;
		try { answer = question.apply(remaining(deadline)); }
		catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable exception) { throw infrastructure(exception); }
		remaining(deadline);
		if (answer == null) throw failure(INFRASTRUCTURE);
		return answer;
	}
	private static @NonNull OAuthServerAdmissionFailure infrastructure(@NonNull Throwable exception) {
		if (exception instanceof InterruptedException) Thread.currentThread().interrupt();
		return failure(INFRASTRUCTURE);
	}
	static @NonNull Duration remaining(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted()) throw failure(INFRASTRUCTURE);
		Duration remaining = deadline.remaining(); if (remaining.isNegative() || remaining.isZero()) throw failure(INFRASTRUCTURE);
		return remaining;
	}
	static @NonNull OAuthServerAdmissionFailure failure(OAuthServerAdmissionFailure.@NonNull Reason reason) {
		return new OAuthServerAdmissionFailure(reason);
	}
}
