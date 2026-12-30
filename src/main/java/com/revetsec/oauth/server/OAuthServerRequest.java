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
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.http.MediaType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.nio.charset.StandardCharsets;
import java.net.URI;
import com.revetsec.internal.http.Deadline;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_REQUEST;

/** Bounded, collapse-free wire admission. Trusted edge owns raw allocation, framing, routing and TLS. */
final class OAuthServerRequest implements AutoCloseable {
	enum Endpoint { AUTHORIZATION, TOKEN, REVOCATION, INTROSPECTION }
	private static final @NonNull Set<@NonNull String> RECOGNIZED = Set.of("response_type", "client_id", "dpop_jkt",
			"redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource", "grant_type",
			"code", "code_verifier", "refresh_token", "assertion", "token", "token_type_hint", "client_secret", "client_assertion",
			"client_assertion_type", "request", "request_uri", "response_mode", "authorization_details", "username", "password");
	private static final @NonNull Set<@NonNull String> UNSUPPORTED = Set.of("client_secret", "request", "request_uri",
			"authorization_details", "username", "password");
	private final @NonNull Endpoint endpoint;
	private final @NonNull Map<@NonNull String, @NonNull String> parameters;
	private final @Nullable String authorization;
	private final byte @Nullable [] clientSecret;
	private final @Nullable ClientAssertion clientAssertion;
	private @Nullable String rawProof;
	private @Nullable OAuthIssuerProof proof;
	private OAuthServerRequest(@NonNull Endpoint endpoint, @NonNull Map<@NonNull String, @NonNull String> parameters,
			@Nullable String authorization, byte @Nullable [] clientSecret, @Nullable ClientAssertion clientAssertion) {
		this.endpoint = endpoint; this.parameters = Map.copyOf(parameters); this.authorization = authorization;
		this.clientSecret = clientSecret; this.clientAssertion = clientAssertion;
	}
	static @NonNull OAuthServerRequest parse(@NonNull Endpoint endpoint, @NonNull String method,
			@Nullable String rawQuery, byte @NonNull [] body,
			@NonNull Map<@NonNull String, @NonNull List<@NonNull String>> rawHeaders,
			@NonNull OAuthServerIngressLimits limits) {
		requireNonNull(endpoint); requireNonNull(method); requireNonNull(body); requireNonNull(rawHeaders); requireNonNull(limits);
		// All aggregate caps precede substrings, decoding, copies or normalization of hostile inputs.
		if (body.length > limits.bodyBytes || (rawQuery != null && rawQuery.length() > limits.queryLength)) throw invalid();
		Map<String, String> headers = headers(rawHeaders, limits.headerBytes);
		if (headers.containsKey("content-encoding")) throw invalid();
		boolean authorizationEndpoint = endpoint == Endpoint.AUTHORIZATION;
		if (!method.equals(authorizationEndpoint ? "GET" : "POST")) throw invalid();
		Map<String, String> parameters = new LinkedHashMap<>();
		byte[] clientSecret = null;
		boolean accepted = false;
		try {
			int fields = parameters(rawQuery == null ? "" : rawQuery, parameters, limits, !authorizationEndpoint, 0);
			if (authorizationEndpoint) {
				if (body.length != 0 || headers.containsKey("authorization")) throw invalid();
			} else {
				String contentType = headers.get("content-type");
				if (contentType == null) throw invalid();
				MediaType mime = MediaType.parse(contentType).orElseThrow(OAuthServerRequest::invalid);
				if (!mime.getEssence().equals("application/x-www-form-urlencoded") || !mime.hasUtf8OrNoCharset()) throw invalid();
				byte[] form = body.clone();
				try {
					if (endpoint == Endpoint.TOKEN || endpoint == Endpoint.REVOCATION) clientSecret = takeClientSecret(form);
					parameters(StrictUtf8.decode(form), parameters, limits, false, clientSecret == null ? fields : fields + 1);
				} finally { Arrays.fill(form, (byte) 0); }
			}
			OAuthServerRequest request = checked(endpoint, parameters, headers.get("authorization"), clientSecret, limits);
			String key = parameters.get("dpop_jkt");
			if (key != null && (!authorizationEndpoint || !OAuthServerAuthorizationAdmission.challenge(key))) throw invalid();
			if (endpoint == Endpoint.TOKEN) request.rawProof = headers.get("dpop");
			accepted = true;
			return request;
		} catch (EncodingException failure) { throw invalid(); }
		finally { if (!accepted && clientSecret != null) Arrays.fill(clientSecret, (byte) 0); }
	}
	/**
	 * Takes the client_secret field out of a private copy of the form, before any String is made from it: a String cannot be
	 * overwritten after use. Separators replace the field, so the form parser neither sees it nor copies it.
	 */
	private static byte @Nullable [] takeClientSecret(byte @NonNull [] form) throws EncodingException {
		byte[] secret = null;
		for (int start = 0, end; start < form.length; start = end + 1) {
			end = start; while (end < form.length && form[end] != '&') end++;
			int separator = start; while (separator < end && form[separator] != '=') separator++;
			if (!isClientSecretName(form, start, separator)) continue;
			// A repeated or empty secret is no credential. Guessing which one was meant could hide a mistake or an attack.
			if (secret != null || separator + 1 >= end) {
				if (secret != null) Arrays.fill(secret, (byte) 0);
				throw invalid();
			}
			secret = FormUrlEncoding.decodeSecret(form, separator + 1, end);
			Arrays.fill(form, start, end, (byte) '&');
		}
		return secret;
	}
	private static boolean isClientSecretName(byte @NonNull [] form, int start, int end) {
		// Each of the thirteen characters can also arrive percent-encoded, as three.
		if (end - start < 13 || end - start > 39) return false;
		// A malformed name is not this name; the form parser refuses it afterwards.
		try { return FormUrlEncoding.decode(new String(form, start, end - start, StandardCharsets.ISO_8859_1)).equals("client_secret"); }
		catch (EncodingException failure) { return false; }
	}
	private static @NonNull OAuthServerRequest checked(@NonNull Endpoint endpoint, @NonNull Map<@NonNull String, @NonNull String> parameters,
			@Nullable String authorization, byte @Nullable [] clientSecret, @NonNull OAuthServerIngressLimits limits) {
		ClientAssertion clientAssertion = null;
		if (parameters.containsKey("client_assertion") || parameters.containsKey("client_assertion_type")) {
			String assertion = parameters.remove("client_assertion");
			String type = parameters.remove("client_assertion_type");
			// Introspection stays with the Basic header. The other two endpoints share one authentication step.
			if ((endpoint != Endpoint.TOKEN && endpoint != Endpoint.REVOCATION) || assertion == null || type == null || assertion.isEmpty()
					|| type.isEmpty()) throw invalid();
			clientAssertion = new ClientAssertion(type, assertion);
			try {
				OAuthServerConfiguration.text(assertion, limits.bodyBytes);
				OAuthServerConfiguration.text(type, limits.bodyBytes);
			} catch (IllegalArgumentException failure) { throw invalid(); }
		}
		// RFC 6749 section 2.3: a client must not use more than one authentication method in one request. This comes before any
		// lookup, so the answer is the same whichever of them is right.
		if ((authorization == null ? 0 : 1) + (clientSecret == null ? 0 : 1) + (clientAssertion == null ? 0 : 1) > 1) throw invalid();
		if (endpoint == Endpoint.AUTHORIZATION) {
			String state = parameters.get("state");
			// RFC 6749 VSCHAR. Preserve the existing absent/empty distinction; never normalize opaque state.
			if (state != null) for (int i = 0; i < state.length(); i++)
				if (state.charAt(i) < 0x20 || state.charAt(i) > 0x7e) throw invalid();
		}
		return new OAuthServerRequest(endpoint, parameters, authorization, clientSecret, clientAssertion);
	}
	void configureProof(@Nullable OAuthIssuerDpopPolicy policy, @NonNull URI token, boolean loopback) {
		if (policy == null && (this.rawProof != null || value("dpop_jkt") != null)) throw invalid();
		if (this.rawProof != null) {
			this.proof = new OAuthIssuerProof(requireNonNull(policy), this.rawProof,
					URI.create(token.getScheme() + "://" + token.getRawAuthority()),
					token.getRawPath().isEmpty() ? "/" : token.getRawPath(), "POST", loopback, null);
		}
	}

	void checkProof(@NonNull OAuthServerClientRegistration client, @Nullable String expected,
			OAuthStoreCoordinator.@NonNull Session session) {
		if (this.proof != null) this.proof.requireBinding(expected, session);
		else if (client.isDpopRequired() || expected != null)
			throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.INVALID_DPOP_PROOF);
	}

	void markProof(OAuthStoreCoordinator.@NonNull Session session, @NonNull Deadline deadline) {
		if (this.proof != null) this.proof.mark(session, deadline);
	}

	@Nullable String thumbprint() { return this.proof == null ? null : this.proof.thumbprint(); }

	record Binding(@Nullable String access, @Nullable String refresh) {
		@Override public @NonNull String toString() { return "Binding{<redacted>}"; }
	}
	@NonNull Binding binding(@NonNull OAuthServerClientRegistration client, boolean refresh) {
		String key = thumbprint();
		return new Binding(key, refresh && !client.getAuthentication().isConfidential() ? key : null);
	}

	/** Same aggregate admission as parse, with the public fixed method verdict. */
	static @NonNull OAuthServerRequest parseForServer(@NonNull Endpoint endpoint,@NonNull String method,@Nullable String query,
		byte @NonNull [] body,@NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers,@NonNull OAuthServerIngressLimits limits) {
		if(body.length>limits.bodyBytes || (query!=null && query.length()>limits.queryLength)) throw invalid();
		headers(headers,limits.headerBytes);
		if(!method.equals(endpoint==Endpoint.AUTHORIZATION ? "GET" : "POST")) throw OAuthServerValidationException.fromReason(OAuthServerException.Reason.METHOD_NOT_ALLOWED);
		return parse(endpoint,method,query,body,headers,limits);
	}
	private static int parameters(@NonNull String raw, @NonNull Map<@NonNull String, @NonNull String> target,
			@NonNull OAuthServerIngressLimits limits, boolean queryOnPost, int previousFields) throws EncodingException {
		// Count before creating the first decoded parameter. Unknown extensions consume the same limits.
		int fields = previousFields;
		for (int start = 0; start < raw.length();) {
			int end = raw.indexOf('&', start); if (end < 0) end = raw.length();
			if (end > start && ++fields > 128) throw invalid();
			start = end + 1;
		}
		for (int start = 0; start < raw.length();) {
			int end = raw.indexOf('&', start); if (end < 0) end = raw.length();
			if (end > start) {
				int separator = start; while (separator < end && raw.charAt(separator) != '=') separator++;
				String name = FormUrlEncoding.decode(raw.substring(start, separator));
				int valueStart = separator < end ? separator + 1 : end;
				if (RECOGNIZED.contains(name)) {
					if (queryOnPost || target.containsKey(name) || UNSUPPORTED.contains(name)) throw invalid();
					int cap = name.equals("state") ? limits.stateLength : name.equals("client_id") ? limits.clientIdLength : raw.length();
					if (end - valueStart > cap) throw invalid();
				}
				String value = FormUrlEncoding.decode(raw.substring(valueStart, end));
				if (RECOGNIZED.contains(name)) target.put(name, value);
			}
			start = end + 1;
		}
		return fields;
	}
	private static @NonNull Map<@NonNull String, @NonNull String> headers(
			@NonNull Map<@NonNull String, @NonNull List<@NonNull String>> raw, int maximumBytes) {
		if (raw.size() > 64) throw invalid();
		int used = 2, count = 0;
		for (Map.Entry<String, List<String>> entry : raw.entrySet()) {
			String name = requireNonNull(entry.getKey()); List<String> values = requireNonNull(entry.getValue());
			if (name.isEmpty() || name.length() > maximumBytes || values.size() > 64 - count) throw invalid();
			for (int i = 0; i < name.length(); i++) if (!token(name.charAt(i))) throw invalid();
			for (String value : values) {
				requireNonNull(value);
				if (value.length() > maximumBytes - used - name.length() - 4) throw invalid();
				used += name.length() + 4 + value.length(); count++;
				for (int i = 0; i < value.length(); i++) {
					char c = value.charAt(i); if ((c < 32 && c != '\t') || c == 127 || c > 255) throw invalid();
				}
			}
		}
		Map<String, String> selected = new LinkedHashMap<>();
		for (Map.Entry<String, List<String>> entry : raw.entrySet()) {
			String name = entry.getKey().toLowerCase(Locale.ROOT);
			if (name.equals("dpop")) {
				// Keep malformed occurrences distinct from absence until the credential has been admitted.
				selected.put(name, entry.getValue().size() == 1 && !selected.containsKey(name) ? entry.getValue().get(0) : "");
			}
			if (name.equals("authorization") || name.equals("content-type") || name.equals("content-encoding")) {
				if (entry.getValue().size() != 1 || selected.putIfAbsent(name, entry.getValue().get(0)) != null) throw invalid();
			}
		}
		return selected;
	}
	private static boolean token(char c) {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
				|| "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
	}
	@NonNull Endpoint endpoint() { return this.endpoint; }
	@Nullable String value(@NonNull String name) { return this.parameters.get(requireNonNull(name)); }
	@NonNull String required(@NonNull String name) {
		String value = value(name); if (value == null || value.isEmpty()) throw invalid(); return value;
	}
	@Nullable String authorization() { return this.authorization; }
	/** A copy of the secret from the form body for one check. The caller overwrites it. */
	byte @Nullable [] clientSecret() { return this.clientSecret == null ? null : this.clientSecret.clone(); }
	/** The client_assertion parameters as received. */
	@Nullable ClientAssertion clientAssertion() { return this.clientAssertion; }
	record ClientAssertion(@NonNull String type, @NonNull String value) {
		@Override public @NonNull String toString() { return "ClientAssertion{<redacted>}"; }
	}
	/** The one way in which this request authenticates its client. An Authorization header of any kind counts as a secret. */
	OAuthServerClientIdentity.@NonNull Method clientMethod() {
		if (this.clientAssertion != null) return OAuthServerClientIdentity.Method.PRIVATE_KEY_JWT;
		return this.authorization == null && this.clientSecret == null ? OAuthServerClientIdentity.Method.NONE : OAuthServerClientIdentity.Method.CLIENT_SECRET;
	}
	/** Bytes following token=... to revoke using the same authentication method and credential size. */
	int revocationAuthenticationBytes(@NonNull String clientId) throws EncodingException {
		if (this.authorization != null) return 0;
		if (this.clientAssertion != null)
			return "&client_assertion_type=&client_assertion=".length()
					+ FormUrlEncoding.encode(this.clientAssertion.type()).length() + this.clientAssertion.value().length();
		return "&client_id=".length() + FormUrlEncoding.encode(clientId).length()
				+ (this.clientSecret == null ? 0 : "&client_secret=".length() + FormUrlEncoding.encodedLength(this.clientSecret));
	}
	/** Overwrites the secret from the form body. Keep the request open through all attempts of its operation. */
	@Override public void close() { if (this.clientSecret != null) Arrays.fill(this.clientSecret, (byte) 0); }
	static @NonNull OAuthServerAdmissionFailure invalid() { return new OAuthServerAdmissionFailure(INVALID_REQUEST); }
	@Override public @NonNull String toString() { return "OAuthServerRequest{<redacted>}"; }
}
