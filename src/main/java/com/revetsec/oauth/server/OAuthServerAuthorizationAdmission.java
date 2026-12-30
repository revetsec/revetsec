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

import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.server.OAuthServerClientAdmission.failure;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;

/** Exact registered redirect/resource/scope selection; produces no Location, interaction or credential. */
final class OAuthServerAuthorizationAdmission {
	private final @NonNull OAuthServerClientRegistration client;
	private final @NonNull String redirect, resource, challenge, clientHash;
	private final @Nullable String state;
	private final @NonNull Set<@NonNull String> scopes;
	private final @Nullable String codeJkt;
	@Nullable String codeJkt() { return this.codeJkt; }
	private OAuthServerAuthorizationAdmission(@NonNull OAuthServerClientRegistration client, @NonNull String clientHash, @NonNull String redirect,
			@NonNull String resource, @NonNull String challenge, @Nullable String codeJkt, @Nullable String state, @NonNull Set<@NonNull String> scopes) {
		this.client = client; this.clientHash = clientHash; this.redirect = redirect; this.resource = resource; this.challenge = challenge;
		this.codeJkt = codeJkt; this.state = state; this.scopes = Set.copyOf(scopes);
	}
	static @NonNull OAuthServerAuthorizationAdmission admit(@NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientRepository repository, @NonNull Deadline deadline,
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> serverResources,
			@NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhostInterop) {
		return admit(request, new OAuthServerClientSelection(repository, limits, null), deadline, serverResources,
				limits, nativeLoopback, localhostInterop);
	}
	static @NonNull OAuthServerAuthorizationAdmission admit(@NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientSelection selection, @NonNull Deadline deadline,
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> serverResources,
			@NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhostInterop) {
		return admit(request, selection, deadline, serverResources, limits, nativeLoopback, localhostInterop, false);
	}
	static @NonNull OAuthServerAuthorizationAdmission admit(@NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientSelection selection, @NonNull Deadline deadline,
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> serverResources,
			@NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhostInterop, boolean localhostAnyPort) {
		return admit(request, selection, deadline, serverResources, limits, nativeLoopback, localhostInterop, localhostAnyPort, () -> {});
	}
	static @NonNull OAuthServerAuthorizationAdmission admit(@NonNull OAuthServerRequest request,
			@NonNull OAuthServerClientSelection selection, @NonNull Deadline deadline,
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> serverResources,
			@NonNull OAuthServerIngressLimits limits, boolean nativeLoopback, boolean localhostInterop, boolean localhostAnyPort,
			@NonNull Runnable didUseLocalhostAnyPort) {
		requireNonNull(didUseLocalhostAnyPort);
		requireNonNull(request); requireNonNull(serverResources);
		serverResources = checkedServerResources(serverResources, limits);
		if (request.endpoint() != OAuthServerRequest.Endpoint.AUTHORIZATION) throw OAuthServerRequest.invalid();
		OAuthServerClientSelection.Selected selected = selection.authorization(request.required("client_id"), serverResources, deadline);
		OAuthServerClientRegistration client = selected.client();
		if (!client.isAuthorizationCodePermitted()) throw failure(UNAUTHORIZED_CLIENT);
		String redirect = request.required("redirect_uri");
		if (!matchesRedirect(client, redirect, nativeLoopback, localhostInterop, localhostAnyPort)) throw failure(REDIRECT_NOT_TRUSTED);
		if (localhostAnyPort && !matchesRedirect(client, redirect, nativeLoopback, localhostInterop)) didUseLocalhostAnyPort.run();
		if (!request.required("response_type").equals("code")) throw failure(UNSUPPORTED_RESPONSE_TYPE);
		String mode = request.value("response_mode"); if (mode != null && !mode.equals("query")) throw OAuthServerRequest.invalid();
		// An absent method means "plain" (RFC 7636 section 4.3), which protects nothing once the request is seen.
		String challenge = request.value("code_challenge");
		if (challenge == null || challenge.isEmpty() || !"S256".equals(request.value("code_challenge_method"))) throw failure(PKCE_REQUIRED);
		if (!challenge(challenge)) throw OAuthServerRequest.invalid();
		String resource = OAuthServerConfiguration.configuredResource(request.required("resource"), serverResources.keySet());
		Set<String> server = serverResources.get(resource), allowed = client.getAllowedScopesByResource().get(resource);
		if (server == null || allowed == null) throw failure(INVALID_TARGET);
		Set<String> permitted = new LinkedHashSet<>(allowed); permitted.retainAll(server);
		Set<String> scopes = selectScopes(request.value("scope"), permitted, limits);
		return new OAuthServerAuthorizationAdmission(client, selected.clientHash(), redirect, resource, challenge, request.value("dpop_jkt"), request.value("state"), scopes);
	}
	static @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> checkedServerResources(
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources, @NonNull OAuthServerIngressLimits limits) {
		Map<String, Set<String>> checked = OAuthServerConfiguration.resources(resources, limits.resources);
		for (Set<String> scopes : checked.values()) {
			if (scopes.size() > limits.scopes) throw OAuthServerConfiguration.invalid();
			for (String scope : scopes) if (scope.length() > limits.scopeLength) throw OAuthServerConfiguration.invalid();
		}
		return checked;
	}
	static boolean matchesRedirect(@NonNull OAuthServerClientRegistration client, @NonNull String supplied,
			boolean nativeLoopback, boolean localhostInterop) {
		return matchesRedirect(client, supplied, nativeLoopback, localhostInterop, false);
	}
	static boolean matchesRedirect(@NonNull OAuthServerClientRegistration client, @NonNull String supplied,
			boolean nativeLoopback, boolean localhostInterop, boolean localhostAnyPort) {
		URI candidate;
		try { candidate = URI.create(supplied); OAuthServerConfiguration.redirects(List.of(candidate)); }
		catch (IllegalArgumentException exception) { return false; }
		for (URI registered : client.getRedirectUris()) {
			if (registered.getScheme().equalsIgnoreCase("https")) {
				if (registered.toString().equals(supplied)) return true;
			} else if (registered.getHost().equals("localhost")) {
				if (localhostInterop && registered.toString().equals(supplied)) return true;
				if (localhostAnyPort && matchesPortlessLocalhost(registered, candidate)) return true;
			} else if (nativeLoopback && candidate.getScheme().equalsIgnoreCase("http")
					&& (candidate.getHost().equals("127.0.0.1") || candidate.getHost().equals("[::1]"))
					&& withoutPort(registered).equals(withoutPort(candidate))) return true;
		}
		return false;
	}
	private static boolean matchesPortlessLocalhost(@NonNull URI registered, @NonNull URI candidate) {
		// Authority equality distinguishes a genuinely omitted port from a dangling colon or an alias.
		return "localhost".equals(registered.getRawAuthority())
			&& ("localhost".equals(candidate.getRawAuthority()) || candidate.getPort() > 0)
			&& withoutPort(registered).equals(withoutPort(candidate));
	}
	private static @NonNull String withoutPort(@NonNull URI value) {
		String authority = requireNonNull(value.getRawAuthority());
		int end = authority.startsWith("[") ? authority.indexOf(']') + 1 : authority.indexOf(':');
		if (end < 0 || end == authority.length()) return value.toString();
		int start = value.getScheme().length() + 3;
		return value.toString().substring(0, start + end) + value.toString().substring(start + authority.length());
	}
	/** All permitted scopes when none are requested. A scope sent without a value is omitted (RFC 6749 section 3.1). */
	static @NonNull Set<@NonNull String> selectScopes(@Nullable String requested, @NonNull Set<@NonNull String> permitted,
			@NonNull OAuthServerIngressLimits limits) {
		if (requested == null || requested.isEmpty()) { if (permitted.isEmpty()) throw failure(INVALID_SCOPE); return Set.copyOf(permitted); }
		Set<String> selected = new LinkedHashSet<>(); int count = 0;
		for (int start = 0; start <= requested.length();) {
			int end = requested.indexOf(' ', start); if (end < 0) end = requested.length();
			if (end == start || end - start > limits.scopeLength || ++count > limits.scopes) throw failure(INVALID_SCOPE);
			String scope = requested.substring(start, end);
			try { OAuthServerConfiguration.scope(scope); } catch (IllegalArgumentException exception) { throw failure(INVALID_SCOPE); }
			if (!permitted.contains(scope)) throw failure(INVALID_SCOPE);
			selected.add(scope); if (end == requested.length()) break; start = end + 1;
		}
		return Set.copyOf(selected);
	}
	static boolean challenge(@NonNull String value) {
		if (value.length() != 43) return false;
		try { byte[] bytes = Base64Url.decode(value); try { return bytes.length == 32; } finally { Arrays.fill(bytes, (byte) 0); } }
		catch (EncodingException exception) { return false; }
	}
	@NonNull String clientHash() { return this.clientHash; }
	@NonNull OAuthServerClientRegistration client() { return this.client; }
	@NonNull String redirect() { return this.redirect; }
	@NonNull String resource() { return this.resource; }
	@NonNull String challenge() { return this.challenge; }
	@Nullable String state() { return this.state; }
	@NonNull Set<@NonNull String> scopes() { return this.scopes; }
	@Override public @NonNull String toString() { return "OAuthServerAuthorizationAdmission{<redacted>}"; }
}
