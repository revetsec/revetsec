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

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.LIMITS;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.VERIFIER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.client;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.deadline;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.post;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.secret;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_REQUEST;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.PKCE_REQUIRED;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.UNKNOWN_CLIENT;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.UNSUPPORTED_GRANT_TYPE;
import static com.revetsec.oauth.server.OAuthServerGrant.AUTHORIZATION_CODE;
import static com.revetsec.oauth.server.OAuthServerGrant.CLIENT_CREDENTIALS;
import static com.revetsec.oauth.server.OAuthServerGrant.IDENTITY_ASSERTION;
import static com.revetsec.oauth.server.OAuthServerGrant.REFRESH_TOKEN;
import static org.junit.jupiter.api.Assertions.*;

/** The token endpoint's one table of grants, and the order of its checks. */
final class OAuthServerGrantTests {
	OAuthServerGrantTests() { }
	private static @NonNull Map<@NonNull String, @NonNull String> fields(@NonNull OAuthServerGrant grant) {
		return switch (grant) {
			case AUTHORIZATION_CODE -> Map.of("grant_type", "authorization_code", "code", "code", "code_verifier", VERIFIER, "resource", RESOURCE, "client_id", "client");
			case REFRESH_TOKEN -> Map.of("grant_type", "refresh_token", "refresh_token", "token", "resource", RESOURCE, "client_id", "client");
			case CLIENT_CREDENTIALS -> Map.of("grant_type", "client_credentials", "client_id", "client");
			case IDENTITY_ASSERTION -> Map.of("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion", "jwt", "client_id", "client");
		};
	}
	private static @NonNull OAuthServerGrant requested(@NonNull Map<@NonNull String, @NonNull String> fields, @NonNull Set<@NonNull OAuthServerGrant> offered) {
		return OAuthServerGrant.requested(post(OAuthServerRequest.Endpoint.TOKEN, form(fields)), offered);
	}
	private static @NonNull Map<@NonNull String, @NonNull String> with(@NonNull Map<@NonNull String, @NonNull String> fields, @NonNull String name, @NonNull String value) {
		Map<String, String> changed = new LinkedHashMap<>(fields); changed.put(name, value); return changed;
	}
	private static void fails(OAuthServerAdmissionFailure.@NonNull Reason reason, @NonNull Executable call) {
		assertEquals(reason, assertThrows(OAuthServerAdmissionFailure.class, call).reason());
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> eachGrantHasItsOwnFields() {
		Set<OAuthServerGrant> all = EnumSet.allOf(OAuthServerGrant.class);
		return Stream.of(OAuthServerGrant.values()).flatMap(grant -> {
			Map<String, String> valid = fields(grant);
			List<String> required = switch (grant) {
				case AUTHORIZATION_CODE -> List.of("code", "code_verifier", "resource");
				case REFRESH_TOKEN -> List.of("refresh_token", "resource");
				case CLIENT_CREDENTIALS -> List.of();
				case IDENTITY_ASSERTION -> List.of("assertion");
			};
			List<String> forbidden = switch (grant) {
				case AUTHORIZATION_CODE -> List.of("refresh_token", "assertion");
				case REFRESH_TOKEN -> List.of("code", "assertion");
				case CLIENT_CREDENTIALS -> List.of("code", "redirect_uri", "code_verifier", "refresh_token", "assertion");
				case IDENTITY_ASSERTION -> List.of("code", "refresh_token", "redirect_uri", "code_verifier");
			};
			return Stream.of(
					Stream.of(DynamicTest.dynamicTest(grant + " accepts its fields", () -> assertEquals(grant, requested(valid, all)))),
					required.stream().map(name -> DynamicTest.dynamicTest(grant + " requires " + name, () -> {
						Map<String, String> missing = new LinkedHashMap<>(valid); missing.remove(name);
						var reason = name.equals("code_verifier") ? PKCE_REQUIRED : INVALID_REQUEST;
						fails(reason, () -> requested(missing, all)); fails(reason, () -> requested(with(valid, name, ""), all));
					})),
					// RFC 6749 section 3.2 treats a parameter without a value as omitted.
					forbidden.stream().map(name -> DynamicTest.dynamicTest(grant + " refuses " + name, () -> {
						fails(INVALID_REQUEST, () -> requested(with(valid, name, "x"), all)); assertEquals(grant, requested(with(valid, name, ""), all));
					})),
					Stream.of("redirect_uri", "scope", "state", "unknown", "resource").filter(name -> !forbidden.contains(name)).map(name -> DynamicTest.dynamicTest(grant + " does not refuse " + name,
							() -> assertEquals(grant, requested(with(valid, name, "x"), all)))));
		}).flatMap(tests -> tests);
	}
	@Test void grantThatIsNotOfferedIsUnsupportedWhateverElseIsWrong() {
		fails(UNSUPPORTED_GRANT_TYPE, () -> requested(Map.of("grant_type", "refresh_token"), Set.of(AUTHORIZATION_CODE)));
		fails(UNSUPPORTED_GRANT_TYPE, () -> requested(fields(CLIENT_CREDENTIALS), EnumSet.of(AUTHORIZATION_CODE, REFRESH_TOKEN, IDENTITY_ASSERTION)));
		fails(UNSUPPORTED_GRANT_TYPE, () -> requested(Map.of("grant_type", "client_credentials", "code", "x"), Set.of(AUTHORIZATION_CODE, REFRESH_TOKEN)));
		fails(UNSUPPORTED_GRANT_TYPE, () -> requested(fields(IDENTITY_ASSERTION), EnumSet.of(AUTHORIZATION_CODE, REFRESH_TOKEN, CLIENT_CREDENTIALS)));
		for (String type : List.of("urn:ietf:params:oauth:grant-type:saml2-bearer", "password", "AUTHORIZATION_CODE", "Client_Credentials"))
			fails(UNSUPPORTED_GRANT_TYPE, () -> requested(with(fields(AUTHORIZATION_CODE), "grant_type", type), EnumSet.allOf(OAuthServerGrant.class)));
		fails(INVALID_REQUEST, () -> requested(Map.of("client_id", "client"), EnumSet.allOf(OAuthServerGrant.class)));
	}
	/** RFC 6749 gives no meaning to a password in the request, so the parser refuses it at every endpoint. */
	@Test void passwordFieldsNeverReachAGrant() {
		for (String name : List.of("username", "password")) fails(INVALID_REQUEST, () -> requested(with(fields(AUTHORIZATION_CODE), name, "x"), EnumSet.allOf(OAuthServerGrant.class)));
	}

	/** A client ID that is a URL names a website. Only a step that permits such clients may go on without a registration. */
	@Test void unregisteredUrlIsPassedOnOnlyWhereItIsPermittedAndCarriesNoCredential() {
		String id = "https://app.example/client.json"; int[] passedOn = {0};
		var fetcher = new OAuthClientMetadataFetcher(OAuthIssuerEngineFixture.ISSUER, OAuthIssuerEngineFixture.sealer(),
				OAuthClientMetadataPolicy.fromAddressResolverAndCache((host, budget) -> { throw new AssertionError("no lookup"); }, InMemoryOAuthClientMetadataCache.fromMaximumEntries(1)),
				LIMITS, false, false, com.revetsec.OutboundUriPolicy.defaultInstance(), java.time.Clock.fixed(OAuthIssuerEngineFixture.NOW, java.time.ZoneOffset.UTC),
				(uri, budget) -> { throw new AssertionError("no fetch"); });
		var clients = new OAuthServerClientSelection((name, budget) -> Optional.empty(), LIMITS, fetcher);
		OAuthServerClientSelection.Unregistered next = (name, assertion) -> { assertEquals(id, name); assertNull(assertion); passedOn[0]++; return Optional.empty(); };
		OAuthServerRequest named = post(OAuthServerRequest.Endpoint.TOKEN, form(with(fields(AUTHORIZATION_CODE), "client_id", id)));
		fails(UNKNOWN_CLIENT, () -> clients.authenticate(named, deadline(), false, next)); assertEquals(0, passedOn[0]);
		assertTrue(clients.authenticate(named, deadline(), true, next).isEmpty()); assertEquals(1, passedOn[0]);
		OAuthServerRequest secret = post(OAuthServerRequest.Endpoint.TOKEN, form(with(with(fields(AUTHORIZATION_CODE), "client_id", id), "client_secret", "x")));
		fails(UNKNOWN_CLIENT, () -> clients.authenticate(secret, deadline(), true, next)); assertEquals(1, passedOn[0]);
		var disabled = new OAuthServerClientSelection((name, budget) -> Optional.empty(), LIMITS, null);
		fails(UNKNOWN_CLIENT, () -> disabled.authenticate(named, deadline(), true, next)); assertEquals(1, passedOn[0]);
		// Every grant that acts for a user is for such clients. A machine must be registered.
		assertEquals(EnumSet.complementOf(EnumSet.of(CLIENT_CREDENTIALS)), Stream.of(OAuthServerGrant.values()).filter(OAuthServerGrant::metadataDocumentPermitted).collect(java.util.stream.Collectors.toSet()));
	}
	@Test void authenticatedClientKnowsItsMethod() {
		for (String secret : new String[] {null, "right"}) {
			var registration = client(secret).build();
			var clients = new OAuthServerClientSelection((name, budget) -> Optional.of(registration), LIMITS, null);
			Map<String, String> fields = secret == null ? fields(REFRESH_TOKEN) : with(fields(REFRESH_TOKEN), "client_secret", secret);
			var authenticated = clients.authenticate(post(OAuthServerRequest.Endpoint.TOKEN, form(fields)), REFRESH_TOKEN, OAuthIssuerEngineFixture.resources(), deadline(), (name, assertion) -> true).orElseThrow();
			assertEquals(secret == null ? OAuthServerClientIdentity.Method.NONE : OAuthServerClientIdentity.Method.CLIENT_SECRET, authenticated.method());
			assertSame(registration, authenticated.selected().client()); assertNull(authenticated.assertion()); assertEquals("client", authenticated.clientId());
		}
		assertTrue(secret("x").isConfidential());
	}
}
