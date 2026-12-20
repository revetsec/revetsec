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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.http.Deadline;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.testing.TestJwk;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** The issuer's own engines on an in-memory store at a fixed time, with one client that a test can replace. */
final class OAuthIssuerEngineFixture {
	static final @NonNull Instant NOW = Instant.parse("2026-10-06T12:00:00Z");
	static final @NonNull String ISSUER = "https://issuer.example/tenant", RESOURCE = "https://resource.example/mcp";
	static final @NonNull String REDIRECT = "https://client.example/cb", BROWSER = "A".repeat(43);
	static final @NonNull String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	static final @NonNull String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
	static final @NonNull OAuthServerIngressLimits LIMITS = OAuthServerIngressLimits.fromDefaults();
	private static final TestJwk.@NonNull Fixture KEY = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
	/** Its clock stands still, so that tests can move the store's time alone. */
	private static final @NonNull OAuthClientAssertionVerifier ASSERTIONS = new OAuthClientAssertionVerifier(ISSUER, Set.of(JwsAlgorithm.ES256), Duration.ZERO, Clock.fixed(NOW, ZoneOffset.UTC));
	final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW);
	/** This host's clock. It always agrees with the store; tests move {@code store.authorityNow}. */
	final @NonNull Clock clock = new Clock() {
		@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
		@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
		@Override public @NonNull Instant instant() { return OAuthIssuerEngineFixture.this.store.authorityNow; }
	};
	final @NonNull OAuthStoreRecordCodec codec = new OAuthStoreRecordCodec(ISSUER, sealer(), 3800);
	final @NonNull OAuthStoreCoordinator coordinator = new OAuthStoreCoordinator(this.store, this.codec, this.clock, 3, 255);
	private final @NonNull OAuthAuthorizationLedger consent = new OAuthAuthorizationLedger(this.coordinator, this.codec, LIMITS,
			Duration.ofMinutes(15), Duration.ofMinutes(2), 3, 255, true);
	private final @NonNull OAuthGrantRetention retention = new OAuthGrantRetention(Duration.ofMinutes(5), Duration.ofSeconds(30), Duration.ofSeconds(10), Duration.ofSeconds(60));
	final OAuthTokenResponse.@NonNull Encoder encoder = new OAuthTokenResponse.Encoder(ISSUER, "key",
			JwsSigner.fromRsaKeyPair(KEY.getPrivateKey(), KEY.getPublicKey(), JwsAlgorithm.RS256), 32768, 16384);
	@NonNull OAuthServerClientRegistration client = client(null).build();
	/** What the issuer offers. Every sign-in asks for all of it that the client may have. */
	@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> offered = resources();

	OAuthIssuerEngineFixture() {
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.coordinator.initializeFreshIssuer(deadline()).getStatus());
		this.coordinator.establishNewSubject("subject", deadline());
	}
	static @NonNull StateSealer sealer() {
		byte[] material = new byte[32];
		for (int i = 0; i < material.length; i++) material[i] = (byte) (i + 1);
		return StateSealer.withActiveKey(SealingKey.fromBase64("k", Base64.getEncoder().encodeToString(material))).clock(Clock.fixed(NOW, ZoneOffset.UTC)).build();
	}
	static @NonNull Deadline deadline() { return Deadline.fromNow(Duration.ofSeconds(10)); }
	static @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources() { return Map.of(RESOURCE, Set.of("read", "write")); }
	static OAuthServerClientRegistration.@NonNull Builder client(@Nullable String secret) {
		return OAuthServerClientRegistration.withClientId("client").configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
				.allowedScopesByResource(resources()).refreshTokenPermitted(true).authentication(secret == null ? null : secret(secret));
	}
	static @NonNull OAuthServerClientAuthentication secret(@NonNull String expected) {
		return OAuthServerClientAuthentication.fromClientSecretVerifier((id, secret, budget) ->
				Arrays.equals(secret, expected.getBytes(StandardCharsets.UTF_8)));
	}
	static @NonNull String form(@NonNull Map<@NonNull String, @NonNull String> fields) {
		return String.join("&", fields.entrySet().stream().map(field -> encode(field.getKey()) + "=" + encode(field.getValue())).toList());
	}
	static @NonNull String encode(@NonNull String text) {
		try { return FormUrlEncoding.encode(text); } catch (EncodingException failure) { throw new AssertionError(failure); }
	}
	static @NonNull OAuthServerRequest post(OAuthServerRequest.@NonNull Endpoint endpoint, @NonNull String form) {
		return OAuthServerRequest.parse(endpoint, "POST", null, form.getBytes(StandardCharsets.UTF_8),
				Map.of("Content-Type", List.of("application/x-www-form-urlencoded")), LIMITS);
	}
	static @NonNull OAuthServerRequest codeRequest(@NonNull String code) { return codeRequest(code, REDIRECT); }
	static @NonNull OAuthServerRequest codeRequest(@NonNull String code, @NonNull String redirect) {
		return post(OAuthServerRequest.Endpoint.TOKEN, form(Map.of("grant_type", "authorization_code", "code", code, "code_verifier", VERIFIER,
				"redirect_uri", redirect, "resource", RESOURCE, "client_id", "client")));
	}
	static @NonNull OAuthServerRequest refreshRequest(@NonNull String token) {
		return post(OAuthServerRequest.Endpoint.TOKEN, form(Map.of("grant_type", "refresh_token", "refresh_token", token, "resource", RESOURCE, "client_id", "client")));
	}
	static @NonNull OAuthServerRequest revocationRequest(@NonNull String token) {
		return post(OAuthServerRequest.Endpoint.REVOCATION, form(Map.of("token", token, "client_id", "client")));
	}
	/** The same request, authenticated with this assertion if it is present. */
	private static @NonNull OAuthServerRequest authenticated(OAuthServerRequest.@NonNull Endpoint endpoint, @Nullable String assertion, @NonNull Map<@NonNull String, @NonNull String> fields) {
		Map<String, String> all = new LinkedHashMap<>(fields);
		if (assertion != null) { all.put("client_assertion_type", ClientAssertionFixture.TYPE); all.put("client_assertion", assertion); }
		return post(endpoint, form(all));
	}
	/** The client of this fixture. With {@code key}, it is the same client after it changed from its own method to its key. */
	@NonNull OAuthServerClientSelection clients(boolean key) {
		OAuthServerClientAuthentication own = OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys());
		OAuthServerClientRegistration current = !key ? this.client : this.client.isClientCredentialsPermitted() ? machine(own) : client(null).authentication(own).build();
		return new OAuthServerClientSelection((id, budget) -> id.equals(current.getClientId()) ? Optional.of(current) : Optional.empty(), LIMITS, null, ASSERTIONS, false);
	}
	/** An assertion that this client signed, different for each number. It ends 90 seconds after the start. */
	static @NonNull String assertion(int number) { return ClientAssertionFixture.from("client", ISSUER, NOW).jti(Integer.toString(number)).signed(); }
	/** What the issuer stores when it accepts this assertion. */
	static @NonNull OAuthOneUseAssertion proof(@NonNull String assertion) {
		OAuthServerRequest request = authenticated(OAuthServerRequest.Endpoint.REVOCATION, assertion, Map.of("token", "t"));
		return ASSERTIONS.read(requireNonNull(request.clientAssertion()), request).oneUse();
	}
	@NonNull String code() { return code(REDIRECT, "subject"); }
	@NonNull String code(@NonNull String redirect, @NonNull String subject) {
		return approve(begin(redirect), subject, requireNonNull(this.offered.get(RESOURCE)));
	}
	/** Approves a started sign-in and returns its code. */
	@NonNull String approve(@NonNull String interaction, @NonNull String subject, @NonNull Set<@NonNull String> scopes) {
		return this.consent.complete(interaction, BROWSER, this.client, this.offered, decision(subject, scopes, this.client.isRefreshTokenPermitted()), deadline()).orElseThrow();
	}
	/** Starts a sign-in and returns its interaction handle. */
	@NonNull String begin(@NonNull String redirect) {
		String query = form(Map.of("client_id", "client", "response_type", "code", "redirect_uri", redirect, "resource", RESOURCE,
				"code_challenge_method", "S256", "code_challenge", CHALLENGE));
		OAuthServerRequest request = OAuthServerRequest.parse(OAuthServerRequest.Endpoint.AUTHORIZATION, "GET", query, new byte[0], Map.of(), LIMITS);
		OAuthServerAuthorizationAdmission admission = OAuthServerAuthorizationAdmission.admit(request, (id, budget) -> Optional.of(this.client), deadline(), this.offered, LIMITS, false, false);
		return this.consent.begin(admission, BROWSER, deadline());
	}
	private static @NonNull OAuthAuthorizationDecision decision(@NonNull String subject, @NonNull Set<@NonNull String> scopes, boolean refresh) {
		return OAuthAuthorizationDecision.withSubject(subject).authorizedScopesByResource(Map.of(RESOURCE, scopes)).refreshTokenPermitted(refresh).build();
	}
	private static @NonNull OAuthGrantPolicy policy() {
		return (context, budget) -> decision(context.getSubject(), requireNonNull(context.getAuthorizedScopesByResource().get(RESOURCE)), context.isRefreshTokenPermitted());
	}
	@NonNull JsonObject redeem(@NonNull String code, @Nullable String assertion) {
		return redeem(authenticated(OAuthServerRequest.Endpoint.TOKEN, assertion, Map.of("grant_type", "authorization_code", "code", code, "code_verifier", VERIFIER,
				"redirect_uri", REDIRECT, "resource", RESOURCE, "client_id", "client")));
	}
	@NonNull JsonObject redeem(@NonNull OAuthServerRequest request) {
		return json(new OAuthCodeRedemption(this.coordinator, this.codec, LIMITS, this.retention, this.encoder, Duration.ofMinutes(5), true,
				Duration.ofDays(1), Duration.ofDays(7), 3, 255).redeem(request, clients(request.clientAssertion() != null), this.offered, policy(), deadline()).body());
	}
	@NonNull JsonObject rotate(@NonNull String token, @Nullable String assertion) {
		return rotate(authenticated(OAuthServerRequest.Endpoint.TOKEN, assertion, Map.of("grant_type", "refresh_token", "refresh_token", token, "resource", RESOURCE, "client_id", "client")));
	}
	@NonNull JsonObject rotate(@NonNull OAuthServerRequest request) {
		return json(new OAuthRefreshRotation(this.coordinator, this.codec, LIMITS, this.retention, this.encoder, Duration.ofMinutes(5), true,
				Duration.ofDays(1), 3, 255).rotate(request, clients(request.clientAssertion() != null), this.offered, policy(), deadline()).body());
	}
	/** Makes the client of this fixture a machine, which gets tokens for itself. */
	void machine() { this.client = machine(secret("secret")); }
	private static @NonNull OAuthServerClientRegistration machine(@NonNull OAuthServerClientAuthentication authentication) {
		return OAuthServerClientRegistration.withClientId("client").configurationVersion("v1").authentication(authentication).authorizationCodePermitted(false)
				.clientCredentialsPermitted(true).allowedScopesByResource(resources()).build();
	}
	/** The client's ID, and the machine's secret unless it uses its key. */
	private @NonNull Map<@NonNull String, @NonNull String> withClient(@Nullable String assertion, @NonNull String name, @NonNull String value) {
		Map<String, String> fields = new LinkedHashMap<>(Map.of(name, value, "client_id", "client"));
		if (assertion == null && this.client.isClientCredentialsPermitted()) fields.put("client_secret", "secret");
		return fields;
	}
	@NonNull JsonObject issue(@Nullable String assertion) {
		return json(new OAuthClientCredentialsIssuance(this.coordinator, this.codec, LIMITS, this.retention, this.encoder, Duration.ofMinutes(5), 3, 255)
				.issue(authenticated(OAuthServerRequest.Endpoint.TOKEN, assertion, withClient(assertion, "grant_type", "client_credentials")), clients(assertion != null), this.offered, deadline()).body());
	}
	void revoke(@NonNull String token, @Nullable String assertion) {
		OAuthServerRequest request = authenticated(OAuthServerRequest.Endpoint.REVOCATION, assertion, withClient(assertion, "token", token));
		new OAuthGrantRevocation(this.coordinator, this.codec, status(), LIMITS, 3, 255, 32768, 16384).revoke(request, clients(assertion != null), keys(), null, deadline());
	}
	/** Online validation of an access token: it throws once the grant has ended. */
	void validate(@NonNull String token) { status().validate(token, RESOURCE, keys(), deadline()); }
	private @NonNull OAuthIssuerTokenStatus status() { return new OAuthIssuerTokenStatus(this.coordinator, this.codec, LIMITS, this.clock, Duration.ofSeconds(30), 3, 255, 16384); }
	static @NonNull StaticJwksSource keys() {
		return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(TestJwk.withFixture(KEY).kid("key").alg("RS256").toKeySetJson())).getJwks());
	}
	private static @NonNull JsonObject json(byte @NonNull [] body) { return OAuthStoreRecordCodecV2.parse(new String(body, StandardCharsets.UTF_8), 65536); }
	static @NonNull String text(@NonNull JsonObject json, @NonNull String name) { return json.find(name).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(); }
	@NonNull List<@NonNull OAuthStoreEntry> entries(OAuthStoreKey.@NonNull Kind kind) {
		return this.store.rows.values().stream().filter(entry -> entry.getKey().getKind() == kind).toList();
	}
	/** The only record of this kind. */
	@NonNull OAuthAuthorizationRecord record(OAuthStoreKey.@NonNull Kind kind) {
		List<OAuthStoreEntry> entries = entries(kind); assertEquals(1, entries.size()); OAuthStoreEntry entry = entries.get(0);
		String key = entry.getKey().getStorageKey();
		return OAuthAuthorizationRecord.decode(kind, key.substring(key.lastIndexOf(':') + 1), IssuerTestRecords.open(this.codec, entry, this.clock), LIMITS, 255);
	}
	@NonNull Map<@NonNull OAuthStoreKey, @NonNull OAuthStoreEntry> snapshot() { return new LinkedHashMap<>(this.store.rows); }
}
