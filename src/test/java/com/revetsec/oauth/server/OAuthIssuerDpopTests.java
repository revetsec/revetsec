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

import com.revetsec.json.JsonObject;
import com.revetsec.oauth.DpopError;
import com.revetsec.oauth.DpopIssuerFixture;
import com.revetsec.oauth.DpopReplayCache;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.*;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static org.junit.jupiter.api.Assertions.*;

final class OAuthIssuerDpopTests {
	private static final @NonNull URI ORIGIN = URI.create("https://api.example");
	private static final @NonNull String PATH = "/gateway/mcp";
	private final @NonNull DpopIssuerFixture key = new DpopIssuerFixture(), other = new DpopIssuerFixture();
	private final @NonNull Map<@NonNull String, @NonNull Duration> marks = new LinkedHashMap<>();
	private final @NonNull List<@NonNull Duration> attempts = new ArrayList<>();
	private final @NonNull DpopReplayCache cache = (id, lifetime, budget) -> {
		this.attempts.add(lifetime);
		return this.marks.putIfAbsent(id, lifetime) == null ? DpopReplayCache.MarkResult.MARKED : DpopReplayCache.MarkResult.ALREADY_PRESENT;
	};
	private final @NonNull OAuthMachineClientFixture f = new OAuthMachineClientFixture(b -> enable(b, this.cache));

	private static OAuthAuthorizationServer.@NonNull Builder enable(OAuthAuthorizationServer.@NonNull Builder builder, @NonNull DpopReplayCache cache) {
		return builder.sharedResources(Set.of(RESOURCE)).clientCredentialsResources(Map.of(RESOURCE, Set.of("provision")))
				.dpopPolicy(OAuthIssuerDpopPolicy.withReplayCache(cache).publicOriginsByResource(Map.of(RESOURCE, ORIGIN)).build());
	}

	private @NonNull OAuthAuthorizationResult begin(@NonNull String extra) {
		return this.f.server.beginAuthorizationResult("GET", form(Map.of("client_id", "browser", "response_type", "code",
				"redirect_uri", REDIRECT, "resource", RESOURCE, "code_challenge_method", "S256", "code_challenge", CHALLENGE)) + extra,
				new byte[0], Map.of(), BROWSER);
	}

	private @NonNull String code(boolean bound) {
		var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
				begin(bound ? "&dpop_jkt=" + this.key.thumbprint() : "")).getInteraction();
		var location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, this.f.server.completeAuthorizationResult(
				interaction.getInteractionValue(), BROWSER, OAuthAuthorizationDecision.withSubject("subject")
						.authorizedScopesByResource(Map.of(RESOURCE, Set.of("read"))).refreshTokenPermitted(true).build()))
				.getResponse().getLocationWithCredentials().orElseThrow();
		String code = Arrays.stream(location.getRawQuery().split("&")).filter(part -> part.startsWith("code=")).findFirst().orElseThrow();
		return form(Map.of("grant_type", "authorization_code", "client_id", "browser", "resource", RESOURCE,
				"redirect_uri", REDIRECT, "code_verifier", VERIFIER)) + "&" + code;
	}

	@Test void proofOriginsMustNameConfiguredResourcesWithoutPathPrefixes() {
		var policy = OAuthIssuerDpopPolicy.withReplayCache(this.cache);
		assertThrows(IllegalArgumentException.class, () -> policy.publicOriginsByResource(Map.of(RESOURCE, ORIGIN.resolve("/api"))));
		assertThrows(IllegalArgumentException.class, () ->
				policy.publicOriginsByResource(Map.of(RESOURCE, URI.create("http://api.example"))));
		var local = policy.publicOriginsByResource(Map.of(RESOURCE, URI.create("http://127.0.0.1:8545"))).build();
		assertThrows(IllegalArgumentException.class, () -> this.f.build(b -> b.dpopPolicy(local)));
		assertDoesNotThrow(() -> this.f.build(b -> b.allowInsecureLoopback(true).dpopPolicy(local)));
		var empty = policy.publicOriginsByResource(Map.of()).build();
		assertThrows(IllegalArgumentException.class, () ->
				empty.check(URI.create("https://issuer.example/token?query"), false, Set.of(), Set.of()));
		var origins = new LinkedHashMap<String, URI>();
		origins.put("https://unregistered.example/mcp", ORIGIN);
		var unknown = policy.publicOriginsByResource(origins).build();
		origins.clear();
		assertThrows(IllegalArgumentException.class, () -> this.f.build(builder -> {
			assertTrue(builder.dpopPolicy(unknown).configurationDiagnostics().contains(com.revetsec.ConfigurationDiagnostic.OAUTH_DPOP_POLICY_INVALID));
			return builder;
		}));
		var noRoutes = policy.publicOriginsByResource(null).maximumProofLength(null).proofWindow(null).build();
		var issuer = this.f.build(builder -> builder.dpopPolicy(noRoutes));
		assertThrows(IllegalArgumentException.class, () -> issuer.validateDpopCallerResult(RESOURCE, "POST", PATH, List.of(), List.of()));
		assertTrue(this.attempts.isEmpty());
	}

	@Test void confidentialBrowserCanBindTheCodeWithoutEnrollingItsRefreshToken() {
		this.f.register(OAuthServerClientRegistration.withClientId("browser").authentication(this.f.secret()).configurationVersion("v2")
				.redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(OAuthIssuerEngineFixture.resources())
				.refreshTokenPermitted(true).build());
		var encoded = code(true);
		var fields = headers("browser:secret");
		fields.put("DPoP", List.of(proof(this.key)));
		var result = this.f.server.tokenResult("POST", null, bytes(encoded), fields);
		var tokens = json(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse());
		assertEquals("DPoP", text(tokens, "token_type"));
		var renewed = json(assertInstanceOf(OAuthTokenResult.Succeeded.class,
				this.f.request(refresh(tokens), "browser:secret")).getResponse());
		assertEquals("Bearer", text(renewed, "token_type"));
	}

	private static @NonNull String refresh(@NonNull JsonObject tokens) {
		return form(Map.of("grant_type", "refresh_token", "client_id", "browser", "resource", RESOURCE, "refresh_token", text(tokens, "refresh_token")));
	}

	private @NonNull String proof(@NonNull DpopIssuerFixture signer) {
		return signer.sign(at("/token"), null, this.f.clock);
	}

	private @NonNull OAuthTokenResult post(@NonNull String form, @Nullable String proof) {
		var headers = headers(form.equals("grant_type=client_credentials") ? MACHINE + ":secret" : null);
		if (proof != null) headers.put("dPoP", List.of(proof));
		return this.f.server.tokenResult("POST", null, bytes(form), headers);
	}

	private @NonNull JsonObject issue(@NonNull String form, @NonNull DpopIssuerFixture signer) {
		var tokens = json(assertInstanceOf(OAuthTokenResult.Succeeded.class, post(form, proof(signer))).getResponse());
		assertEquals("DPoP", text(tokens, "token_type"));
		return tokens;
	}

	private @NonNull OAuthIssuerCallerResult online(@NonNull String token, @NonNull String proof) {
		return this.f.server.validateDpopCallerResult(RESOURCE, "POST", PATH, List.of("DPoP " + token), List.of(proof));
	}

	private @NonNull String apiProof(@NonNull String token) {
		return this.key.sign(ORIGIN.resolve(PATH), token, this.f.clock);
	}

	private void refused(@NonNull String form, @Nullable String proof, OAuthServerException.@NonNull Reason reason) {
		var result = assertInstanceOf(OAuthTokenResult.Rejected.class, post(form, proof));
		assertEquals(reason, result.getReason());
		assertEquals(400, result.getResponse().getStatusCode());
		if (reason == INVALID_DPOP_PROOF) assertEquals("invalid_dpop_proof", text(json(result.getResponse()), "error"));
	}

	@Test void codeAndPublicRefreshRequireOriginalKeyEvenOnReuse() {
		String code = code(true);
		refused(code, null, INVALID_DPOP_PROOF);
		refused(code, proof(this.other), INVALID_GRANT);
		assertTrue(this.marks.isEmpty());
		var first = issue(code, this.key);
		refused(code, proof(this.other), INVALID_GRANT);
		String refresh = refresh(first);
		refused(refresh, null, INVALID_DPOP_PROOF);
		refused(refresh, proof(this.other), INVALID_GRANT);
		assertEquals(1, this.marks.size());
		issue(refresh, this.key);
		refused(refresh, proof(this.other), INVALID_GRANT);
		var latest = issue(refresh, this.key);
		this.f.store.authorityNow = NOW.plusSeconds(45);
		refused(refresh, proof(this.other), INVALID_GRANT);
		assertEquals(3, this.marks.size());
		assertTrue(this.f.active(text(latest, "access_token"), RESOURCE));
		refused(refresh, proof(this.key), REFRESH_REUSE);
		assertFalse(this.f.active(text(latest, "access_token"), RESOURCE));
	}

	@Test void rollbackPolicyPausesNewFamiliesIncludingPendingCodesWhileServingExistingProofs() {
		var issued = issue(code(true), this.key);
		String pending = code(true);
		String ordinary = code(false);
		this.f.server = this.f.build(b -> enable(b, this.cache).grantPolicy((ctx, left) ->
				OAuthAuthorizationDecision.withSubject(ctx.getSubject())
						.authorizedScopesByResource(ctx.getAuthorizedScopesByResource())
						.refreshTokenPermitted("refresh_token".equals(ctx.getGrantType()) && ctx.isRefreshTokenPermitted()).build()));
		var accessOnly = issue(pending, this.key);
		assertFalse(accessOnly.getMembers().containsKey("refresh_token"));
		var bearerOnly = json(assertInstanceOf(OAuthTokenResult.Succeeded.class, post(ordinary, null)).getResponse());
		assertFalse(bearerOnly.getMembers().containsKey("refresh_token"));
		assertEquals("Bearer", text(bearerOnly, "token_type"));
		var rotated = issue(refresh(issued), this.key);
		assertTrue(rotated.getMembers().containsKey("refresh_token"));
		var token = text(rotated, "access_token");
		assertInstanceOf(OAuthIssuerCallerResult.User.class, online(token, apiProof(token)));
		this.f.revoke(token, "&client_id=browser", null);
		assertFalse(this.f.active(token, RESOURCE));
	}

	private @NonNull OAuthAuthorizationRecord storedGrant() {
		var entry = this.f.store.rows.values().stream().filter(row -> row.getKey().getKind() == OAuthStoreKey.Kind.GRANT)
				.findFirst().orElseThrow();
		var json = IssuerTestRecords.open(new OAuthStoreRecordCodec(ISSUER, sealer(), 3800), entry, this.f.clock);
		return OAuthAuthorizationRecord.decode(OAuthStoreKey.Kind.GRANT, text(json, "id"), json, LIMITS, 255);
	}

	private static int minimumGrantCapacity(@NonNull OAuthAuthorizationRecord grant, boolean mayBind) {
		int low = 1024, high = 3800;
		while (low < high) {
			int mid = (low + high) / 2;
			try {
				new OAuthStoreRecordCodec(ISSUER, sealer(), mid).requireGrantCapacity(grant, mayBind);
				high = mid;
			} catch (IllegalArgumentException tooSmall) {
				low = mid + 1;
			}
		}
		new OAuthStoreRecordCodec(ISSUER, sealer(), low).requireGrantCapacity(grant, mayBind);
		return low;
	}

	@Test void upgradingAnExistingPublicCodeCannotConsumeItWhenBindingWouldNotFit() {
		this.f.server = this.f.build(b -> b);
		String pending = code(false);
		var grant = storedGrant();
		assertNull(grant.binding());
		int legacy = minimumGrantCapacity(grant, false);
		int bound = minimumGrantCapacity(grant, true);
		assertTrue(legacy < bound);
		int commits = this.f.store.commits;
		var before = new LinkedHashMap<>(this.f.store.rows);
		this.f.server = this.f.build(b -> enable(b, this.cache).maximumStoreRecordBytes(legacy));
		assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerException.class,
				() -> post(pending, proof(this.key))).getReason());
		assertEquals(commits, this.f.store.commits);
		assertEquals(before, this.f.store.rows);
		this.f.server = this.f.build(b -> enable(b, this.cache).maximumStoreRecordBytes(bound));
		String refresh = refresh(issue(pending, this.key));
		var active = storedGrant();
		assertEquals(this.key.thumbprint(), active.binding());
		int rotation = minimumGrantCapacity(active, false);
		int afterActivation = this.f.store.commits;
		var activated = new LinkedHashMap<>(this.f.store.rows);
		this.f.server = this.f.build(b -> enable(b, this.cache).maximumStoreRecordBytes(rotation - 1));
		assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerException.class,
				() -> post(refresh, proof(this.key))).getReason());
		assertEquals(afterActivation, this.f.store.commits);
		assertEquals(activated, this.f.store.rows);
		this.f.server = this.f.build(b -> enable(b, this.cache).maximumStoreRecordBytes(rotation));
		issue(refresh, this.key);
	}

	@Test void authenticatedMaintenancePreservesBindingsAndRetentionAtBothCapacityProfiles() {
		for (int capacity : List.of(3800, 16384)) {
			byte[] material = new byte[32];
			for (int i = 0; i < material.length; i++) material[i] = (byte) (i + 1);
			var sealer = com.revetsec.StateSealer.withActiveKey(com.revetsec.SealingKey.fromBase64("k",
					java.util.Base64.getEncoder().encodeToString(material))).clock(this.f.clock).maximumSealedLength(capacity).build();
			this.f.server = this.f.build(b -> enable(b, this.cache).stateSealer(sealer).maximumStoreRecordBytes(capacity));
			var first = issue(code(true), this.key);
			var oldToken = text(first, "access_token");
			var routed = online(oldToken, apiProof(oldToken));
			assertInstanceOf(OAuthIssuerCallerResult.User.class, routed);
			var before = new LinkedHashMap<>(this.f.store.rows);
			var kinds = new java.util.HashSet<OAuthStoreKey.Kind>();
			for (var entry : before.values()) {
				var key = entry.getKey();
				if (!Set.of(OAuthStoreKey.Kind.ACCESS_TOKEN, OAuthStoreKey.Kind.GRANT, OAuthStoreKey.Kind.CODE,
						OAuthStoreKey.Kind.INTERACTION).contains(key.getKind())) continue;
				kinds.add(key.getKind());
				assertEquals(OAuthStoreCommitStatus.COMMITTED, this.f.server.resealStoreEntry(key).getStatus());
				var saved = java.util.Objects.requireNonNull(this.f.store.rows.get(key));
				assertEquals(entry.getRetainUntil(), saved.getRetainUntil());
				assertNotEquals(entry.toSealedForm(), saved.toSealedForm());
				assertTrue(saved.toSealedForm().length() <= capacity);
			}
			assertEquals(4, kinds.size());
			this.f.server = this.f.build(b -> enable(b, this.cache).stateSealer(sealer).maximumStoreRecordBytes(capacity));
			assertInstanceOf(OAuthIssuerCallerResult.User.class, online(oldToken, apiProof(oldToken)));
			refused(refresh(first), proof(this.other), INVALID_GRANT);
			issue(refresh(first), this.key);
		}
	}

	@Test void unboundFamiliesCannotBeEnrolledByRefresh() {
		String first = refresh(this.f.signIn());
		var original = storedGrant().text("refreshId");
		refused(first, proof(this.key), INVALID_GRANT);
		assertEquals(original, storedGrant().text("refreshId"));
		assertInstanceOf(OAuthTokenResult.Succeeded.class, post(first, null));
		refused(first, proof(this.key), INVALID_GRANT);
		assertInstanceOf(OAuthTokenResult.Succeeded.class, post(first, null));
		assertTrue(this.marks.isEmpty());
		this.f.store.authorityNow = NOW.plusSeconds(45);
		refused(first, proof(this.key), REFRESH_REUSE);
		assertEquals(1, this.marks.size());
	}

	@Test void machineAssertionAndProofAreIndependentAcrossAConflict() {
		this.f.server = this.f.build(b -> enable(b, this.cache)
				.clientAssertionAlgorithms(Set.of(com.revetsec.jose.JwsAlgorithm.ES256)));
		this.f.register(this.f.machine().authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()))
				.allowedScopesByResource(Map.of(RESOURCE, Set.of("provision"))).requireDpop(true).build());
		String fields = "grant_type=client_credentials&client_assertion_type=" + ClientAssertionFixture.TYPE + "&client_assertion=";
		String first = fields + ClientAssertionFixture.from(MACHINE, ISSUER, NOW).jti("one").signed();
		String second = fields + ClientAssertionFixture.from(MACHINE, ISSUER, NOW).jti("two").signed();
		String proof = proof(this.key);
		this.f.store.conflicts = 1;
		var tokens = json(assertInstanceOf(OAuthTokenResult.Succeeded.class, post(first, proof)).getResponse());
		assertEquals("DPoP", text(tokens, "token_type"));
		assertFalse(tokens.getMembers().containsKey("refresh_token"));
		assertEquals(1, this.attempts.size());
		assertEquals(1, this.f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		refused(second, proof, INVALID_DPOP_PROOF);
		assertEquals(1, this.f.entries(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN).size());
		assertEquals(1, this.f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		String token = text(issue(second, this.key), "access_token");
		assertEquals(2, this.f.entries(OAuthStoreKey.Kind.CONSUMED_ASSERTION).size());
		assertInstanceOf(OAuthIssuerCallerResult.Client.class, online(token, apiProof(token)));
	}

	@Test void sharedKindsHaveDistinctProofAndManagementPaths() {
		this.f.register(this.f.machine().allowedScopesByResource(Map.of(RESOURCE, Set.of("provision"))).requireDpop(true).build());
		refused("grant_type=client_credentials", null, INVALID_DPOP_PROOF);
		String user = text(issue(code(false), this.key), "access_token");
		String machine = text(issue("grant_type=client_credentials", this.key), "access_token");
		for (String token : List.of(user, machine)) {
			var answer = json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, this.f.introspect(token, RESOURCE)).getResponse());
			assertEquals("DPoP", text(answer, "token_type"));
			assertEquals(this.key.thumbprint(), OAuthIssuerTokenStatus.binding(answer));
			assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, this.f.server.validateCallerResult(bearer(token), RESOURCE));
			assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class, this.f.server.validateAccessTokenResult(bearer(token), RESOURCE));
			assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, this.f.server.validateClientAccessTokenResult(bearer(token), RESOURCE));
			String proof = apiProof(token);
			this.f.events.clear();
			int before = this.attempts.size();
			this.f.store.conflicts = 1;
			var admitted = online(token, proof);
			if (user.equals(token)) assertInstanceOf(OAuthIssuerCallerResult.User.class, admitted);
			else assertInstanceOf(OAuthIssuerCallerResult.Client.class, admitted);
			assertEquals(before + 1, this.attempts.size());
			assertEquals(DpopError.INVALID_DPOP_PROOF, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, online(token, proof)).getDpopError());
			assertEquals(List.of("CALLER_VALIDATION null", "CALLER_VALIDATION INVALID_DPOP_PROOF null"), this.f.events);
			this.f.revoke(token, user.equals(token) ? "&client_id=browser" : "", user.equals(token) ? null : MACHINE + ":secret");
			assertFalse(this.f.active(token, RESOURCE));
			assertEquals(DpopError.INVALID_TOKEN, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, online(token, apiProof(token))).getDpopError());
		}
	}

	@Test void invalidSignalsAndDisabledReaders() {
		for (String extra : List.of("&dpop_jkt=", "&dpop_jkt=invalid", "&dpop_jkt=" + this.key.thumbprint() + "&dpop_jkt=" + this.key.thumbprint()))
			assertInstanceOf(OAuthAuthorizationResult.Rejected.class, begin(extra));
		String code = code(true);
		var enabled = this.f.server;
		this.f.server = this.f.build(b -> b);
		int writes = this.f.store.commits;
		assertEquals(MALFORMED_REQUEST, assertInstanceOf(OAuthAuthorizationResult.Rejected.class, begin("&dpop_jkt=" + this.key.thumbprint())).getReason());
		assertEquals(writes, this.f.store.commits);
		refused(code, proof(this.key), MALFORMED_REQUEST);
		refused(code, null, INVALID_DPOP_PROOF);
		this.f.server = enabled;
		var headers = headers(null);
		headers.put("DPoP", List.of());
		assertEquals(INVALID_DPOP_PROOF, assertInstanceOf(OAuthTokenResult.Rejected.class,
				enabled.tokenResult("POST", null, bytes(code), headers)).getReason());
		headers.put("DPoP", List.of(proof(this.key)));
		headers.put("dpop", List.of(proof(this.key)));
		assertEquals(INVALID_DPOP_PROOF, assertInstanceOf(OAuthTokenResult.Rejected.class, enabled.tokenResult("POST", null, bytes(code), headers)).getReason());
		for (String bad : List.of("", " ", proof(this.key) + ",other", this.key.sign(at("/token"), "value", this.f.clock),
				this.key.sign(at("/wrong"), null, this.f.clock))) refused(code, bad, INVALID_DPOP_PROOF);
		assertTrue(this.attempts.isEmpty());
		var tokens = issue(code, this.key);
		this.f.server = this.f.build(b -> b);
		String token = text(tokens, "access_token");
		refused(refresh(tokens), null, INVALID_DPOP_PROOF);
		assertTrue(this.f.active(token, RESOURCE));
		this.f.revoke(token, "&client_id=browser", null);
		assertFalse(this.f.active(token, RESOURCE));
	}

	@Test void absenceAndAmbiguityAreDifferent() {
		var server = this.f.server;
		assertThrows(IllegalArgumentException.class, () -> server.validateDpopCallerResult(SCIM, "POST", PATH, List.of(), List.of()));
		assertInstanceOf(OAuthIssuerCallerResult.NotPresented.class, server.validateDpopCallerResult(RESOURCE, "POST", PATH, List.of(), List.of()));
		String token = text(issue(code(false), this.key), "access_token");
		var auth = List.of("DPoP " + token);
		var proofs = List.of(apiProof(token));
		for (var fields : List.of(List.<String>of(), List.of("Bearer " + token), List.of(auth.get(0), auth.get(0))))
			assertEquals(DpopError.INVALID_REQUEST, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
					server.validateDpopCallerResult(RESOURCE, "POST", PATH, fields, proofs)).getDpopError());
		assertEquals(DpopError.INVALID_DPOP_PROOF, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
				server.validateDpopCallerResult(RESOURCE, "POST", PATH, auth, List.of())).getDpopError());
		assertEquals(DpopError.INVALID_REQUEST, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
				server.validateDpopCallerResult(RESOURCE, "POST", PATH, auth, List.of("a","b"))).getDpopError());
		assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, online(token, proof(this.key)));
		assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, online(token, this.key.sign(ORIGIN.resolve(PATH), "wrong", this.f.clock)));
		assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, online(token, this.other.sign(ORIGIN.resolve(PATH), token, this.f.clock)));
		assertEquals(1, this.marks.size());
	}

	@Test void twoIssuerNodesShareOneReplayDecision() throws Exception {
		String token = text(issue(code(true), this.key), "access_token");
		var authorization = List.of("DPoP " + token);
		var proofs = List.of(apiProof(token));
		var started = new java.util.concurrent.CountDownLatch(1);
		var release = new java.util.concurrent.CountDownLatch(1);
		var cache = com.revetsec.oauth.InMemoryDpopReplayCache.fromLimit(4);
		DpopReplayCache paused = (id, lifetime, remaining) -> {
			started.countDown();
			try {
				if (!release.await(remaining.toNanos(), java.util.concurrent.TimeUnit.NANOSECONDS))
					throw new AssertionError("The second node did not complete");
			} catch (InterruptedException interrupted) {
				Thread.currentThread().interrupt();
				throw new AssertionError(interrupted);
			}
			return cache.markIfAbsent(id, lifetime, remaining);
		};
		var first = this.f.build(b -> enable(b, paused));
		var second = this.f.build(b -> enable(b, cache));
		var pool = java.util.concurrent.Executors.newSingleThreadExecutor();
		try {
			var waiting = pool.submit(() -> first.validateDpopCallerResult(RESOURCE, "POST", PATH, authorization, proofs));
			assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS));
			assertInstanceOf(OAuthIssuerCallerResult.User.class,
					second.validateDpopCallerResult(RESOURCE, "POST", PATH, authorization, proofs));
			release.countDown();
			assertEquals(DpopError.INVALID_DPOP_PROOF, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
					waiting.get(5, java.util.concurrent.TimeUnit.SECONDS)).getDpopError());
		} finally {
			release.countDown();
			pool.shutdownNow();
		}
	}

	@Test void conflictCarriesOnlyOneReplayMark() {
		String code = code(false);
		this.f.store.authorityNow = NOW.plusSeconds(1);
		var future = Clock.offset(this.f.clock, Duration.ofSeconds(60));
		String proof = this.key.sign(at("/token"), null, future);
		this.f.store.conflicts = 1;
		assertInstanceOf(OAuthTokenResult.Succeeded.class, post(code, proof));
		assertEquals(List.of(Duration.ofMinutes(3).plusNanos(1)), this.attempts);
		refused(code, proof, INVALID_DPOP_PROOF);
	}

	@Test void aProofOnlyTimeoutDoesNotCloseTheFamily() {
		String grant = refresh(issue(code(true), this.key));
		this.f.store.beforeCommit = () -> this.f.store.authorityNow = NOW.plusSeconds(61);
		refused(grant, proof(this.key), INVALID_DPOP_PROOF);
		issue(grant, this.key);
	}

	@Test void committedLateRotationWithholdsResponse() {
		String grant = refresh(issue(code(true), this.key));
		this.f.store.afterCommit = () -> this.f.store.authorityNow = NOW.plusSeconds(61);
		assertEquals(COMMIT_CONFIRMED_NOT_ADMITTED, assertThrows(OAuthServerException.class, () -> post(grant, proof(this.key))).getReason());
	}

	@Test void cacheFailureNeverBecomesAnInactiveTokenOrConsumesCode() {
		String code = code(true);
		var enabled = this.f.server;
		this.f.server = this.f.build(b -> enable(b, (id, time, remaining) -> DpopReplayCache.MarkResult.CAPACITY_REFUSED));
		assertThrows(OAuthServerException.class, () -> post(code, proof(this.key)));
		this.f.server = enabled;
		issue(code, this.key);
	}

	@Test void replayOutageIsOperationalWhileIntrospectionRemainsAuthoritative() {
		String code = code(true);
		var enabled = this.f.server;
		var failing = this.f.build(b -> enable(b, (id, ttl, budget) -> { throw new IllegalStateException(); }));
		this.f.server = failing;
		assertEquals(SERVICE_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> post(code, proof(this.key))).getReason());
		this.f.server = enabled;
		String token = text(issue(code, this.key), "access_token");
		this.f.server = failing;
		assertEquals(SERVICE_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> online(token, apiProof(token))).getReason());
		assertTrue(this.f.active(token, RESOURCE));
	}

	@Test void targetMethodMustMatchTheOperation() {
		String token = text(issue(code(true), this.key), "access_token");
		String proof = apiProof(token);
		var denied = assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
				this.f.server.validateDpopCallerResult(RESOURCE, "GET", PATH, List.of("DPoP " + token), List.of(proof)));
		assertEquals(DpopError.INVALID_DPOP_PROOF, denied.getDpopError());
		assertInstanceOf(OAuthIssuerCallerResult.User.class, online(token, proof));
	}

	@Test void changingRegistrationCannotDropTheOriginalBinding() {
		String grant = refresh(issue(code(true), this.key));
		var registration = OAuthServerClientRegistration.withClientId("browser").configurationVersion("v1")
				.redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(OAuthIssuerEngineFixture.resources())
				.refreshTokenPermitted(true);
		this.f.register(registration.requireDpop(true).build());
		refused(grant, null, INVALID_DPOP_PROOF);
		this.f.register(registration.requireDpop(false).build());
		refused(grant, null, INVALID_DPOP_PROOF);
		String head = storedGrant().text("refreshId");
		this.f.register(registration.authentication(this.f.secret()).build());
		var fields = headers("browser:secret");
		fields.put("DPoP", List.of(proof(this.key)));
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class,
				this.f.server.tokenResult("POST", null, bytes(grant), fields)).getReason());
		assertEquals(head, storedGrant().text("refreshId"));
		assertEquals(1, this.marks.size());
	}

	@Test void disabledIssuerCannotIssueForAProofRequiredMachine() {
		this.f.server = this.f.build(b -> b);
		this.f.register(this.f.machine().requireDpop(true).build());
		int before = this.f.store.commits;
		refused("grant_type=client_credentials", null, INVALID_DPOP_PROOF);
		assertEquals(before, this.f.store.commits);
	}

	@Test void unknownCommitDoesNotRepeatTheProofOrTheTransaction() {
		var grant = refresh(issue(code(true), this.key));
		String proof = proof(this.key);
		int before = this.f.store.commits;
		this.f.store.unknownAfter = true;
		assertEquals(COMMIT_OUTCOME_UNKNOWN, assertThrows(OAuthServerException.class, () -> post(grant, proof)).getReason());
		assertEquals(before + 1, this.f.store.commits);
		this.f.store.unknownAfter = false;
		refused(grant, proof, INVALID_DPOP_PROOF);
		assertEquals(before + 1, this.f.store.commits);
	}

	@Test void zeroGraceNeverRetriesThePreviousRefresh() {
		this.f.server = this.f.build(b -> enable(b, this.cache).refreshTokenGracePeriod(Duration.ZERO));
		var first = refresh(issue(code(true), this.key));
		var successor = issue(first, this.key);
		refused(first, proof(this.key), REFRESH_REUSE);
		assertFalse(this.f.active(text(successor, "access_token"), RESOURCE));
	}

	@Test void aRetainedOlderTokenDoesNotReceiveTheNewestRetryWindow() {
		String old = refresh(issue(code(true), this.key));
		var next = issue(old, this.key);
		var latest = issue(refresh(next), this.key);
		refused(old, proof(this.other), INVALID_GRANT);
		assertTrue(this.f.active(text(latest, "access_token"), RESOURCE));
		refused(old, proof(this.key), REFRESH_REUSE);
		assertFalse(this.f.active(text(latest, "access_token"), RESOURCE));
	}

	@Test void inclusiveProofBoundaryAtCommitStillRequiresTimelyRelease() {
		var first = refresh(issue(code(true), this.key));
		this.f.store.authorityNow = NOW.plusSeconds(1);
		var atEdge = this.key.sign(at("/token"), null, Clock.offset(this.f.clock, Duration.ofSeconds(-60)));
		String original = storedGrant().text("refreshId");
		assertEquals(COMMIT_CONFIRMED_NOT_ADMITTED, assertThrows(OAuthServerException.class, () -> post(first, atEdge)).getReason());
		assertNotEquals(original, storedGrant().text("refreshId"));
		refused(first, atEdge, INVALID_DPOP_PROOF);
	}

	@Test void onlineValidationJoinsTheAccessBindingToTheAuthoritativeGrant() {
		String token = text(issue(code(true), this.key), "access_token");
		var original = this.f.entries(OAuthStoreKey.Kind.GRANT).get(0);
		var codec = new OAuthStoreRecordCodec(ISSUER, sealer(), 3800);
		var grant = IssuerTestRecords.open(codec, original, this.f.clock).toJson();
		var changed = grant.replace(this.key.thumbprint(), this.other.thumbprint());
		assertNotEquals(grant, changed);
		this.f.store.rows.put(original.getKey(), IssuerTestRecords.seal(codec, original.getKey(), original.getRetainUntil(), changed));
		assertEquals(this.other.thumbprint(), storedGrant().binding());
		String proof = apiProof(token);
		int marks = this.attempts.size();
		assertEquals(STORE_CORRUPT, assertThrows(OAuthServerException.class, () -> online(token, proof)).getReason());
		assertEquals(marks, this.attempts.size());
		this.f.store.rows.put(original.getKey(), original);
		assertInstanceOf(OAuthIssuerCallerResult.User.class, online(token, proof));
	}

	@Test void onlineProofBarrierCannotOutliveAShortAccessToken() {
		this.f.server = this.f.build(b -> enable(b, this.cache).accessTokenLifetime(Duration.ofSeconds(35)).clockSkew(Duration.ZERO));
		String token = text(issue(code(true), this.key), "access_token");
		var access = this.f.entries(OAuthStoreKey.Kind.ACCESS_TOKEN).get(0);
		var json = IssuerTestRecords.open(new OAuthStoreRecordCodec(ISSUER, sealer(), 3800), access, this.f.clock);
		var end = OAuthAuthorizationRecord.decode(OAuthStoreKey.Kind.ACCESS_TOKEN, text(json, "id"), json, LIMITS, 255).expires();
		assertTrue(end.isBefore(NOW.plusSeconds(60)));
		assertInstanceOf(OAuthIssuerCallerResult.User.class, online(token, apiProof(token)));
		assertEquals(end, java.util.Objects.requireNonNull(this.f.store.lastTransaction)
				.getTemporalCondition().orElseThrow().getValidBeforeExclusive().orElseThrow());
		this.f.store.beforeCommit = () -> this.f.store.authorityNow = end;
		assertEquals(DpopError.INVALID_TOKEN, assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class,
				online(token, apiProof(token))).getDpopError());
	}

	@Test void proofLengthSettingIncludesTheLastAllowedCharacter() {
		String token = text(issue(code(true), this.key), "access_token");
		String path = PATH + "/" + "a".repeat(1600);
		String proof = this.key.sign(ORIGIN.resolve(path), token, this.f.clock);
		for (var limit : List.of(proof.length() - 1, proof.length())) {
			var policy = OAuthIssuerDpopPolicy.withReplayCache(this.cache).publicOriginsByResource(Map.of(RESOURCE, ORIGIN))
					.maximumProofLength(limit).build();
			var server = this.f.build(b -> enable(b, this.cache).dpopPolicy(policy));
			var result = server.validateDpopCallerResult(RESOURCE, "POST", path, List.of("DPoP " + token), List.of(proof));
			if (limit == proof.length()) assertInstanceOf(OAuthIssuerCallerResult.User.class, result);
			else assertEquals(DpopError.INVALID_DPOP_PROOF,
					assertInstanceOf(OAuthIssuerCallerResult.DpopRejected.class, result).getDpopError());
		}
	}
}
