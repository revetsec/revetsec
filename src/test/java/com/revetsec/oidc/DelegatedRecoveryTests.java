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

package com.revetsec.oidc;

import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestTls;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import static com.revetsec.oidc.DelegatedRefreshCleanupStore.Status;
import static com.revetsec.oidc.DelegatedRefreshResult.*;
import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static com.revetsec.oidc.OidcRefreshRecoveryTests.*;
import static org.junit.jupiter.api.Assertions.*;

final class DelegatedRecoveryTests {
	private static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final @NonNull Duration LIMIT = Duration.ofSeconds(5);
	private static final @NonNull String ID = "family";
	private static final @NonNull URI CALLBACK = URI.create("https://rp.example/callback");
	private final @NonNull TestClock clock = TestClock.fromInstant(NOW);
	private final @NonNull StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("family"))
			.maximumSealedLength(16384).clock(this.clock).build();
	private final @NonNull Store store = new Store();

	final class Store implements DelegatedRefreshStore, DelegatedRefreshCleanupStore {
		@Nullable Snapshot row;
		boolean closed;
		@Nullable Status receipt;
		boolean claimed, losePreparation;
		@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
			if (this.closed) return ReadResult.closedInstance();
			return this.row == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(this.row, clock.instant());
		}
		@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			if (this.closed || !Optional.ofNullable(this.row).map(Snapshot::getRevision).equals(change.getExpectedRevision()))
				return ChangeStatus.CONFLICT;
			this.closed = change.isClosingFamily();
			this.row = change.getReplacement();
			if (this.losePreparation) { this.losePreparation = false; return ChangeStatus.INDETERMINATE; }
			return ChangeStatus.APPLIED;
		}
		@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
			if (!this.closed || this.row == null || this.claimed) return ReadResult.missingInstance();
			this.claimed = true;
			return ReadResult.fromSnapshot(this.row, clock.instant());
		}
		@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision,
				@NonNull Status status, @NonNull Duration remaining) {
			this.receipt = status;
			return true;
		}
	}

	private @NonNull OidcClient client(@NonNull TestHttpsServer server) {
		return client(server, null);
	}

	private @NonNull OidcClient client(@NonNull TestHttpsServer server, @Nullable Duration age) {
		return OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(server.getBaseUri().toString())
				.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks"))
				.revocationEndpoint(server.uri("/revoke")).build()).clientId("client").redirectUri(CALLBACK)
				.clock(this.clock).maximumIdTokenAge(age).httpClient(TestTls.httpClient()).build();
	}

	private @NonNull DelegatedRefreshCoordinator coordinator(@NonNull OidcClient client) {
		return DelegatedRefreshCoordinator.withOidcClient(client).policyId("team").store(this.store).clock(this.clock)
				.stateSealer(this.sealer).minimumRemainingLifetime(Duration.ofSeconds(10))
				.requestOptions(TokenRequestOptions.builder().build()).build();
	}

	private static @NonNull Response tokens(@NonNull String id, int number) {
		return Response.fromJson(200, "{\"access_token\":\"access-" + number + "\",\"token_type\":\"Bearer\",\"expires_in\":60,"
				+ "\"refresh_token\":\"refresh-" + number + "\",\"id_token\":" + JsonText.string(id) + "}");
	}

	private @NonNull DelegatedRefreshCoordinator seed(@NonNull TestHttpsServer server) throws Exception {
		var client = client(server);
		var redirect = client.beginAuthentication(OidcAuthenticationOptions.builder().build());
		var query = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
		String id = TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("old").payload(JsonText.object(List.of(
				Map.entry("iss", JsonText.string(server.getBaseUri().toString())), Map.entry("aud", JsonText.string("client")),
				Map.entry("nonce", JsonText.string(query.getValues("nonce").get(0))), Map.entry("sub", JsonText.string("subject")),
				Map.entry("iat", Long.toString(NOW.getEpochSecond())), Map.entry("exp", Long.toString(NOW.plusSeconds(600).getEpochSecond())))))
				.sign(TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
		server.script("/token", Script.fromResponse(tokens(id, 1)));
		server.script("/jwks", Script.fromResponse(keySet("old")));
		var login = assertInstanceOf(OidcAuthenticationResult.Succeeded.class, client.completeAuthenticationResult(
				assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(
						"state=" + query.getValues("state").get(0) + "&code=TEST-ONLY-code")).getResponse(),
				PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(this.sealer, "login"),
						this.sealer, "login"), CALLBACK)).getAuthentication();
		var coordinator = coordinator(client);
		assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class, coordinator(client(server)).prepareSeedResult(ID, 1L, login));
		assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class, coordinator.prepareSeedResult(ID, 1L, login.getTokens()));
		var change = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, coordinator.prepareSeedResult(ID, 1L, login)).getChange();
		assertEquals(ChangeStatus.APPLIED, this.store.compareAndSet(change, LIMIT));
		assertInstanceOf(Ready.class, coordinator.getAccessTokenResult(ID, 0L, LIMIT));
		this.clock.advance(Duration.ofSeconds(51));
		return coordinator;
	}

	private long outage(@NonNull TestHttpsServer server, @NonNull DelegatedRefreshCoordinator c) {
		server.script("/jwks", Script.fromResponse(Response.fromStatus(503)));
		server.script("/token", Script.fromResponse(tokens(idToken(server, "new", "subject"), 2)));
		var result = assertInstanceOf(RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(Reason.VERIFICATION, result.getReason());
		long revision = result.getResumableRevision().orElseThrow();
		assertEquals(Optional.of(revision), assertInstanceOf(RecoveryRequired.class,
				c.getAccessTokenResult(ID, 0L, LIMIT)).getResumableRevision());
		assertEquals(2, server.getHitCount("/token"));
		return revision;
	}

	@Test void changingAssurancePolicyCannotReopenTheSameFamily() throws Exception {
		try (var server = TestHttpsServer.start()) {
			seed(server);
			var snapshot = this.store.row;
			var stricter = coordinator(client(server, Duration.ofMinutes(1)));
			assertEquals(Reason.POLICY_MISMATCH, assertInstanceOf(RecoveryRequired.class,
					stricter.getAccessTokenResult(ID, 0L, LIMIT)).getReason());
			assertSame(snapshot, this.store.row);
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(1, server.getHitCount("/jwks"));
		}
	}

	@Test void onlyOneExplicitResumeAfterKeyOutageAndMaintenance() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var initial = seed(server);
			long rev = outage(server, initial);
			this.clock.advance(Duration.ofMinutes(5));
			var c = coordinator(client(server));
			assertEquals(DelegatedRefreshCoordinator.ResealStatus.RESEALED, c.resealResult(ID, rev, LIMIT));
			assertEquals(Reason.CONFLICT, assertInstanceOf(RecoveryRequired.class, c.resumeResult(ID, rev, LIMIT)).getReason());
			server.script("/jwks", Script.fromResponse(keySet("new")));
			server.script("/token", Script.fromResponse(tokens(idToken(server, "new", "subject"), 3)));
			var ready = assertInstanceOf(Ready.class, c.resumeResult(ID, rev + 1, LIMIT));
			assertEquals(1L, ready.getGeneration());
			assertEquals("access-3", ready.getAccessToken().getValue());
			assertInstanceOf(RecoveryRequired.class, c.resumeResult(ID, rev + 1, LIMIT));
			assertEquals(3, server.getHitCount("/token"));
			assertTrue(server.getRequests("/token").get(2).getBodyAsString().contains("refresh_token=refresh-2"));
		}
	}

	@Test void secondVerificationFailureClosesAndOnlyLatestCanBeRevoked() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = seed(server);
			long rev = outage(server, c);
			server.script("/token", Script.fromResponse(tokens(idToken(server, "new", "subject"), 3)));
			assertEquals(Reason.RECOVERY_LIMIT, assertInstanceOf(ReauthenticationRequired.class, c.resumeResult(ID, rev, LIMIT)).getReason());
			revoke(server, c, rev + 3, "refresh-3");
		}
	}

	@Test void differentSubjectCannotChangeIdentityAndReplacementIsForCleanupOnly() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = seed(server);
			server.script("/token", Script.fromResponse(tokens(idToken(server, "old", "other"), 2)));
			assertEquals(Reason.INVALID_RESPONSE, assertInstanceOf(ReauthenticationRequired.class,
					c.getAccessTokenResult(ID, 0L, LIMIT)).getReason());
			revoke(server, c, 3, "refresh-2");
		}
	}

	private void revoke(@NonNull TestHttpsServer server, @NonNull DelegatedRefreshCoordinator c, long revision, @NonNull String expected) {
		assertInstanceOf(ReauthenticationRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(DelegatedRefreshCoordinator.ResealStatus.CLOSED, c.resealResult(ID, revision, LIMIT));
		server.script("/revoke", Script.fromResponse(Response.fromStatus(200)));
		assertEquals(Status.ACCEPTED, c.revokeClosedFamilyResult(ID, revision, this.store, LIMIT));
		assertEquals(Status.ACCEPTED, this.store.receipt);
		assertEquals(Status.INELIGIBLE, c.revokeClosedFamilyResult(ID, revision, this.store, LIMIT));
		assertEquals(1, server.getHitCount("/revoke"));
		assertTrue(server.getRequests("/revoke").get(0).getBodyAsString().contains("token=" + expected));
	}

	@Test void expiredRecoveryPreparationReturnsOnlyANewExplicitRevision() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = seed(server);
			long before = outage(server, c);
			this.store.losePreparation = true;
			assertInstanceOf(Unavailable.class, c.resumeResult(ID, before, LIMIT));
			assertInstanceOf(InProgress.class, c.getAccessTokenResult(ID, 0L, LIMIT));
			this.clock.advance(LIMIT);
			var after = assertInstanceOf(RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
			assertEquals(before + 2, after.getResumableRevision().orElseThrow());
			assertEquals(Reason.CONFLICT, assertInstanceOf(RecoveryRequired.class, c.resumeResult(ID, before, LIMIT)).getReason());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test void missingIdTokenRetainsIdentityAndEndpointRejectionCloses() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = seed(server);
			server.script("/token", Script.fromResponse(Response.fromJson(200,
					"{\"access_token\":\"fresh\",\"token_type\":\"Bearer\",\"expires_in\":60}")));
			assertInstanceOf(Ready.class, c.getAccessTokenResult(ID, 0L, LIMIT));
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", Script.fromResponse(Response.fromJson(400, "{\"error\":\"invalid_grant\"}")));
			assertEquals(Reason.INVALID_GRANT, assertInstanceOf(ReauthenticationRequired.class, c.getAccessTokenResult(ID, 1L, LIMIT)).getReason());
			this.store.closed = false;
			assertEquals(Reason.CLOSED, assertInstanceOf(ReauthenticationRequired.class, c.resumeResult(ID, 0L, LIMIT)).getReason());
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test void aVerificationHoldMustHaveAnOriginalSessionAndUnusedRecovery() {
		var ready = new DelegatedRecord("policy", 1L, DelegatedRecord.State.READY, "", "", null, 0, 0, false,
				"TEST-ONLY-refresh", "", "", "", "TEST-ONLY-access", NOW.plusSeconds(60), "");
		assertThrows(IllegalArgumentException.class, () -> ready.stop(DelegatedRecord.State.VERIFY_LATER,
				Reason.VERIFICATION.name(), "TEST-ONLY-next"));
		assertThrows(IllegalArgumentException.class, () -> new DelegatedRecord("policy", 1L, DelegatedRecord.State.VERIFY_LATER,
				Reason.VERIFICATION.name(), "", null, 0, 1, false, "TEST-ONLY-next", "", "session", "", "", null, ""));
	}

	@Test void revocationOnlyRowsDropAllOtherCredentialMaterial() {
		var ready = new DelegatedRecord("policy", 1L, DelegatedRecord.State.READY, "", "", null, 0, 0, false,
				"old", "key-layer", "session-layer", "read", "access", NOW.plusSeconds(60), "read");
		assertTrue(ready.plaintext().contains("4:DPoP9:key-layer"));
		var verifying = ready.stop(DelegatedRecord.State.VERIFY_LATER, Reason.VERIFICATION.name(), "replacement");
		assertEquals("key-layer", verifying.key());
		assertEquals("session-layer", verifying.reference());
		for (var state : List.of(DelegatedRecord.State.CLOSED, DelegatedRecord.State.UNCERTAIN)) {
			var stopped = ready.stop(state, state.name(), "replacement");
			var change = stopped.change(this.sealer, ID, 4L, 1L, null, null);
			var reopened = DelegatedRecord.open(this.sealer, change.getReplacement());
			assertEquals(stopped, reopened);
			assertEquals("replacement", reopened.refresh());
			assertTrue(reopened.key().isEmpty());
			assertTrue(reopened.reference().isEmpty());
			assertTrue(reopened.access().isEmpty());
			assertNull(reopened.expiry());
			assertTrue(reopened.plaintext().contains("6:Bearer0:0:"));
			assertThrows(IllegalStateException.class, () -> reopened.prepare(NOW.plusSeconds(5)));
		}
	}
}
