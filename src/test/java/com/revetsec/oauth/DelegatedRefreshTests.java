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

package com.revetsec.oauth;

import com.revetsec.StateSealer;
import com.revetsec.json.JsonObject;
import com.revetsec.oidc.DelegatedRefreshCoordinator;
import com.revetsec.oidc.DelegatedRefreshCleanupStore;
import com.revetsec.oidc.DelegatedRefreshCleanupStore.Status;
import com.revetsec.oidc.DelegatedRefreshCoordinator.ResealStatus;
import com.revetsec.oidc.DelegatedRefreshResult;
import com.revetsec.oidc.DelegatedRefreshSeedResult;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestSealers;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import static com.revetsec.oauth.WorkloadFixtures.*;
import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static org.junit.jupiter.api.Assertions.*;

final class DelegatedRefreshTests {
	private static final Duration BUDGET = Duration.ofSeconds(5);
	private static final String ID = "tenant/session-family";
	private final TestClock clock = TestClock.fromInstant(NOW);
	private final StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("storage")).clock(this.clock).maximumSealedLength(16384).build();
	private final TokenRequestOptions options = TokenRequestOptions.builder().resources(List.of(URI.create("https://api.example"))).scopes(Set.of("read")).build();
	private final Store store = new Store();

	final class Store implements DelegatedRefreshStore {
		@Nullable Snapshot current;
		boolean closed;
		@Nullable Snapshot queued;
		@Nullable Change offered;
		int conflict = -1, refused = -1;
		boolean alwaysConflict;
		@Nullable ReadResult scripted;
		boolean unreadable;
		int lose = -1, throwAfterWrite = -1;
		int refuse = -1;
		int writes;
		int expireAfter = -1;
		@Nullable Change previous;
		@Nullable Change conflicted;
		@Override public synchronized @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
			if (this.unreadable) throw new IllegalStateException();
			if (this.scripted != null) return this.scripted;
			if (this.closed) return ReadResult.closedInstance();
			return this.current == null ? ReadResult.missingInstance() : ReadResult.fromSnapshot(this.current, clock.instant());
		}
		@Override public synchronized @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			this.writes++;
			if (this.closed && this.current != null && this.queued == null) {
				this.offered = change;
				this.queued = change.cleanupForClosedSource(this.current).orElse(null);
				if (this.queued != null) return ChangeStatus.CLEANUP_QUEUED;
			}
			if (this.writes == this.refused) return ChangeStatus.REFUSED;
			if (this.alwaysConflict || this.writes == this.conflict) {
				this.conflicted = change;
				return ChangeStatus.CONFLICT;
			}
			if (this.writes == this.refuse) {
				this.previous = change;
				return ChangeStatus.UNAVAILABLE;
			}
			if (this.previous != null) { assertSame(this.previous, change); this.previous = null; }
			if (this.closed || !change.getExpectedRevision().equals(Optional.ofNullable(this.current).map(Snapshot::getRevision))
					|| change.getValidBefore().filter(bound -> !clock.instant().isBefore(bound)).isPresent()
					|| change.getValidFrom().filter(clock.instant()::isBefore).isPresent()) return ChangeStatus.CONFLICT;
			this.current = change.getReplacement();
			if (this.writes == this.expireAfter) clock.advance(Duration.ofMinutes(5));
			this.closed = change.isClosingFamily();
			if (this.writes == this.throwAfterWrite) throw new IllegalStateException("Lost write acknowledgement");
			return this.writes == this.lose ? ChangeStatus.INDETERMINATE : ChangeStatus.APPLIED;
		}
	}

	private @NonNull OAuthClient clientFor(@NonNull TestHttpsServer server, boolean bound) {
		return client(metadata(server).tokenEndpointAuthMethodsSupported(null).revocationEndpointAuthMethodsSupported(null).build(), secret())
				.clock(this.clock).requireDpop(bound).build();
	}

	private @NonNull DelegatedRefreshCoordinator coordinator(@NonNull OAuthClient client) {
		return coordinator(client, this.store);
	}

	private @NonNull DelegatedRefreshCoordinator coordinator(@NonNull OAuthClient client, @NonNull DelegatedRefreshStore view) {
		return DelegatedRefreshCoordinator.withOAuthClient(client).store(view).clock(this.clock)
				.stateSealer(this.sealer).policyId("tenant/registration/version").requestOptions(this.options).build();
	}

	private @NonNull TokenResponse tokens(@Nullable DpopKey key, int size) {
		var access = new AccessToken("a".repeat(size), key == null ? "Bearer" : "DPoP", this.clock.instant().plusSeconds(60), key);
		var refresh = key == null ? RefreshToken.fromValue("old") : RefreshToken.fromValue("old", key);
		return new TokenResponse(access, refresh, "read", Set.of("read"), this.clock.instant(), 0, JsonObject.emptyInstance());
	}

	private void seed(@NonNull DelegatedRefreshCoordinator coordinator, @Nullable DpopKey key) {
		var prepared = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, coordinator.prepareSeedResult(ID, 1L, tokens(key, 64)));
		assertEquals(0, this.store.writes);
		assertEquals(ChangeStatus.APPLIED, this.store.compareAndSet(prepared.getChange(), BUDGET));
	}

	private static TestHttpsServer.@NonNull Response reply(int status, @NonNull String body) {
		return TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json").header("DPoP-Nonce", "challenge").body(body).build();
	}

	private static @NonNull String response(@NonNull String type, @NonNull String extra) {
		return "{\"access_token\":\"fresh\",\"token_type\":\"" + type + "\",\"refresh_token\":\"replacement\"" + extra + "}";
	}

	// Each view can delay or fail a single operation while sharing the authoritative row.
	private class View implements DelegatedRefreshStore {
		@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
			return store.read(id, remaining);
		}

		@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			return store.compareAndSet(change, remaining);
		}
	}

	private @NonNull OAuthClient expiringFamily(@NonNull TestHttpsServer server) {
		var client = clientFor(server, false);
		seed(coordinator(client), null);
		this.clock.advance(Duration.ofMinutes(2));
		server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
		return client;
	}

	private void assertConfirmed(@NonNull TestHttpsServer server, @NonNull OAuthClient client,
			@NonNull DelegatedRefreshResult owner, @NonNull DelegatedRefreshResult reader) {
		for (var result : List.of(owner, reader, coordinator(client).getAccessTokenResult(ID, 0L, BUDGET))) {
			var ready = assertInstanceOf(DelegatedRefreshResult.Ready.class, result);
			assertEquals(1, ready.getGeneration());
			assertEquals("fresh", ready.getAccessToken().getValue());
		}
		assertEquals(1, server.getHitCount("/token"));
		assertEquals(4L, assertInstanceOf(ReadResult.Found.class, this.store.read(ID, BUDGET)).getSnapshot().getRevision());
	}

	@Test void readerConfirmsBeforeOwnerRereads() throws Exception {
		readerWins(true);
	}

	@Test void readerConfirmsBetweenOwnerReadAndWrite() throws Exception {
		readerWins(false);
	}

	private void readerWins(boolean beforeRead) throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var reader = coordinator(client);
			var view = new View() {
				@Nullable DelegatedRefreshResult result;
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					long revision = change.getReplacement().getRevision();
					if (!beforeRead && revision == 4) this.result = reader.getAccessTokenResult(ID, 0L, BUDGET);
					var status = super.compareAndSet(change, remaining);
					if (beforeRead && revision == 3) this.result = reader.getAccessTokenResult(ID, 0L, BUDGET);
					return status;
				}
			};
			var owner = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertConfirmed(server, client, owner, java.util.Objects.requireNonNull(view.result));
			assertEquals(beforeRead ? 5 : 6, this.store.writes);
		}
	}

	@Test void ownerConfirmsWhileReaderIsAboutToWrite() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var readerAtWrite = new CountDownLatch(1);
			var ownerConfirmed = new CountDownLatch(1);
			var reader = coordinator(client, new View() {
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					readerAtWrite.countDown();
					await(ownerConfirmed);
					return super.compareAndSet(change, remaining);
				}
			});
			var view = new View() {
				@Nullable CompletableFuture<DelegatedRefreshResult> result;
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					var status = super.compareAndSet(change, remaining);
					if (change.getReplacement().getRevision() == 3L) {
						this.result = CompletableFuture.supplyAsync(() -> reader.getAccessTokenResult(ID, 0L, BUDGET));
						await(readerAtWrite);
					}
					return status;
				}
			};
			DelegatedRefreshResult owner;
			try { owner = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET); }
			finally { ownerConfirmed.countDown(); }
			assertConfirmed(server, client, owner, java.util.Objects.requireNonNull(view.result).get(5, TimeUnit.SECONDS));
			assertEquals(6, this.store.writes);
		}
	}

	private static void await(@NonNull CountDownLatch latch) {
		try { assertTrue(latch.await(5, TimeUnit.SECONDS)); }
		catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
	}

	@Test void onlyDefiniteOutagesAllowConfirmationToBeRepeated() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				int attempts;
				@Nullable Change first;
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					if (change.getReplacement().getRevision() != 4L) return super.compareAndSet(change, remaining);
					if (this.attempts++ == 0) this.first = change;
					else if (this.attempts == 2) assertSame(this.first, change);
					return this.attempts <= 2 ? ChangeStatus.UNAVAILABLE : ChangeStatus.INDETERMINATE;
				}
			};
			var result = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.UNAVAILABLE, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, result).getReason());
			assertEquals(2, view.attempts);
			var ambiguous = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, ambiguous).getReason());
			assertEquals(3, view.attempts);
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator(client).getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void confirmationReadInterruptionOnlyEndsTheCallButLateWriteIsUncertain() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				boolean first = true;
				@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
					var result = super.read(id, remaining);
					if (this.first && store.writes == 4) {
						this.first = false;
						Thread.currentThread().interrupt();
					}
					return result;
				}
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					var status = super.compareAndSet(change, remaining);
					if (change.getReplacement().getRevision() == 4L) Thread.currentThread().interrupt();
					return status;
				}
			};
			var coordinator = coordinator(client, view);
			try {
				var result = coordinator.getAccessTokenResult(ID, 0L, BUDGET);
				assertEquals(DelegatedRefreshResult.Reason.BUDGET, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, result).getReason());
			} finally { assertTrue(Thread.interrupted()); }
			try {
				var result = coordinator.getAccessTokenResult(ID, 0L, BUDGET);
				assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			} finally { assertTrue(Thread.interrupted()); }
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void interruptionAfterAcknowledgedConfirmationWithholdsAccessOnlyForThisCaller() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			// The final freshness check runs after the store has acknowledged the write.
			java.time.InstantSource source = () -> {
				if (this.store.writes == 5) Thread.currentThread().interrupt();
				return this.clock.instant();
			};
			var owner = DelegatedRefreshCoordinator.withOAuthClient(client).store(this.store).clock(source.withZone(java.time.ZoneOffset.UTC))
					.stateSealer(this.sealer).policyId("tenant/registration/version").requestOptions(this.options).build();
			try {
				var result = owner.getAccessTokenResult(ID, 0L, BUDGET);
				assertEquals(DelegatedRefreshResult.Reason.BUDGET, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, result).getReason());
			} finally { assertTrue(Thread.interrupted()); }
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator(client).getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void losingOwnerCannotRenewAgainWhenTheConfirmedAccessHasExpired() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					if (change.getReplacement().getRevision() == 4L) {
						assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator(client).getAccessTokenResult(ID, 0L, BUDGET));
						clock.advance(Duration.ofMinutes(3));
					}
					return super.compareAndSet(change, remaining);
				}
			};
			var result = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.CONFLICT, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, result).getReason());
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(6, this.store.writes);
		}
	}

	@Test void confirmationReadOutageAndPersistentConflictsLeavePublicationUsable() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
					return store.writes == 4 ? ReadResult.unavailableInstance() : super.read(id, remaining);
				}
			};
			var unavailable = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.UNAVAILABLE, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, unavailable).getReason());
			this.store.alwaysConflict = true;
			var conflict = coordinator(client).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.CONFLICT, assertInstanceOf(DelegatedRefreshResult.Unavailable.class, conflict).getReason());
			assertEquals(7, this.store.writes);
			this.store.alwaysConflict = false;
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator(client).getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void confirmationCannotTrustDifferentBytesAtTheSameRevision() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
					if (store.writes != 4) return super.read(id, remaining);
					var altered = Snapshot.withFamilyId(id).revision(3L).accountGeneration(1L).protectedData(new byte[1]).build();
					return ReadResult.fromSnapshot(altered, clock.instant());
				}
			};
			var result = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			assertEquals(4, this.store.writes);
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void losingOwnerHonorsClosureDuringConfirmation() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = expiringFamily(server);
			var view = new View() {
				@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
					if (change.getReplacement().getRevision() == 4L) store.closed = true;
					return super.compareAndSet(change, remaining);
				}
			};
			var result = coordinator(client, view).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.CLOSED, assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, result).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void oneAdmissionPerPhysicalSendAndNoStaleSuccess() throws Exception {
		try (var server = TestHttpsServer.start()) {
			DpopKey key = DpopKey.generate(new java.security.SecureRandom());
			var coordinator = coordinator(clientFor(server, true));
			seed(coordinator, key);
			var restarted = coordinator(clientFor(server, true));
			var now = assertInstanceOf(DelegatedRefreshResult.Ready.class, restarted.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(key.getThumbprint(), now.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
			assertEquals(DelegatedRefreshCoordinator.ResealStatus.RESEALED, restarted.resealResult(ID, 0L, BUDGET));
			assertEquals(DelegatedRefreshCoordinator.ResealStatus.CONFLICT, restarted.resealResult(ID, 0L, BUDGET));
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, restarted.resumeResult(ID, 1L, BUDGET));
			this.clock.advance(Duration.ofMinutes(2));
			AtomicInteger posts = new AtomicInteger();
			server.script("/token", exchange -> {
				int count = posts.incrementAndGet();
				assertEquals(3 + count, this.store.writes);
				assertEquals(Duration.ofSeconds(1), assertInstanceOf(DelegatedRefreshResult.InProgress.class,
						coordinator.getAccessTokenResult(ID, 0L, BUDGET)).getRetryAfter());
				exchange.send(count == 1 ? reply(400, "{\"error\":\"use_dpop_nonce\"}") : reply(200, response("DPoP", ",\"expires_in\":60")));
			});
			var result = assertInstanceOf(DelegatedRefreshResult.Ready.class, restarted.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, result.getGeneration());
			assertEquals("fresh", result.getAccessToken().getValue());
			assertEquals(key.getThumbprint(), result.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(2, posts.get());
			assertEquals(7, this.store.writes);
		}
	}

	@Test void aLongCallerBudgetStillBoundsTheClaimAndRereadsOnExpiryConflict() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			seed(coordinator, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.lose = 3;
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					coordinator.getAccessTokenResult(ID, 0L, Duration.ofMinutes(3)));
			this.clock.advance(Duration.ofMillis(59_500));
			assertEquals(Duration.ofMillis(500), assertInstanceOf(DelegatedRefreshResult.InProgress.class,
					coordinator.getAccessTokenResult(ID, 0L, BUDGET)).getRetryAfter());
			this.clock.advance(Duration.ofMillis(500));
			this.store.refused = 4;
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
							coordinator.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			this.store.conflict = 5;
			var result = coordinator.getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			assertEquals(6, this.store.writes);
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void incompatibleSeedAndRepeatedStoreConflictsStopBeforeSubmission() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			var incompatible = new TokenResponse(tokens(null, 64).getAccessToken(), RefreshToken.fromValue("old"),
					"preview", Set.of("preview"), this.clock.instant(), 0, JsonObject.emptyInstance());
			assertEquals(DelegatedRefreshSeedResult.Reason.INELIGIBLE, assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class,
					coordinator.prepareSeedResult(ID, 1L, incompatible)).getReason());
			assertEquals(DelegatedRefreshSeedResult.Reason.INELIGIBLE, assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class,
					coordinator.prepareSeedResult(ID, 1L, tokens(DpopKey.generate(new java.security.SecureRandom()), 64))).getReason());
			seed(coordinator, null);
			this.store.alwaysConflict = true;
			this.clock.advance(Duration.ofMinutes(2));
			var result = coordinator.getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.CONFLICT,
					assertInstanceOf(DelegatedRefreshResult.Unavailable.class, result).getReason());
			assertEquals(4, this.store.writes);
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void ambiguousAdmissionFencesFurtherAttempts() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			seed(coordinator, null);
			this.store.lose = 3;
			this.clock.advance(Duration.ofMinutes(2));
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertInstanceOf(DelegatedRefreshResult.InProgress.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			this.clock.advance(Duration.ofMinutes(2));
			var unknown = assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, unknown.getReason());
			assertTrue(unknown.getResumableRevision().isEmpty());
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void onlyAnIndependentReadCanUseAnUnacknowledgedPublication() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			seed(coordinator, null);
			this.store.lose = 4;
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			var following = assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, following.getGeneration());
			this.store.closed = true;
			assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void conflictedPublicationUsesTheEarlierTokenCutoffAndHoldsTheSuccessor() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.conflict = 4;
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":10"))));
			var result = c.getAccessTokenResult(ID, 0L, Duration.ofMinutes(3));
			assertEquals(DelegatedRefreshResult.Reason.INVALID_RESPONSE,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			assertEquals(Optional.of(this.clock.instant().plusSeconds(10)),
					java.util.Objects.requireNonNull(this.store.conflicted).getValidBefore());
			assertEquals(5, this.store.writes);
			assertEquals(DelegatedRefreshResult.Reason.INVALID_RESPONSE,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void preWriteUnavailablePermitsOneIdenticalPublication() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			seed(coordinator, null);
			this.store.refuse = 4;
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
			assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(6, this.store.writes);
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void invalidStorageFutureGenerationAndPolicyChangesStopBeforeSending() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = clientFor(server, false);
			var coordinator = coordinator(client);
			assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class, coordinator.prepareSeedResult(ID, 1L, tokens(null, 262144)));
			seed(coordinator, null);
			var changed = coordinator(clientFor(server, true));
			assertEquals(DelegatedRefreshResult.Reason.POLICY_MISMATCH, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					changed.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(DelegatedRefreshResult.Reason.GENERATION_MISMATCH, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					coordinator.getAccessTokenResult(ID, 2L, BUDGET)).getReason());
			var snapshot = java.util.Objects.requireNonNull(this.store.current);
			byte[] data = snapshot.getProtectedData();
			data[3] ^= 1;
			assertNotEquals(data[3], snapshot.getProtectedData()[3]);
			this.store.current = Snapshot.withFamilyId(ID).accountGeneration(1L).revision(0L).protectedData(data).build();
			assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					coordinator.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, this.store.writes);
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void storedPolicyBindsEveryRefreshSettingAndToleratesOnlyMapOrdering() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = clientFor(server, false);
			var settings = new java.util.LinkedHashMap<String, String>();
			settings.put("purpose", "records");
			settings.put("view", "one");
			var resource = URI.create("https://api.example");
			var options = TokenRequestOptions.builder().resources(List.of(resource)).scopes(Set.of("read"));
			var builder = DelegatedRefreshCoordinator.withOAuthClient(client).store(this.store).clock(this.clock)
					.stateSealer(this.sealer).minimumRemainingLifetime(Duration.ofSeconds(10)).policyId("policy")
					.requestOptions(options.additionalParameters(settings).build());
			var initial = builder.build();
			seed(initial, null);
			settings.clear();
			settings.put("view", "one");
			settings.put("purpose", "records");
			var same = builder.requestOptions(options.additionalParameters(settings).build()).build();
			assertInstanceOf(DelegatedRefreshResult.Ready.class, same.getAccessTokenResult(ID, 0L, BUDGET));
			for (var changed : List.of(builder.policyId("other").build(),
					builder.policyId("policy").minimumRemainingLifetime(Duration.ofSeconds(11)).build(),
					builder.minimumRemainingLifetime(Duration.ofSeconds(10)).requestOptions(options.scopes(null).build()).build(),
					builder.requestOptions(options.scopes(Set.of("read")).resources(List.of(URI.create("https://other.example"))).build()).build(),
					builder.requestOptions(options.resources(List.of(resource)).additionalParameters(java.util.Map.of("purpose", "records", "view", "two")).build()).build(),
					builder.requestOptions(options.additionalParameters(java.util.Map.of("purpose", "records", "variant", "one")).build()).build())) {
				assertEquals(DelegatedRefreshResult.Reason.POLICY_MISMATCH, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						changed.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			}
			assertEquals(0, server.getHitCount("/token"));
			assertEquals(1, this.store.writes);
			var shortLived = builder.minimumRemainingLifetime(Duration.ofSeconds(60)).build();
			assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class, shortLived.prepareSeedResult(ID, 1L, tokens(null, 64)));
			var partial = new TokenResponse(tokens(null, 64).getAccessToken(), null, "read", Set.of("read"),
					this.clock.instant(), 0, JsonObject.emptyInstance());
			assertEquals(DelegatedRefreshSeedResult.Reason.MISSING_REFRESH_TOKEN, assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class,
					initial.prepareSeedResult(ID, 1L, partial)).getReason());
		}
	}

	@Test void opaqueBytesCountersAndIdentifiersAreBounded() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = clientFor(server, false);
			var builder = DelegatedRefreshCoordinator.withOAuthClient(client);
			assertThrows(IllegalStateException.class, builder::build);
			assertThrows(IllegalStateException.class, () -> builder.store(this.store).build());
			assertThrows(IllegalStateException.class, () -> builder.stateSealer(this.sealer).build());
			assertThrows(IllegalStateException.class, () -> builder.policyId("test").build());
			for (String policy : List.of(" ", "x".repeat(257)))
				assertThrows(IllegalArgumentException.class, () -> builder.policyId(policy));
			assertThrows(IllegalArgumentException.class, () -> builder.minimumRemainingLifetime(Duration.ofNanos(-1)));
			assertThrows(IllegalArgumentException.class, () -> builder.policyId("\ud800").requestOptions(this.options).build());
			var c = builder.policyId("test").clock(null).minimumRemainingLifetime(null).clock(this.clock).build();
			for (String id : List.of("", "two words", "x".repeat(257), "non\u007f")) {
				assertThrows(IllegalArgumentException.class, () -> Snapshot.withFamilyId(id));
				assertThrows(IllegalArgumentException.class, () -> c.getAccessTokenResult(id, 0L, BUDGET));
			}
			assertThrows(IllegalArgumentException.class, () -> c.getAccessTokenResult(ID, -1L, BUDGET));
			assertThrows(IllegalArgumentException.class, () -> c.resealResult(ID, -1L, BUDGET));
			assertThrows(IllegalArgumentException.class, () -> c.prepareSeedResult(ID, -1L, tokens(null, 64)));
			assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, builder.policyId("p".repeat(256)).build()
					.prepareSeedResult("i".repeat(256), 0L, tokens(null, 64)));
			for (Duration duration : List.of(Duration.ZERO, Duration.ofSeconds(-1)))
				assertThrows(IllegalArgumentException.class, () -> c.getAccessTokenResult(ID, 0L, duration));
			for (int size : List.of(0, 16_385)) assertThrows(IllegalArgumentException.class, () -> Snapshot.withFamilyId(ID).protectedData(new byte[size]));
			var row = Snapshot.withFamilyId(ID).protectedData(null).protectedData(new byte[16_384]).accountGeneration(1L).revision(-1L);
			assertThrows(IllegalArgumentException.class, row::build);
			assertThrows(IllegalArgumentException.class, () -> row.revision(0L).accountGeneration(-1L).build());
			assertEquals(16_384, row.accountGeneration(0L).build().getProtectedData().length);
			assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(ResealStatus.CLOSED, c.resealResult(ID, 0L, BUDGET));
			seed(c, null);
			this.store.scripted = ReadResult.invalidInstance();
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(ResealStatus.RECOVERY_REQUIRED, c.resealResult(ID, 0L, BUDGET));
			this.store.scripted = ReadResult.unavailableInstance();
			assertEquals(ResealStatus.UNAVAILABLE, c.resealResult(ID, 0L, BUDGET));
			this.store.scripted = ReadResult.fromSnapshot(Snapshot.withFamilyId("other").accountGeneration(1L).revision(0L).protectedData(new byte[1]).build(), NOW);
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			this.store.unreadable = true;
			assertInstanceOf(DelegatedRefreshResult.Unavailable.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			this.store.unreadable = false;
			this.store.scripted = null;
			this.store.conflict = 2;
			assertEquals(ResealStatus.CONFLICT, c.resealResult(ID, 0L, BUDGET));
			this.store.refused = 3;
			assertEquals(ResealStatus.UNAVAILABLE, c.resealResult(ID, 0L, BUDGET));
			this.clock.advance(Duration.ofDays(401));
			assertEquals(ResealStatus.RECOVERY_REQUIRED, c.resealResult(ID, 0L, BUDGET));
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void closedJobCanOnlyRevokeItsOwnExactVersion() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.store.closed = true;
			var job = ReadResult.fromSnapshot(java.util.Objects.requireNonNull(this.store.current), this.clock.instant());
			class Queue implements DelegatedRefreshCleanupStore {
				@NonNull ReadResult result = job;
				boolean record = true, fail, failRecord;
				@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
					if (this.fail) throw new IllegalStateException();
					return this.result;
				}
				@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision, @NonNull Status status, @NonNull Duration remaining) {
					if (this.failRecord) throw new IllegalStateException();
					return this.record;
				}
			}
			var q = new Queue();
			assertThrows(IllegalArgumentException.class, () -> c.revokeClosedFamilyResult("", 1L, q, BUDGET));
			assertEquals(Status.INELIGIBLE, c.revokeClosedFamilyResult("other", 1L, q, BUDGET));
			assertEquals(Status.INELIGIBLE, c.revokeClosedFamilyResult(ID, 2L, q, BUDGET));
			assertEquals(Status.INELIGIBLE, coordinator(clientFor(server, true)).revokeClosedFamilyResult(ID, 1L, q, BUDGET));
			q.record = false;
			assertEquals(Status.UNCERTAIN, c.revokeClosedFamilyResult(ID, 2L, q, BUDGET));
			q.failRecord = true;
			assertEquals(Status.UNCERTAIN, c.revokeClosedFamilyResult(ID, 2L, q, BUDGET));
			q.result = ReadResult.unavailableInstance();
			assertEquals(Status.UNAVAILABLE, c.revokeClosedFamilyResult(ID, 1L, q, BUDGET));
			q.fail = true;
			assertEquals(Status.UNCERTAIN, c.revokeClosedFamilyResult(ID, 1L, q, BUDGET));
			Thread.currentThread().interrupt();
			try {
				assertEquals(Status.UNAVAILABLE, c.revokeClosedFamilyResult(ID, 1L, q, BUDGET));
				assertInstanceOf(DelegatedRefreshResult.Unavailable.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			} finally { Thread.interrupted(); }
			assertEquals(0, server.getHitCount("/revoke"));
			server.script("/revoke", ex -> ex.send(TestHttpsServer.Response.fromStatus(200)));
			assertEquals(Status.ACCEPTED, c.revokeClosedFamilyResult(ID, 1L, new Queue(), BUDGET));
			assertEquals(1, server.getHitCount("/revoke"));
		}
	}

	@Test void refusalAndAdmissionOutcomesCannotAuthorizeNewWork() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.refused = 2;
			assertInstanceOf(DelegatedRefreshResult.Unavailable.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			this.store.conflict = 3;
			this.store.refused = 5;
			assertInstanceOf(DelegatedRefreshResult.Unavailable.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(0, server.getHitCount("/token"));
			server.script("/token", ex -> ex.send(reply(400, "{\"error\":\"invalid_grant\"}")));
			assertEquals(DelegatedRefreshResult.Reason.INVALID_GRANT, assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertTrue(this.store.closed);
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void explicitRefusalLeavesNoAutomaticOrExplicitRetry() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(400, "{\"error\":\"invalid_scope\"}")));
			assertEquals(DelegatedRefreshResult.Reason.REFUSED, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(ResealStatus.RECOVERY_REQUIRED, c.resealResult(ID, 3L, BUDGET));
			assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, c.resumeResult(ID, 3L, BUDGET));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void noProviderResponseIsUncertain() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(503, "{}")));
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void replacementTooLargeForAnyRecordKeepsTheSubmissionFence() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			String oversized = response("Bearer", ",\"expires_in\":120").replace("replacement", "x".repeat(16_384));
			server.script("/token", ex -> ex.send(reply(200, oversized)));
			assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(3, this.store.writes);
			assertInstanceOf(DelegatedRefreshResult.InProgress.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			this.clock.advance(Duration.ofMinutes(2));
			var restart = coordinator(clientFor(server, false));
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					restart.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void definiteRefusalOfSuccessStoresTheRotatedCredentialForCleanup() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.refused = 4;
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(5, this.store.writes);
			assertEquals(1, server.getHitCount("/token"));
			this.store.closed = true;
			var job = ReadResult.fromSnapshot(java.util.Objects.requireNonNull(this.store.current), this.clock.instant());
			// The refused publication consumed no revision. The held snapshot is at 3 and closure advances to 4.
			assertEquals(3L, job.getSnapshot().getRevision());
			var cleanup = new DelegatedRefreshCleanupStore() {
				@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
					assertEquals(4L, revision);
					return job;
				}
				@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision,
						@NonNull Status status, @NonNull Duration remaining) { return status == Status.ACCEPTED; }
			};
			server.script("/revoke", ex -> ex.send(TestHttpsServer.Response.fromStatus(200)));
			assertEquals(Status.ACCEPTED, c.revokeClosedFamilyResult(ID, 4L, cleanup, BUDGET));
			assertEquals(1, server.getHitCount("/revoke"));
			assertTrue(server.getRequests("/revoke").get(0).getBodyAsString().contains("token=replacement"));
		}
	}

	@Test void missingExpiryIsHeldWithoutAutomaticRecovery() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var coordinator = coordinator(clientFor(server, false));
			seed(coordinator, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ""))));
			for (int i = 0; i < 2; i++) {
				var result = assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, coordinator.getAccessTokenResult(ID, 0L, BUDGET));
				assertEquals(DelegatedRefreshResult.Reason.INVALID_RESPONSE, result.getReason());
				assertTrue(result.getResumableRevision().isEmpty());
			}
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void failedHoldAtConfirmationCannotRotateAgain() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
			this.store.expireAfter = 4;
			this.store.refused = 5;
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.INVALID_RESPONSE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						coordinator(clientFor(server, false)).getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void lostClaimCanBeReplacedOnlyAtItsStoreDeadline() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.lose = 2;
			assertInstanceOf(DelegatedRefreshResult.Unavailable.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			assertInstanceOf(DelegatedRefreshResult.InProgress.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			assertEquals(0, server.getHitCount("/token"));
			this.clock.advance(BUDGET);
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120").replace(",\"refresh_token\":\"replacement\"", ""))));
			assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			this.clock.advance(Duration.ofMinutes(3));
			assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult(ID, 1L, BUDGET));
			assertEquals(2, server.getHitCount("/token"));
			assertTrue(server.getRequests("/token").get(1).getBodyAsString().contains("refresh_token=old"));
		}
	}

	@Test void lostSecondAdmissionDoesNotSendOrPermitTakeover() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, true));
			seed(c, DpopKey.generate(new java.security.SecureRandom()));
			this.clock.advance(Duration.ofMinutes(2));
			this.store.lose = 4;
			server.script("/token", ex -> ex.send(reply(400, "{\"error\":\"use_dpop_nonce\"}")));
			for (int i = 0; i < 2; i++) {
				assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
				this.clock.advance(Duration.ofMinutes(2));
			}
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void finalNonceRefusalNeedsANewGrant() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, true));
			seed(c, DpopKey.generate(new java.security.SecureRandom()));
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(400, "{\"error\":\"use_dpop_nonce\"}")));
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.REFUSED, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	private static final class Jobs implements DelegatedRefreshCleanupStore {
		private final @NonNull Snapshot job;
		@Nullable Status disposition;
		Jobs(@NonNull Snapshot job) { this.job = job; }
		@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
			return this.disposition == null || this.disposition == Status.UNAVAILABLE
					? ReadResult.fromSnapshot(this.job, NOW) : ReadResult.missingInstance();
		}
		@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision,
				@NonNull Status status, @NonNull Duration remaining) {
			this.disposition = status;
			return true;
		}
	}

	@Test void closureWhileSubmittingQueuesOnlyTheExactReplacement() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> {
				this.store.closed = true;
				ex.send(reply(200, response("Bearer", ",\"expires_in\":120")));
			});
			assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, c.getAccessTokenResult(ID, 0L, BUDGET));
			var original = java.util.Objects.requireNonNull(this.store.current);
			var offered = java.util.Objects.requireNonNull(this.store.offered);
			var sealed = java.util.Objects.requireNonNull(this.store.queued);
			assertEquals(2L, original.getRevision());
			assertEquals(3L, sealed.getRevision());
			for (int change = 0; change < 4; change++) {
				var different = Snapshot.withFamilyId(change == 0 ? "other" : ID).revision(change == 1 ? 3L : 2L)
						.accountGeneration(change == 2 ? 2L : 1L).protectedData(change == 3 ? new byte[]{0} : original.getProtectedData()).build();
				assertTrue(offered.cleanupForClosedSource(different).isEmpty());
			}
			var jobs = new Jobs(sealed);
			var unavailable = client(metadata(server).tokenEndpointAuthMethodsSupported(null).revocationEndpoint(null)
					.revocationEndpointAuthMethodsSupported(null).build(), secret()).clock(this.clock).build();
			assertEquals(Status.UNAVAILABLE, coordinator(unavailable).revokeClosedFamilyResult(ID, 3L, jobs, BUDGET));
			assertEquals(Status.UNAVAILABLE, jobs.disposition);
			assertEquals(0, server.getHitCount("/revoke"));
			server.script("/revoke", ex -> ex.send(TestHttpsServer.Response.fromStatus(200)));
			assertEquals(Status.ACCEPTED, c.revokeClosedFamilyResult(ID, 3L, jobs, BUDGET));
			assertEquals(Status.INELIGIBLE, c.revokeClosedFamilyResult(ID, 3L, jobs, BUDGET));
			assertTrue(server.getRequests("/revoke").get(0).getBodyAsString().contains("token=replacement"));
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(1, server.getHitCount("/revoke"));
		}
	}

	@Test void uncertainSourceIsForClosedFamilyRevocationOnly() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(TestHttpsServer.Response.fromStatus(503)));
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			this.store.closed = true;
			var jobs = new Jobs(java.util.Objects.requireNonNull(this.store.current));
			server.script("/revoke", ex -> ex.send(TestHttpsServer.Response.fromStatus(200)));
			assertEquals(Status.ACCEPTED, c.revokeClosedFamilyResult(ID, 4L, jobs, BUDGET));
			assertTrue(server.getRequests("/revoke").get(0).getBodyAsString().contains("token=old"));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void seedAndPostRotationCapacityAreSeparate() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			assertEquals(DelegatedRefreshSeedResult.Reason.STORAGE, assertInstanceOf(DelegatedRefreshSeedResult.Rejected.class,
					c.prepareSeedResult(ID, 1L, tokens(null, 13000))).getReason());
			assertEquals(0, this.store.writes);
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			var reply = response("Bearer", ",\"expires_in\":120").replace("\"fresh\"", "\"" + "a".repeat(8000) + "\"")
					.replace("replacement", "b".repeat(6000));
			server.script("/token", ex -> ex.send(reply(200, reply)));
			assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(4, this.store.writes);
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void retainedBoundRefreshSurvivesConfirmationRetryAndRestart() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var key = DpopKey.generate(new java.security.SecureRandom());
			var first = coordinator(clientFor(server, true));
			seed(first, key);
			this.store.refuse = 5;
			server.script("/token", ex -> ex.send(reply(200,
					"{\"access_token\":\"fresh\",\"token_type\":\"DPoP\",\"expires_in\":90}")));
			for (long generation = 1; generation <= 2; generation++) {
				this.clock.advance(Duration.ofMinutes(2));
				var c = coordinator(clientFor(server, true));
				var result = assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult(ID, generation - 1, BUDGET));
				assertEquals(generation, result.getGeneration());
				assertEquals(key.getThumbprint(), result.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
				assertEquals(2 + 4 * generation, this.store.writes);
				assertEquals((int) generation, server.getHitCount("/token"));
				assertTrue(server.getRequests("/token").get((int) generation - 1).getBodyAsString().contains("refresh_token=old"));
			}
		}
	}

	@Test void wrongTokenTypeIsUncertainAfterAnOAuthSubmission() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, true));
			seed(c, DpopKey.generate(new java.security.SecureRandom()));
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":60"))));
			for (int i = 0; i < 2; i++)
				assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
						c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void losingTheHoldWriteDoesNotReleaseAPreviouslyAdmittedSend() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var c = coordinator(clientFor(server, false));
			seed(c, null);
			this.clock.advance(Duration.ofMinutes(2));
			this.store.refused = 4;
			server.script("/token", ex -> ex.send(reply(400, "{\"error\":\"invalid_scope\"}")));
			assertEquals(DelegatedRefreshResult.Reason.INVALID_STORAGE, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			this.clock.advance(Duration.ofMinutes(2));
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN, assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class,
					c.getAccessTokenResult(ID, 0L, BUDGET)).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void throwingAfterPublicationRequiresAnIndependentReadAndNoNewSend() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = clientFor(server, false);
			var first = coordinator(client);
			seed(first, null);
			this.store.throwAfterWrite = 4;
			this.clock.advance(Duration.ofMinutes(2));
			server.script("/token", ex -> ex.send(reply(200, response("Bearer", ",\"expires_in\":120"))));
			var result = first.getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			assertEquals(4, this.store.writes);
			var reopened = coordinator(client).getAccessTokenResult(ID, 0L, BUDGET);
			assertEquals(1, assertInstanceOf(DelegatedRefreshResult.Ready.class, reopened).getGeneration());
			assertEquals(5, this.store.writes);
			assertEquals(1, server.getHitCount("/token"));
		}
	}
}
