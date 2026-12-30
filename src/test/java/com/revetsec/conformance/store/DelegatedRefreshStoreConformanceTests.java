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

package com.revetsec.conformance.store;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.oauth.*;
import com.revetsec.oidc.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.Base64;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static com.revetsec.oidc.DelegatedRefreshStore.ChangeStatus.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Two views of one authoritative store and one account. Tests use public clients with synthetic in-process responses.
 * Supply a new namespace per test and a backend clock initially aligned to the application clock.
 * These cases check individual predicates. Verify that predicates and writes are atomic with
 * concurrency tests against your actual backend.
 * @since 1.3.0
 */
public abstract class DelegatedRefreshStoreConformanceTests {
	static final @NonNull String ID = "test-family";
	static final @NonNull Duration LIMIT = Duration.ofSeconds(5);
	final @NonNull AtomicReference<@NonNull Instant> now = new AtomicReference<>(Clock.systemUTC().instant());
	final @NonNull Clock clock = ((InstantSource) this.now::get).withZone(ZoneOffset.UTC);
	private final @NonNull StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("test",
			Base64.getEncoder().encodeToString("test-key-0123456789abcdef-012345".getBytes(StandardCharsets.US_ASCII))))
			.maximumSealedLength(16384).clock(this.clock).build();

	/** Opens a fresh store. */
	protected abstract @NonNull DelegatedRefreshStore newStore() throws Exception;
	/** Opens an independent connection to the first store. */
	protected abstract @NonNull DelegatedRefreshStore secondView(@NonNull DelegatedRefreshStore first) throws Exception;
	/** Binds this identifier to an active account, without inserting a grant. */
	protected abstract void provisionFamily(@NonNull String familyId, @NonNull Long generation) throws Exception;
	/** Advances the account only, preserving the family revision. */
	protected abstract void advanceAccountGeneration(@NonNull String familyId) throws Exception;
	/** Suspends the account. */
	protected abstract void suspendAccount(@NonNull String familyId) throws Exception;
	/** Ends the family independently of its account. */
	protected abstract void closeFamily(@NonNull String familyId) throws Exception;
	/** Initial application time for controlled backends. */
	protected final @NonNull Instant initialTime() { return java.util.Objects.requireNonNull(this.now.get()); }

	private @NonNull OAuthClient client(@NonNull Runnable submission, GrantResponseClient.@NonNull Reply reply, boolean proof) {
		var metadata = AuthorizationServerMetadata.withIssuer("https://issuer.example")
				.authorizationEndpoint(URI.create("https://issuer.example/authorize"))
				.tokenEndpoint(URI.create("https://issuer.example/token")).revocationEndpoint(URI.create("https://issuer.example/revoke")).build();
		return OAuthClient.withAuthorizationServerMetadata(metadata).clientId("test-client").clock(this.clock)
				.requireDpop(proof).clientAuthentication(ClientAuthentication.noneInstance()).httpClient(new GrantResponseClient(submission, reply)).build();
	}

	final @NonNull DelegatedRefreshCoordinator coordinator(@NonNull DelegatedRefreshStore store, @NonNull Runnable submission) {
		return coordinator(store, submission, GrantResponseClient.Reply.ROTATE);
	}

	final @NonNull DelegatedRefreshCoordinator coordinator(@NonNull DelegatedRefreshStore store,
			@NonNull Runnable submission, GrantResponseClient.@NonNull Reply reply) {
		return DelegatedRefreshCoordinator.withOAuthClient(client(submission, reply, reply == GrantResponseClient.Reply.NONCE)).store(store).stateSealer(this.sealer)
				.policyId("store-kit").requestOptions(TokenRequestOptions.builder().build()).clock(this.clock).build();
	}

	final @NonNull DelegatedRefreshStore fresh() throws Exception {
		var first = newStore();
		provisionFamily(ID, 3L);
		assertInstanceOf(ReadResult.Missing.class, first.read(ID, LIMIT));
		return first;
	}

	final @NonNull Change insert(@NonNull DelegatedRefreshStore store) {
		return insert(store, false);
	}

	final @NonNull Change insert(@NonNull DelegatedRefreshStore store, boolean proof) {
		var client = client(() -> {}, GrantResponseClient.Reply.SEED, proof);
		var tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.refreshResult(
				RefreshToken.fromValue("synthetic-initial"), TokenRequestOptions.builder().allowDpopUpgrade(proof).build())).getTokens();
		return assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, coordinator(store, () -> {}, proof ? GrantResponseClient.Reply.NONCE : GrantResponseClient.Reply.ROTATE).prepareSeedResult(ID, 3L, tokens)).getChange();
	}

	/** Concurrent inserts and rewraps have just one winner. */
	@Test protected final void sharedRevisionAndAtomicOwnership() throws Exception {
		var a = fresh();
		var b = secondView(a);
		var first = insert(a);
		var second = insert(b);
		var results = StoreRaces.concurrently(() -> a.compareAndSet(first, LIMIT), () -> b.compareAndSet(second, LIMIT));
		assertEquals(1, Collections.frequency(results, APPLIED));
		var winner = results.get(0) == APPLIED ? first : second;
		for (var view : java.util.List.of(a, b)) {
			var saved = assertInstanceOf(ReadResult.Found.class, view.read(ID, LIMIT)).getSnapshot();
			assertArrayEquals(winner.getReplacement().getProtectedData(), saved.getProtectedData());
			assertEquals(0, saved.getRevision());
			assertEquals(3, saved.getAccountGeneration());
			assertEquals(CONFLICT, view.compareAndSet(first, LIMIT));
		}
		var x = coordinator(a, () -> {});
		var y = coordinator(b, () -> {});
		var changes = StoreRaces.concurrently(() -> x.resealResult(ID, 0L, LIMIT), () -> y.resealResult(ID, 0L, LIMIT));
		assertEquals(1, Collections.frequency(changes, DelegatedRefreshCoordinator.ResealStatus.RESEALED));
		assertEquals(1, assertInstanceOf(ReadResult.Found.class, a.read(ID, LIMIT)).getSnapshot().getRevision());
	}

	/** An older generation cannot seed a new session. */
	@Test protected final void generationFenceOnInsert() throws Exception {
		var store = fresh();
		var seed = insert(store);
		advanceAccountGeneration(ID);
		assertEquals(CONFLICT, secondView(store).compareAndSet(seed, LIMIT));
	}

	/** A suspended account is closed on both views. */
	@Test protected final void suspensionStopsRefresh() throws Exception {
		var store = fresh();
		var b = secondView(store);
		assertEquals(APPLIED, store.compareAndSet(insert(store), LIMIT));
		suspendAccount(ID);
		assertInstanceOf(ReadResult.Closed.class, b.read(ID, LIMIT));
		assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class,
				coordinator(store, () -> fail("unexpected send")).getAccessTokenResult(ID, 0L, LIMIT));
	}

	private @NonNull Change captureUpdate(@NonNull DelegatedRefreshStore first) {
		var delayed = new AtomicReference<Change>();
		var capture = new DelegatedRefreshStore() {
			@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) { return first.read(id, left); }
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
				delayed.set(change);
				return UNAVAILABLE;
			}
		};
		assertEquals(DelegatedRefreshCoordinator.ResealStatus.UNAVAILABLE, coordinator(capture, () -> {}).resealResult(ID, 0L, LIMIT));
		return java.util.Objects.requireNonNull(delayed.get());
	}

	/** An account generation change fences an update prepared before the change. */
	@Test protected final void generationFenceOnUpdate() throws Exception {
		accountFence(false);
	}

	/** Suspension fences an update even if the family revision did not change. */
	@Test protected final void suspensionFenceOnUpdate() throws Exception {
		accountFence(true);
	}

	private void accountFence(boolean suspend) throws Exception {
		var first = fresh();
		var second = secondView(first);
		assertEquals(APPLIED, first.compareAndSet(insert(first), LIMIT));
		var delayed = captureUpdate(first);
		if (suspend) suspendAccount(ID);
		else advanceAccountGeneration(ID);
		assertEquals(CONFLICT, second.compareAndSet(delayed, LIMIT), "account fence on update");
		assertInstanceOf(ReadResult.Closed.class, second.read(ID, LIMIT));
	}

	/** Suspension after claiming but before admission must prevent even the first send. */
	@Test protected final void suspensionBeforeAdmission() throws Exception {
		var first = fresh();
		var second = secondView(first);
		assertEquals(APPLIED, first.compareAndSet(insert(first), LIMIT));
		this.now.updateAndGet(now -> now.plusSeconds(301));
		var boundary = new DelegatedRefreshStore() {
			boolean suspended;
			@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) { return first.read(id, left); }
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
				var status = first.compareAndSet(change, left);
				if (!this.suspended && status == APPLIED) {
					try { suspendAccount(ID); }
					catch (Exception failure) { throw new IllegalStateException(failure); }
					this.suspended = true;
				}
				return status;
			}
		};
		var posts = new java.util.concurrent.atomic.AtomicInteger();
		var result = coordinator(boundary, posts::incrementAndGet).getAccessTokenResult(ID, 0L, LIMIT);
		assertTrue(boundary.suspended);
		assertEquals(0, posts.get(), "submission after suspension");
		assertFalse(result instanceof DelegatedRefreshResult.Ready);
		assertInstanceOf(ReadResult.Closed.class, second.read(ID, LIMIT));
	}

	/** Family closure survives another read and cannot be undone by reseeding. */
	@Test protected final void closureWinsAgainstAnOldOwner() throws Exception {
		var first = fresh();
		var second = secondView(first);
		var seed = insert(first);
		assertEquals(APPLIED, first.compareAndSet(seed, LIMIT));
		var c = coordinator(first, () -> {});
		var delayed = captureUpdate(first);
		closeFamily(ID);
		assertEquals(CONFLICT, second.compareAndSet(delayed, LIMIT));
		assertEquals(CONFLICT, first.compareAndSet(seed, LIMIT));
		assertEquals(DelegatedRefreshCoordinator.ResealStatus.CLOSED, c.resealResult(ID, 0L, LIMIT));
	}

	/** Exercise exclusive ownership across a provider call with a second store connection. */
	@Test protected final void oneOwnerDuringPhysicalSubmission() throws Exception {
		var a = fresh();
		var b = secondView(a);
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		this.now.updateAndGet(now -> now.plusSeconds(301));
		var visits = new java.util.concurrent.atomic.AtomicInteger();
		var follower = coordinator(b, visits::incrementAndGet);
		var competing = new AtomicReference<DelegatedRefreshResult>();
		var owner = coordinator(a, () -> {
			visits.incrementAndGet();
			competing.set(follower.getAccessTokenResult(ID, 0L, LIMIT));
		});
		assertInstanceOf(DelegatedRefreshResult.Ready.class, owner.getAccessTokenResult(ID, 0L, LIMIT));
		assertInstanceOf(DelegatedRefreshResult.InProgress.class, competing.get());
		assertEquals(1, visits.get());
	}

	/** Two admitted physical sends for a single nonce challenge, followed by confirmation. */
	@Test protected final void nonceAdmissionAndConfirmation() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a, true), LIMIT));
		this.now.updateAndGet(now -> now.plusSeconds(301));
		var visits = new java.util.ArrayList<Long>();
		var c = coordinator(a, () -> visits.add(assertInstanceOf(ReadResult.Found.class, a.read(ID, LIMIT))
				.getSnapshot().getRevision()), GrantResponseClient.Reply.NONCE);
		assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(java.util.List.of(2L, 3L), visits);
		assertEquals(5L, assertInstanceOf(ReadResult.Found.class, secondView(a).read(ID, LIMIT)).getSnapshot().getRevision());
	}

	/** No replacement retains the credential. Invalid grant closes on every view. */
	@Test protected final void retainedCredentialAndTerminalRefusal() throws Exception {
		var a = fresh();
		assertEquals(APPLIED, a.compareAndSet(insert(a), LIMIT));
		this.now.updateAndGet(now -> now.plusSeconds(301));
		var posts = new java.util.concurrent.atomic.AtomicInteger();
		var c = coordinator(a, posts::incrementAndGet, GrantResponseClient.Reply.RETAIN);
		assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		this.now.updateAndGet(now -> now.plusSeconds(301));
		var refusal = coordinator(secondView(a), posts::incrementAndGet, GrantResponseClient.Reply.REFUSE);
		assertEquals(DelegatedRefreshResult.Reason.INVALID_GRANT, assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class,
				refusal.getAccessTokenResult(ID, 1L, LIMIT)).getReason());
		assertInstanceOf(ReadResult.Closed.class, a.read(ID, LIMIT));
		assertEquals(2, posts.get());
	}
}
