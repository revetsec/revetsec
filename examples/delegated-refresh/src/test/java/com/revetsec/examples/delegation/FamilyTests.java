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

package com.revetsec.examples.delegation;

import org.jspecify.annotations.NonNull;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oidc.*;
import com.revetsec.testkit.FakeOidcProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.*;
import java.util.Base64;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static org.junit.jupiter.api.Assertions.*;

public final class FamilyTests {
	private static final Instant START = Instant.parse("2026-12-02T12:00:00Z");
	private static final Duration LIMIT = Duration.ofSeconds(20);
	private static final String ID = "family-A";
	private final AtomicReference<Instant> now = new AtomicReference<>(START);
	private final Clock clock = ((InstantSource) this.now::get).withZone(ZoneOffset.UTC);
	private final StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("demo",
			Base64.getEncoder().encodeToString("test-key-0123456789abcdef-012345".getBytes(StandardCharsets.US_ASCII))))
			.maximumSealedLength(16_384).clock(this.clock).build();
	private final FakeOidcProvider provider = FakeOidcProvider.withIssuer("https://login.example").clock(this.clock)
			.requireDpop(true).requireDpopNonce(true).build();

	private @NonNull OidcClient client() {
		return OidcClient.withIssuer(this.provider.getIssuer()).clientId("web")
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic("test-only"))
				.redirectUri(URI.create("https://app.example/callback")).requireDpop(true).dpopKeySealer(this.sealer)
				.scopes(Set.of("openid", "profile")).clock(this.clock).httpClient(this.provider.getHttpClient()).build();
	}

	private @NonNull DelegatedRefreshCoordinator coordinator(@NonNull OidcClient client, @NonNull DelegatedRefreshStore store) {
		return DelegatedRefreshCoordinator.withOidcClient(client).store(store).clock(this.clock).policyId("tenant-A-v1")
				.requestOptions(TokenRequestOptions.builder().build()).stateSealer(this.sealer).build();
	}

	private @NonNull String provision(@NonNull DelegatedRefreshStore store) {
		var client = client();
		var login = this.provider.signIn(client, JwtClaimsSet.builder().subject("user").build());
		var prepared = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class,
				coordinator(client, store).prepareSeedResult(ID, 0L, login)).getChange();
		assertEquals(ChangeStatus.APPLIED, store.compareAndSet(prepared, LIMIT));
		assertEquals(ChangeStatus.CONFLICT, store.compareAndSet(prepared, LIMIT));
		this.now.set(START.plusSeconds(301));
		return login.getTokens().getAccessToken().getDpopKey().orElseThrow().getThumbprint();
	}

	private void verify(@NonNull DelegatedRefreshStore store, @NonNull DelegatedRefreshCleanupStore queue, @NonNull String thumbprint) {
		var coordinator = coordinator(client(), store);
		var current = assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator.getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(1L, current.getGeneration());
		assertEquals(thumbprint, current.getAccessToken().getDpopKey().orElseThrow().getThumbprint());
		var committed = assertInstanceOf(ReadResult.Found.class, store.read(ID, LIMIT)).getSnapshot();
		assertEquals(5, committed.getRevision()); // prepare, submit, nonce resubmission, publish, confirm
		assertInstanceOf(ReadResult.Missing.class, queue.claim(ID, 6L, LIMIT));
		assertInstanceOf(DelegatedRefreshResult.Ready.class, coordinator(client(), store).getAccessTokenResult(ID, 0L, LIMIT));
	}

	private void cleanup(@NonNull DelegatedRefreshStore store, @NonNull DelegatedRefreshCleanupStore queue, long revision) {
		var c = coordinator(client(), store);
		assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, c.getAccessTokenResult(ID, 0L, LIMIT));
		assertEquals(DelegatedRefreshCleanupStore.Status.INELIGIBLE, c.revokeClosedFamilyResult(ID, revision - 1, queue, LIMIT));
		assertEquals(DelegatedRefreshCleanupStore.Status.ACCEPTED, c.revokeClosedFamilyResult(ID, revision, queue, LIMIT));
		assertEquals(DelegatedRefreshCleanupStore.Status.INELIGIBLE, c.revokeClosedFamilyResult(ID, revision, queue, LIMIT));
	}

	@Test void oneCleanupSurvivesAnAccountFence() {
		var store = new MemoryFamilies(this.clock, 0);
		verify(store, store, provision(store));
		store.advanceAccount(false);
		store.advanceAccount(true);
		cleanup(store, store, store.close(ID));
	}

	private static void worker(@NonNull Path path, @NonNull String mode) throws Exception {
		var process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
				System.getProperty("java.class.path"), FamilyTests.class.getName(), path.toString(), mode).inheritIO().start();
		try {
			assertTrue(process.waitFor(15, TimeUnit.SECONDS));
			assertEquals(mode.equals("crash") ? 73 : 0, process.exitValue());
		} finally { if (process.isAlive()) process.destroyForcibly(); }
	}

	private static final class Boundary implements DelegatedRefreshStore {
		private final FileFamily storage;
		private final Path path;
		private final boolean crash;
		Boundary(@NonNull FileFamily storage, @NonNull Path path, boolean crash) {
			this.storage = storage;
			this.path = path;
			this.crash = crash;
		}
		public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) { return this.storage.read(id, remaining); }
		public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
			var status = this.storage.compareAndSet(change, remaining);
			if (status == ChangeStatus.APPLIED && change.getReplacement().getRevision() == 2) {
				if (this.crash) Runtime.getRuntime().halt(73);
				try { worker(this.path, "observe"); }
				catch (Exception failed) { throw new IllegalStateException(failed); }
			}
			return status;
		}
	}

	public static void main(@NonNull String @NonNull [] args) {
		var fixture = new FamilyTests();
		fixture.now.set(START.plusSeconds(301));
		Path path = Path.of(args[0]);
		var file = new FileFamily(path, ID, fixture.clock);
		boolean crash = args[1].equals("crash");
		var c = fixture.coordinator(fixture.client(), crash ? new Boundary(file, path, true) : file);
		assertInstanceOf(DelegatedRefreshResult.InProgress.class, c.getAccessTokenResult(ID, 0L, LIMIT));
	}

	@Test void twoProcessesOneOwnerAndPersistentCleanup(@TempDir @NonNull Path root) throws Exception {
		Path path = root.resolve("account");
		var store = new FileFamily(path, ID, this.clock);
		store.provision(0);
		verify(new Boundary(store, path, false), store, provision(store));
		long closed = store.close();
		var reopened = new FileFamily(path, ID, this.clock);
		cleanup(reopened, reopened, closed);
		assertInstanceOf(ReadResult.Missing.class, store.claim(ID, closed, LIMIT));
	}

	@Test void admittedOwnerDeathIsNeverTakenOver(@TempDir @NonNull Path root) throws Exception {
		Path path = root.resolve("account");
		var store = new FileFamily(path, ID, this.clock);
		store.provision(0);
		provision(store);
		worker(path, "crash");
		this.now.set(START.plusSeconds(400));
		var result = coordinator(client(), store).getAccessTokenResult(ID, 0L, LIMIT);
		assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN,
				assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
	}

	@Test void localViewsWaitWithinBudgetAndRespectInterruption(@TempDir @NonNull Path root) throws Exception {
		var path = root.resolve("family");
		var other = new FileFamily(path, ID, this.clock);
		other.provision(0);
		provision(other);
		var reading = new CountDownLatch(1);
		var release = new CountDownLatch(1);
		InstantSource blocked = () -> {
			reading.countDown();
			try { assertTrue(release.await(10, TimeUnit.SECONDS)); }
			catch (InterruptedException stopped) { Thread.currentThread().interrupt(); throw new AssertionError(stopped); }
			return this.clock.instant();
		};
		var first = new FileFamily(path, ID, blocked.withZone(ZoneOffset.UTC));
		var pool = java.util.concurrent.Executors.newFixedThreadPool(2);
		try {
			var owner = pool.submit(() -> first.read(ID, LIMIT));
			try {
				assertTrue(reading.await(5, TimeUnit.SECONDS));
				var budget = Duration.ofMillis(25);
				long start = System.nanoTime();
				assertInstanceOf(ReadResult.Unavailable.class, other.read(ID, budget));
				assertTrue(System.nanoTime() - start >= budget.toNanos());
				Thread.currentThread().interrupt();
				try { assertInstanceOf(ReadResult.Unavailable.class, other.read(ID, LIMIT)); }
				finally { assertTrue(Thread.interrupted()); }
				var follower = pool.submit(() -> other.read(ID, LIMIT));
				release.countDown();
				assertInstanceOf(ReadResult.Found.class, follower.get(5, TimeUnit.SECONDS));
				assertInstanceOf(ReadResult.Found.class, owner.get(5, TimeUnit.SECONDS));
			} finally { release.countDown(); }
		} finally { pool.shutdownNow(); }
	}

	@Test void simultaneousProcessesShareOneRotation(@TempDir @NonNull Path root) throws Exception {
		for (int round = 0; round < 3; round++) ProcessRefreshWorker.simultaneousStart(root.resolve("round-" + round));
	}

	@Test void sharedEndpointCountsBothProcesses(@TempDir @NonNull Path root) throws Exception {
		ProcessRefreshWorker.exercise(root.resolve("family"), false);
	}

	@Test void deathAfterProviderSuccessCannotSubmitTwice(@TempDir @NonNull Path root) throws Exception {
		ProcessRefreshWorker.exercise(root.resolve("family"), true);
	}
}
