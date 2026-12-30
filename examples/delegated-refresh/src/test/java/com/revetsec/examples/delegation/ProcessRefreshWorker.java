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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.oauth.*;
import com.revetsec.oidc.*;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.Base64;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.NonNull;
import static com.revetsec.oidc.DelegatedRefreshStore.*;
import static org.junit.jupiter.api.Assertions.*;

/** All JVMs use one loopback endpoint, one clock model and the same durable family. */
public final class ProcessRefreshWorker {
	private static final Instant START = Instant.parse("2026-12-02T12:00:00Z");
	private static final Duration BUDGET = Duration.ofSeconds(35);
	private static final String ID = "process-test";
	private final Clock clock;
	private final FileFamily store;
	private final OAuthClient client;
	private final DelegatedRefreshCoordinator coordinator;

	private ProcessRefreshWorker(@NonNull Path path, @NonNull URI origin, long elapsed, boolean stopBeforePublish) {
		this.clock = Clock.fixed(START.plusSeconds(elapsed), ZoneOffset.UTC);
		this.store = new FileFamily(path, ID, this.clock);
		var metadata = AuthorizationServerMetadata.withIssuer(origin.toString())
				.authorizationEndpoint(origin.resolve("/authorize")).tokenEndpoint(origin.resolve("/token")).build();
		this.client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("fixture")
				.clientAuthentication(ClientAuthentication.noneInstance()).allowInsecureLoopback(true).clock(this.clock).build();
		var sealer = StateSealer.withActiveKey(SealingKey.fromBase64("fixture",
				Base64.getEncoder().encodeToString("test-key-0123456789abcdef-012345".getBytes(StandardCharsets.US_ASCII))))
				.maximumSealedLength(16384).clock(this.clock).build();
		var boundary = new DelegatedRefreshStore() {
			@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) { return store.read(id, left); }
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
				if (stopBeforePublish && change.getReplacement().getRevision() == 3
						&& change.cleanupForClosedSource(((ReadResult.Found) store.read(ID, left)).getSnapshot()).isPresent())
					Runtime.getRuntime().halt(73);
				return store.compareAndSet(change, left);
			}
		};
		this.coordinator = DelegatedRefreshCoordinator.withOAuthClient(this.client).store(boundary).clock(this.clock)
				.policyId("fixture").stateSealer(sealer).requestOptions(TokenRequestOptions.builder().build()).build();
	}

	private void seed() throws Exception {
		this.store.provision(1);
		var tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
				this.client.refreshResult(RefreshToken.fromValue("test-seed"), TokenRequestOptions.builder().build())).getTokens();
		var seed = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, this.coordinator.prepareSeedResult(ID, 1L, tokens));
		assertEquals(ChangeStatus.APPLIED, this.store.compareAndSet(seed.getChange(), BUDGET));
	}

	private static @NonNull Process worker(@NonNull Path path, @NonNull URI origin, @NonNull String mode) throws Exception {
		return new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
				System.getProperty("java.class.path"), ProcessRefreshWorker.class.getName(), path.toString(), origin.toString(), mode)
				.inheritIO().start();
	}

	private static void await(@NonNull Process process, int expected) throws Exception {
		try {
			assertTrue(process.waitFor(18, TimeUnit.SECONDS));
			assertEquals(expected, process.exitValue());
		} finally { if (process.isAlive()) process.destroyForcibly(); }
	}

	private static void awaitFile(@NonNull Path file) throws Exception {
		long start = System.nanoTime();
		while (!Files.exists(file)) {
			assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(15), "worker barrier timed out");
			Thread.sleep(5);
		}
	}

	private static void race(@NonNull Path path, @NonNull URI origin) throws Exception {
		var workers = new java.util.ArrayList<Process>();
		try {
			for (int i = 0; i < 5; i++) workers.add(worker(path, origin, "worker-" + i));
			for (int i = 0; i < workers.size(); i++) awaitFile(path.resolve("worker-" + i));
			Files.createFile(path.resolve("start"));
			for (var worker : workers) await(worker, 0);
		} finally {
			for (var worker : workers) if (worker.isAlive()) worker.destroyForcibly();
		}
	}

	private void contend(@NonNull Path path, @NonNull String marker) throws Exception {
		Files.createFile(path.resolve(marker));
		awaitFile(path.resolve("start"));
		long start = System.nanoTime();
		while (true) {
			var left = Duration.ofSeconds(15).minusNanos(System.nanoTime() - start);
			assertTrue(!left.isNegative() && !left.isZero());
			var result = this.coordinator.getAccessTokenResult(ID, 0L, left);
			if (result instanceof DelegatedRefreshResult.InProgress waiting) {
				TimeUnit.NANOSECONDS.sleep(waiting.getRetryAfter().toNanos());
				continue;
			}
			assertEquals(1L, assertInstanceOf(DelegatedRefreshResult.Ready.class, result).getGeneration());
			return;
		}
	}

	public static void main(@NonNull String @NonNull [] args) throws Exception {
		var test = new ProcessRefreshWorker(Path.of(args[0]), URI.create(args[1]), 301, args[2].equals("crash"));
		if (args[2].startsWith("worker-")) {
			test.contend(Path.of(args[0]), args[2]);
			return;
		}
		var result = test.coordinator.getAccessTokenResult(ID, 0L, BUDGET);
		if (args[2].equals("observe")) assertInstanceOf(DelegatedRefreshResult.InProgress.class, result);
		else assertInstanceOf(DelegatedRefreshResult.Ready.class, result);
	}

	static void exercise(@NonNull Path path, boolean crash) throws Exception {
		exercise(path, crash, false);
	}

	static void simultaneousStart(@NonNull Path path) throws Exception {
		exercise(path, false, true);
	}

	private static void exercise(@NonNull Path path, boolean crash, boolean simultaneous) throws Exception {
		var admitted = new CountDownLatch(1);
		var release = new CountDownLatch(1);
		var posts = new AtomicInteger();
		var replies = new AtomicInteger();
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 5);
		var pool = Executors.newFixedThreadPool(2);
		try {
			server.setExecutor(pool);
			server.createContext("/token", exchange -> {
				try (exchange) {
					var body = new String(exchange.getRequestBody().readNBytes(4096), StandardCharsets.US_ASCII);
					boolean seed = body.contains("refresh_token=test-seed");
					if (!seed) {
						posts.incrementAndGet();
						admitted.countDown();
						try { if (!release.await(25, TimeUnit.SECONDS)) return; }
						catch (InterruptedException stopped) { Thread.currentThread().interrupt(); return; }
					}
					byte[] bytes = ("{\"access_token\":\"test-access\",\"token_type\":\"Bearer\",\"expires_in\":300,"
							+ "\"refresh_token\":\"" + (seed ? "test-first" : "test-replacement") + "\"}").getBytes(StandardCharsets.US_ASCII);
					exchange.getResponseHeaders().set("Content-Type", "application/json");
					exchange.sendResponseHeaders(200, bytes.length);
					exchange.getResponseBody().write(bytes);
					if (!seed) replies.incrementAndGet();
				}
			});
			server.start();
			URI origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
			new ProcessRefreshWorker(path, origin, 0, false).seed();
			if (simultaneous) {
				release.countDown();
				race(path, origin);
			} else {
				var leader = worker(path, origin, crash ? "crash" : "lead");
				try {
					assertTrue(admitted.await(15, TimeUnit.SECONDS));
					await(worker(path, origin, "observe"), 0);
					assertEquals(1, posts.get());
					release.countDown();
					await(leader, crash ? 73 : 0);
				} finally {
					release.countDown();
					if (leader.isAlive()) leader.destroyForcibly();
				}
			}
			assertEquals(1, replies.get());
			var restart = new ProcessRefreshWorker(path, origin, 400, false);
			if (simultaneous)
				assertEquals(4L, assertInstanceOf(ReadResult.Found.class, restart.store.read(ID, BUDGET)).getSnapshot().getRevision());
			var result = restart.coordinator.getAccessTokenResult(ID, 0L, BUDGET);
			if (crash) assertEquals(DelegatedRefreshResult.Reason.UNCERTAIN,
					assertInstanceOf(DelegatedRefreshResult.RecoveryRequired.class, result).getReason());
			else assertEquals(1L, assertInstanceOf(DelegatedRefreshResult.Ready.class, result).getGeneration());
			assertEquals(1, posts.get());
		} finally { server.stop(0); pool.shutdownNow(); }
	}
}
