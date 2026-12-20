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

package com.revetsec.testing;

import com.revetsec.internal.http.Deadline;
import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.OAuthObserver;
import com.revetsec.testing.TestHttpsServer.HeldScript;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** When an expired discovery document may still answer, and what ends it. Every discovery cache keeps the same rules. */
public abstract class DiscoveryCacheStalenessChecks {
	protected static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	protected static final Duration LIFETIME = Duration.ofSeconds(60);
	protected static final Duration COOLDOWN = Duration.ofSeconds(30);
	protected static final Duration STALENESS = Duration.ofHours(12);

	/** The operations of one cache under test. */
	protected interface Cache {
		@NonNull Object get(@NonNull Deadline deadline);
		@NonNull Object warmUp(@NonNull Deadline deadline);
	}

	/** What a cache under test is built with. Its lifetimes are 30 and 60 seconds, its cooldown 30 seconds. */
	protected record Settings(@NonNull Duration requestTimeout, @NonNull Duration maximumStaleness, @NonNull Clock clock,
			@NonNull LongSupplier nanoTime, @NonNull OAuthObserver observer) { }

	protected abstract @NonNull Cache create(@NonNull URI issuer, @NonNull Settings settings);

	/** The first well-known address, which serves the document unless a test says otherwise. */
	protected abstract @NonNull String metadataPath();

	/** A provider, the clocks the cache reads and the events it reports. */
	protected final class Fixture implements AutoCloseable {
		public final TestHttpsServer server = assertDoesNotThrow(TestHttpsServer::start);
		public final RewindableClock clock = RewindableClock.fromInstant(NOW);
		public final AtomicLong nanos = new AtomicLong();
		public final RecordingObserver<OAuthObserver> events = RecordingObserver.fromInterface(OAuthObserver.class);
		public final Cache cache;

		public Fixture() { this(Duration.ofSeconds(10), STALENESS); }

		public Fixture(@NonNull Duration requestTimeout, @NonNull Duration staleness) {
			this.cache = create(issuer(), new Settings(requestTimeout, staleness, this.clock, this.nanos::get, this.events.getObserver()));
		}

		public @NonNull URI issuer() { return this.server.uri("/tenant"); }

		/** Serves a document at a path, then lets it expire. */
		public @NonNull Object expired(@NonNull String path) {
			this.server.script(path, documentScript());
			Object document = this.cache.get(deadline());
			pass(LIFETIME);
			return document;
		}

		public @NonNull Object expired() { return expired(metadataPath()); }

		public void answer(@NonNull Integer status) { this.server.script(metadataPath(), Script.fromResponse(Response.fromStatus(status))); }

		public @NonNull Script documentScript() { return Script.fromResponse(documentResponse(document(this.server, issuer().toString()))); }

		public void pass(@NonNull Duration time) {
			this.clock.advance(time);
			this.nanos.addAndGet(time.toNanos());
		}

		public int hits() { return this.server.getHitCount(metadataPath()); }

		public @NonNull List<RecordingObserver.@NonNull Call> staleAnswers() { return this.events.getCalls("didServeStaleMetadata"); }

		public @NonNull OAuthException failure() { return assertThrows(OAuthException.class, () -> this.cache.get(deadline())); }

		@Override public void close() { this.server.close(); }
	}

	protected static @NonNull Deadline deadline() { return Deadline.fromNow(Duration.ofSeconds(20)); }

	protected static @NonNull Response documentResponse(@NonNull String json) {
		return Response.withStatus(200).header("Content-Type", "application/json").header("Cache-Control", "max-age=60")
				.body(json).build();
	}

	protected static @NonNull String document(@NonNull TestHttpsServer server, @NonNull String issuer) {
		URI base = server.getBaseUri();
		return "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + base + "/authorize\",\"token_endpoint\":\""
				+ base + "/token\",\"jwks_uri\":\"" + base + "/jwks\",\"introspection_endpoint\":\"" + base
				+ "/inspect\",\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],"
				+ "\"id_token_signing_alg_values_supported\":[\"RS256\"]}";
	}

	@TestFactory protected @NonNull List<@NonNull DynamicTest> anOutageLeavesTheLastDocumentInUse() {
		return List.of(429, 500, 502, 503, 504, 599).stream().map(status -> DynamicTest.dynamicTest("status " + status, () -> {
			try (Fixture f = new Fixture()) {
				Object document = f.expired();
				f.answer(status);
				assertSame(document, f.cache.get(deadline()));
				assertEquals(2, f.hits());
				// While the failure backoff runs, the document answers without another request.
				f.pass(COOLDOWN.minusNanos(1));
				assertSame(document, f.cache.get(deadline()));
				assertEquals(2, f.hits());
				// The next attempt replaces it.
				f.server.script(metadataPath(), f.documentScript());
				f.pass(Duration.ofNanos(1));
				Object replacement = f.cache.get(deadline());
				assertNotSame(document, replacement);
				assertEquals(3, f.hits());
				assertEquals(2, f.staleAnswers().size());
			}
		})).toList();
	}

	@Test protected void aBrokenConnectionLeavesTheLastDocumentInUse() {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			// The server stops, so every further connection is refused.
			f.server.close();
			assertSame(document, f.cache.get(deadline()));
			assertSame(document, f.cache.get(deadline()));
			assertEquals(1, f.events.getCalls("didFailEndpoint").size());
		}
	}

	@TestFactory protected @NonNull List<@NonNull DynamicTest> anyOtherAnswerEndsTheLastDocument() {
		record Case(@NonNull String name, @NonNull Response response) { }
		return List.of(
				new Case("204", Response.fromStatus(204)),
				new Case("302", Response.withStatus(302).header("Location", "https://other.example/").build()),
				new Case("307", Response.withStatus(307).header("Location", "https://other.example/").build()),
				new Case("400", Response.fromStatus(400)),
				new Case("401", Response.fromStatus(401)),
				new Case("403", Response.fromStatus(403)),
				new Case("404", Response.fromStatus(404)),
				new Case("405", Response.fromStatus(405)),
				new Case("410", Response.fromStatus(410)),
				new Case("html", Response.withStatus(200).header("Content-Type", "text/html").body("<p>down</p>").build()),
				new Case("too large", documentResponse("\"" + "x".repeat(300 * 1_024) + "\"")),
				new Case("not JSON", documentResponse("{")),
				new Case("missing members", documentResponse("{}")),
				new Case("another issuer", documentResponse("{\"issuer\":\"https://other.example\"}")))
				.stream().map(test -> DynamicTest.dynamicTest(test.name(), () -> {
					try (Fixture f = new Fixture()) {
						f.expired();
						f.server.script(metadataPath(), Script.fromResponse(test.response()));
						f.failure();
						// The document is gone, so a later outage has nothing to fall back to.
						f.answer(503);
						f.pass(Duration.ofMinutes(10));
						assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
						assertEquals(3, f.hits());
						assertTrue(f.staleAnswers().isEmpty());
					}
				})).toList();
	}

	@Test protected void aDocumentWithARefusedEndpointEndsTheLastDocument() {
		try (Fixture f = new Fixture()) {
			f.expired();
			String refused = document(f.server, f.issuer().toString()).replace(f.server.getBaseUri() + "/jwks", "http://169.254.169.254/jwks")
					.replace(f.server.getBaseUri() + "/inspect", "http://169.254.169.254/inspect");
			f.server.script(metadataPath(), Script.fromResponse(documentResponse(refused)));
			f.failure();
			f.answer(503);
			f.pass(Duration.ofMinutes(10));
			f.failure();
			assertTrue(f.staleAnswers().isEmpty());
		}
	}

	@Test protected void wallClockTimeBoundsStaleness() {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			f.answer(503);
			f.clock.set(NOW.plus(LIFETIME).plus(STALENESS).minusNanos(1));
			assertSame(document, f.cache.get(deadline()));
			f.clock.advance(Duration.ofNanos(1));
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
		}
	}

	@Test protected void elapsedTimeBoundsStalenessUnderAPausedClock() {
		try (Fixture f = new Fixture()) {
			f.server.script(metadataPath(), f.documentScript());
			Object document = f.cache.get(deadline());
			f.answer(503);
			f.nanos.set(LIFETIME.plus(STALENESS).toNanos() - 1);
			assertSame(document, f.cache.get(deadline()));
			assertEquals(Duration.ofNanos(1), f.staleAnswers().get(0).getArgument(1));
			f.nanos.incrementAndGet();
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
		}
	}

	@Test protected void zeroStalenessNeverServesAnExpiredDocument() throws Exception {
		try (Fixture f = new Fixture(Duration.ofSeconds(10), Duration.ZERO)) {
			f.server.script(metadataPath(), f.documentScript());
			Object document = f.cache.get(deadline());
			f.pass(LIFETIME.minusNanos(1));
			assertSame(document, f.cache.get(deadline()));
			f.answer(503);
			f.pass(Duration.ofNanos(1));
			f.failure();
			f.failure();
			assertTrue(f.staleAnswers().isEmpty());
		}
	}

	@Test protected void aClockSetBackEndsTheLastDocument() {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			f.answer(503);
			assertSame(document, f.cache.get(deadline()));
			f.clock.rewind(Duration.ofNanos(1));
			f.failure();
			// Neither an earlier nor a later reading brings it back.
			f.clock.advance(Duration.ofSeconds(1));
			f.failure();
			assertEquals(2, f.hits());
		}
	}

	@Test protected void callersDoNotWaitForARefetchWhileADocumentIsInUse() throws Exception {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			HeldScript held = HeldScript.fromScript(f.documentScript());
			f.server.script(metadataPath(), held);
			FutureTask<Object> leader = start(() -> f.cache.get(deadline()));
			try {
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(10)));
				for (int n = 0; n < 3; n++) assertSame(document, f.cache.get(deadline()));
				assertEquals(2, f.hits());
			} finally {
				held.release();
			}
			assertNotSame(document, leader.get(10, TimeUnit.SECONDS));
			assertNotSame(document, f.cache.get(deadline()));
			// Nothing failed and nothing was held back.
			assertTrue(f.staleAnswers().isEmpty());
		}
	}

	@Test protected void aProviderThatNeverAnswersCostsOneCallerPartOfItsTimePerBackoff() {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			f.server.script(metadataPath(), Script.fromTarpit());
			// The request timeout is ten seconds, so only this caller's own time ends the refetch.
			Deadline first = Deadline.fromNow(Duration.ofSeconds(2));
			assertSame(document, f.cache.get(first));
			assertFalse(first.isExpired());
			assertEquals(2, f.hits());
			for (int n = 0; n < 3; n++) assertSame(document, f.cache.get(deadline()));
			assertEquals(2, f.hits());
			assertEquals(4, f.staleAnswers().size());
		}
	}

	@Test protected void warmUpNeverAcceptsAnExpiredDocument() {
		try (Fixture f = new Fixture()) {
			f.server.script(metadataPath(), f.documentScript());
			Object document = f.cache.warmUp(deadline());
			assertSame(document, f.cache.warmUp(deadline()));
			f.pass(LIFETIME);
			f.answer(503);
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, () -> f.cache.warmUp(deadline())).getStatus());
			// The failed warm-up leaves the document to other callers, and the backoff holds the next warm-up back too.
			assertSame(document, f.cache.get(deadline()));
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, () -> f.cache.warmUp(deadline())).getStatus());
			assertEquals(2, f.hits());
		}
	}

	@Test protected void aWarmUpThatRunsOutOfTimeStartsTheBackoff() {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			f.server.script(metadataPath(), Script.fromTarpit());
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthException.class,
					() -> f.cache.warmUp(Deadline.fromNow(Duration.ofMillis(300)))).getReason());
			assertSame(document, f.cache.get(deadline()));
			assertEquals(2, f.hits());
		}
	}

	@Test protected void aWarmUpDuringARefetchWaitsForItsResult() throws Exception {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			HeldScript held = HeldScript.fromResponse(Response.fromStatus(503));
			f.server.script(metadataPath(), held);
			FutureTask<Object> leader = start(() -> f.cache.get(deadline()));
			FutureTask<Object> warmUp = new FutureTask<>(() -> f.cache.warmUp(deadline()));
			try {
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(10)));
				run(warmUp);
			} finally {
				held.release();
			}
			assertSame(document, leader.get(10, TimeUnit.SECONDS));
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, assertThrows(ExecutionException.class,
					() -> warmUp.get(10, TimeUnit.SECONDS)).getCause()).getStatus());
			assertEquals(2, f.hits());
		}
	}

	@Test protected void interruptedRefetchesKeepTheDocumentWithinTheAttemptLimit() throws Exception {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			for (int n = 1; n <= 2; n++) {
				HeldScript held = HeldScript.fromResponse(Response.fromStatus(503));
				f.server.script(metadataPath(), held);
				FutureTask<Object> task = new FutureTask<>(() -> f.cache.get(deadline()));
				Thread leader = run(task);
				try {
					assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(10)));
					leader.interrupt();
					assertEquals(OAuthException.Reason.INTERRUPTED, assertInstanceOf(OAuthException.class,
							assertThrows(ExecutionException.class, () -> task.get(10, TimeUnit.SECONDS)).getCause()).getReason());
				} finally {
					held.release();
				}
				assertEquals(n + 1, f.hits());
			}
			// An interrupt starts no backoff; the limit of two attempts for each cooldown holds the third one back.
			assertSame(document, f.cache.get(deadline()));
			assertEquals(OAuthException.Reason.ATTEMPT_LIMIT,
					assertThrows(OAuthException.class, () -> f.cache.warmUp(deadline())).getReason());
			assertEquals(3, f.hits());
			assertEquals(1, f.staleAnswers().size());
		}
	}

	@Test protected void theRefetchFailureIsReportedWhenTheDocumentCannotBeChecked() {
		AtomicBoolean broken = new AtomicBoolean();
		RewindableClock time = RewindableClock.fromInstant(NOW);
		Clock clock = new Clock() {
			@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
			@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
			@Override public @NonNull Instant instant() {
				if (broken.get()) throw new IllegalStateException("TEST-ONLY-clock");
				return time.instant();
			}
		};
		OAuthObserver breaksTheClock = new OAuthObserver() {
			@Override public void didRequestEndpoint(com.revetsec.oauth.@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
					@NonNull Integer status, @NonNull Duration elapsed) { broken.set(status == 503); }
		};
		try (Fixture f = new Fixture()) {
			Cache cache = create(f.issuer(), new Settings(Duration.ofSeconds(10), STALENESS, clock, f.nanos::get, breaksTheClock));
			f.server.script(metadataPath(), f.documentScript());
			Object document = cache.get(deadline());
			time.advance(LIFETIME);
			f.answer(503);
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, () -> cache.get(deadline())).getStatus());
			assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE,
					assertThrows(OAuthException.class, () -> cache.get(deadline())).getReason());
			broken.set(false);
			assertSame(document, cache.get(deadline()));
			assertEquals(2, f.hits());
		}
	}

	@TestFactory protected @NonNull List<@NonNull DynamicTest> aSupersededRefetchCannotEndTheNewerDocument() {
		return List.of(403, 503).stream().map(status -> DynamicTest.dynamicTest("status " + status, () -> {
			try (Fixture f = new Fixture()) {
				f.expired();
				HeldScript held = HeldScript.fromResponse(Response.fromStatus(status));
				f.server.script(metadataPath(), held);
				FutureTask<Object> superseded = start(() -> f.cache.get(deadline()));
				Object newer;
				try {
					assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(10)));
					f.server.script(metadataPath(), f.documentScript());
					// Longer than the caller's 20 seconds and one request timeout more, which bound every cache's lookup.
					f.pass(Duration.ofSeconds(31));
					newer = f.cache.get(deadline());
				} finally {
					held.release();
				}
				if (status == 503) assertSame(newer, superseded.get(10, TimeUnit.SECONDS));
				else assertThrows(ExecutionException.class, () -> superseded.get(10, TimeUnit.SECONDS));
				assertSame(newer, f.cache.get(deadline()));
				assertEquals(3, f.hits());
				// Whoever got the newer document got a current one.
				assertTrue(f.staleAnswers().isEmpty());
			}
		})).toList();
	}

	@Test protected void staleAnswersAreReportedWithTheReducedAddressAndTheTimeLeft() {
		try (Fixture f = new Fixture()) {
			f.expired();
			f.answer(503);
			f.cache.get(deadline());
			f.pass(Duration.ofSeconds(5));
			f.cache.get(deadline());
			URI address = f.server.uri(metadataPath());
			assertEquals(List.of(address, STALENESS), f.staleAnswers().get(0).getArguments());
			assertEquals(List.of(address, STALENESS.minusSeconds(5)), f.staleAnswers().get(1).getArguments());
			// The refetch itself is still reported, and a call that sends nothing reports only the stale answer.
			assertEquals(List.of("willRequestEndpoint", "didRequestEndpoint", "willRequestEndpoint", "didRequestEndpoint",
					"didServeStaleMetadata", "didServeStaleMetadata"),
					f.events.getCalls().stream().map(RecordingObserver.Call::getMethodName).toList());
		}
	}

	protected static @NonNull FutureTask<@NonNull Object> start(java.util.concurrent.@NonNull Callable<@NonNull Object> action) {
		FutureTask<Object> task = new FutureTask<>(action);
		run(task);
		return task;
	}

	private static @NonNull Thread run(@NonNull FutureTask<@NonNull Object> task) {
		Thread thread = new Thread(task, "discovery-staleness");
		thread.setDaemon(true);
		thread.start();
		return thread;
	}
}
