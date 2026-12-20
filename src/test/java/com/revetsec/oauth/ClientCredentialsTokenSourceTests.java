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

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import org.jspecify.annotations.NonNull;

import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.http.Deadline;
import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestTls;
import com.revetsec.testing.RewindableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

final class ClientCredentialsTokenSourceTests {
	@Test
	void replayingDiscoveryRetryAfterDoesNotStartAnotherTokenSourceCooldown() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String path = "/.well-known/oauth-authorization-server";
			String metadata = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token") + "\"}";
			server.script(path, TestHttpsServer.Script.fromSequence(List.of(TestHttpsServer.Response.fromRetryAfter(503, "1"),
					TestHttpsServer.Response.fromJson(200, metadata))));
			server.script("/token", TestHttpsServer.Script.fromResponse(json("recovered")));
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient())
					.discoveryCooldown(Duration.ofSeconds(1)).build();
			var ticker = new AtomicLong();
			var source = ClientCredentialsTokenSource.withClient(client).build(ticker::get);
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, source::getAccessTokenResult).getStatus());
			ticker.addAndGet(Duration.ofMinutes(5).toNanos());
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, source::getAccessTokenResult).getStatus());
			assertEquals(1, server.getHitCount(path));
			TimeUnit.SECONDS.sleep(1);
			assertEquals("recovered", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult())
					.getAccessToken().getValue());
			assertEquals(2, server.getHitCount(path));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void tokenEndpointRetryAfterExtendsRenewalBackoffAndSurvivesTokenInvalidation() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var clock = TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"));
			var ticker = new AtomicLong();
			var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).tokenEndpoint(server.uri("/token")).build();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient()).clock(clock).build();
			var source = ClientCredentialsTokenSource.withClient(client).renewBefore(Duration.ofSeconds(10)).build(ticker::get);
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(jsonWithExpiry("first", 20),
					TestHttpsServer.Response.withStatus(429).header("Retry-After", "120").body("{}").build(),
					TestHttpsServer.Response.withStatus(413).header("Retry-After", "2147483647").body("{}").build(), json("replacement"))));
			var first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			clock.advance(Duration.ofSeconds(11));
			assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			source.invalidate(first);
			ticker.set(Duration.ofMinutes(2).toNanos() - 1);
			var cachedFailure = assertThrows(OAuthErrorResponseException.class, source::getAccessTokenResult);
			assertEquals(429, cachedFailure.getStatus());
			assertEquals(Duration.ofNanos(1), cachedFailure.getRetryAfter().orElseThrow());
			assertEquals(2, server.getHitCount("/token"));
			ticker.incrementAndGet();
			assertInstanceOf(AccessTokenAcquisitionResult.Rejected.class, source.getAccessTokenResult());
			ticker.addAndGet(Duration.ofMinutes(5).toNanos() - 1);
			assertInstanceOf(AccessTokenAcquisitionResult.Rejected.class, source.getAccessTokenResult());
			assertEquals(3, server.getHitCount("/token"));
			ticker.incrementAndGet();
			assertEquals("replacement", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult())
					.getAccessToken().getValue());
			assertEquals(4, server.getHitCount("/token"));
		}
	}

	@Test
	void clockOutageAfterEndpointResponsePreservesRejectionAndRetryDelay() throws Exception {
		for (int status : List.of(400, 429)) {
			try (var server = TestHttpsServer.start()) {
				var clock = TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"));
				var unavailable = new AtomicBoolean();
				var forbidClock = new AtomicBoolean();
				InstantSource applicationClock = () -> {
					if (forbidClock.get()) throw new AssertionError("Backoff without a cached token must not consult the clock");
					if (unavailable.get()) throw new IllegalStateException("private clock diagnostic");
					return clock.instant();
				};
				var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
						.tokenEndpoint(server.uri("/token")).build();
				var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
						.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient())
						.clock(applicationClock.withZone(ZoneOffset.UTC)).observer(new OAuthObserver() {
							@Override public void didRequestEndpoint(@NonNull OAuthEndpoint role, @NonNull URI uri,
									@NonNull Integer received, @NonNull Duration elapsed) {
								if (role == OAuthEndpoint.TOKEN && received == status) unavailable.set(true);
							}
						}).build();
				var ticker = new AtomicLong();
				var source = ClientCredentialsTokenSource.withClient(client).build(ticker::get);
				server.script("/token", TestHttpsServer.Script.fromSequence(List.of(jsonWithExpiry("first", 60),
						TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json")
								.header("Retry-After", "120").body("{\"error\":\"invalid_client\"}").build(), json("next"))));
				var first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
						source.getAccessTokenResult()).getAccessToken();
				clock.advance(Duration.ofSeconds(31));
				// The old token is in its renewal window, but its expiry cannot be checked during the outage.
				assertEndpointOutcome(source, status, Duration.ofMinutes(2));
				ticker.set(Duration.ofSeconds(20).toNanos());
				assertEndpointOutcome(source, status, Duration.ofSeconds(100));
				unavailable.set(false);
				assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
						source.getAccessTokenResult()).getAccessToken());
				source.invalidate(first);
				forbidClock.set(true);
				ticker.set(Duration.ofMinutes(2).toNanos() - 1);
				assertEndpointOutcome(source, status, Duration.ofNanos(1));
				assertEquals(2, server.getHitCount("/token"));
				forbidClock.set(false);
				ticker.incrementAndGet();
				assertEquals("next", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
						source.getAccessTokenResult()).getAccessToken().getValue());
				assertEquals(3, server.getHitCount("/token"));
			}
		}
	}

	private static void assertEndpointOutcome(@NonNull ClientCredentialsTokenSource source, int status, @NonNull Duration remaining) {
		if (status == 429) {
			var failure = assertThrows(OAuthErrorResponseException.class, source::getAccessTokenResult);
			assertEquals(status, failure.getStatus());
			assertEquals(remaining, failure.getRetryAfter().orElseThrow());
		} else {
			var rejected = assertInstanceOf(AccessTokenAcquisitionResult.Rejected.class, source.getAccessTokenResult());
			assertEquals(status, rejected.getStatus());
			assertEquals(OAuthEndpointError.INVALID_CLIENT, rejected.getError());
		}
	}

	@Test
	void slowCacheLookupCannotStartRenewalOrReleaseAWarmTokenAfterTheDeadline() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json("fresh-token")));
			AtomicBoolean delayNextRead = new AtomicBoolean();
			AtomicBoolean failNextRead = new AtomicBoolean();
			InstantSource clock = () -> {
				if (failNextRead.getAndSet(false)) throw new IllegalStateException("private-clock-diagnostic");
				if (delayNextRead.getAndSet(false)) {
					try {
						TimeUnit.MILLISECONDS.sleep(1100);
					} catch (InterruptedException interrupted) {
						Thread.currentThread().interrupt();
						throw new AssertionError(interrupted);
					}
				}
				return Instant.now();
			};
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock.withZone(ZoneOffset.UTC))
					.requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			failNextRead.set(true);
			var clockFailure = assertThrows(OAuthTransportException.class, source::getAccessTokenResult);
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, clockFailure.getReason());
			assertNull(clockFailure.getCause());
			delayNextRead.set(true);
			assertThrows(OAuthTransportException.class, source::getAccessTokenResult);
			assertEquals(0, server.getHitCount("/token"));
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult());
			delayNextRead.set(true);
			assertThrows(OAuthTransportException.class, source::getAccessTokenResult);
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void callerCanTimeOutOrBeInterruptedWhileAnotherCallerIsReadingTheClock() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json("cached")));
			var holdNextRead = new AtomicBoolean();
			var held = new CountDownLatch(1);
			var release = new CountDownLatch(1);
			InstantSource clock = () -> {
				if (holdNextRead.getAndSet(false)) {
					held.countDown();
					try {
						if (!release.await(10, TimeUnit.SECONDS)) throw new AssertionError("Clock was never released");
					} catch (InterruptedException interrupted) {
						Thread.currentThread().interrupt();
						throw new AssertionError(interrupted);
					}
				}
				return Instant.now();
			};
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock.withZone(ZoneOffset.UTC))
					.requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken original = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken();
			holdNextRead.set(true);
			ExecutorService workers = Executors.newFixedThreadPool(2);
			try {
				var holder = workers.submit(() -> assertThrows(OAuthTransportException.class, source::getAccessTokenResult));
				assertTrue(held.await(4, TimeUnit.SECONDS));
				var timed = workers.submit(() -> assertThrows(OAuthTransportException.class, source::getAccessTokenResult));
				assertEquals(OAuthException.Reason.NETWORK_FAILURE, timed.get(4, TimeUnit.SECONDS).getReason());

				var started = new CountDownLatch(1);
				var interrupted = new FutureTask<>(() -> {
					started.countDown();
					var failure = assertThrows(OAuthTransportException.class, source::getAccessTokenResult);
					assertTrue(Thread.currentThread().isInterrupted());
					return failure.getReason();
				});
				var waiter = new Thread(interrupted);
				waiter.start();
				assertTrue(started.await(4, TimeUnit.SECONDS));
				assertThrows(TimeoutException.class, () -> interrupted.get(50, TimeUnit.MILLISECONDS));
				waiter.interrupt();
				assertEquals(OAuthException.Reason.INTERRUPTED, interrupted.get(4, TimeUnit.SECONDS));
				release.countDown();
				assertEquals(OAuthException.Reason.NETWORK_FAILURE, holder.get(4, TimeUnit.SECONDS).getReason());
			} finally {
				release.countDown();
				workers.shutdownNow();
			}
			assertSame(original, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void interruptedCallerDoesNotStartOrPoisonTokenRenewal() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json("token")));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			try {
				Thread.currentThread().interrupt();
				OAuthException failure = assertThrows(OAuthException.class, source::getAccessTokenResult);
				assertEquals(OAuthException.Reason.INTERRUPTED, failure.getReason());
				assertTrue(Thread.currentThread().isInterrupted());
				assertEquals(0, server.getHitCount("/token"));
			} finally { Thread.interrupted(); }
			assertEquals("token", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken().getValue());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void anInterruptedLeaderNeitherFailsItsWaitersNorStartsABackoff() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(json("abandoned"));
			server.script("/token", held);
			var source = ClientCredentialsTokenSource.withClient(client(server, Duration.ofSeconds(20))).build();
			var leader = renewal(source);
			var first = renewal(source);
			var second = renewal(source);
			try {
				start(leader);
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(5)));
				start(first); awaitShared(first);
				start(second); awaitShared(second);
				server.script("/token", TestHttpsServer.Script.fromResponse(json("renewed")));
				leader.worker.interrupt();
				assertEquals(OAuthException.Reason.INTERRUPTED,
						assertInstanceOf(OAuthTransportException.class, leader.outcome.get(5, TimeUnit.SECONDS)).getReason());
				var token = assertInstanceOf(AccessToken.class, first.outcome.get(5, TimeUnit.SECONDS));
				assertEquals("renewed", token.getValue());
				assertSame(token, second.outcome.get(5, TimeUnit.SECONDS));
				assertSame(token, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
				assertEquals(2, server.getHitCount("/token"));
			} finally {
				held.release();
				for (var caller : List.of(leader, first, second)) caller.worker.interrupt();
			}
		}
	}

	@Test
	void aLeaderOutOfTimeLeavesItsWaiterARenewalUnderItsOwnDeadline() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(json("late"));
			server.script("/token", held);
			var source = ClientCredentialsTokenSource.withClient(client(server, Duration.ofSeconds(2))).build();
			var leader = renewal(source);
			var waiter = renewal(source);
			try {
				Deadline leaderTime = Deadline.fromNow(Duration.ofSeconds(2));
				start(leader);
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(1)));
				// The waiter joins halfway, so it still has time when the leader's deadline ends.
				while (leaderTime.remaining().compareTo(Duration.ofSeconds(1)) > 0) LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
				start(waiter); awaitShared(waiter);
				server.script("/token", TestHttpsServer.Script.fromResponse(json("renewed")));
				assertEquals(OAuthException.Reason.NETWORK_FAILURE,
						assertInstanceOf(OAuthTransportException.class, leader.outcome.get(5, TimeUnit.SECONDS)).getReason());
				assertEquals("renewed", assertInstanceOf(AccessToken.class, waiter.outcome.get(5, TimeUnit.SECONDS)).getValue());
				assertEquals(2, server.getHitCount("/token"));
			} finally {
				held.release();
				for (var caller : List.of(leader, waiter)) caller.worker.interrupt();
			}
		}
	}

	@Test
	void aTimeoutJustBeforeTheCallersDeadlineStartsNoCooldown() {
		URI endpoint = URI.create("https://issuer.example.test/token");
		for (boolean callerLimited : new boolean[] {true, false}) {
			var http = new CannedHttpClient();
			http.timeOut(endpoint);
			http.respond(endpoint, 200, Map.of("Content-Type", "application/json"),
					"{\"access_token\":\"renewed\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
			var source = ClientCredentialsTokenSource.withClient(OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer("https://issuer.example.test").tokenEndpoint(endpoint).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(http).requestTimeout(Duration.ofSeconds(callerLimited ? 30 : 10))
					.totalDeadline(Duration.ofSeconds(30)).build()).build();
			assertEquals(OAuthException.Reason.NETWORK_FAILURE,
					assertThrows(OAuthTransportException.class, source::getAccessTokenResult).getReason());
			if (callerLimited) assertEquals("renewed", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken().getValue());
			else assertThrows(OAuthTransportException.class, source::getAccessTokenResult);
			assertEquals(callerLimited ? 2 : 1, http.getRequests().size());
		}
	}

	private record Renewal(@NonNull FutureTask<@NonNull Object> outcome, @NonNull Thread worker) { }

	/** One caller in its own thread, whose outcome is a token or the exception it got. */
	private static @NonNull Renewal renewal(@NonNull ClientCredentialsTokenSource source) {
		var outcome = new FutureTask<Object>(() -> {
			try {
				return assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			} catch (OAuthException failure) {
				return failure;
			}
		});
		var worker = new Thread(outcome, "token-renewal");
		worker.setDaemon(true);
		return new Renewal(outcome, worker);
	}

	private static void start(@NonNull Renewal caller) { caller.worker.start(); }

	private static void awaitShared(@NonNull Renewal caller) {
		long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (caller.worker.isAlive() && System.nanoTime() < end) {
			for (StackTraceElement frame : caller.worker.getStackTrace())
				if (frame.getClassName().equals(ClientCredentialsTokenSource.class.getName()) && frame.getMethodName().equals("await")) return;
			LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
		}
		fail("The caller must wait for the renewal in progress");
	}

	private static @NonNull OAuthClient client(@NonNull TestHttpsServer server, @NonNull Duration totalDeadline) {
		return OAuthClient.withAuthorizationServerMetadata(
				AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).tokenEndpoint(server.uri("/token")).build())
				.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
				.httpClient(TestTls.httpClient()).requestTimeout(totalDeadline).totalDeadline(totalDeadline).build();
	}

	@Test
	void tokenPublicationAndSubsequentLookupShareTheClockObservationAfterRollback() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(jsonWithExpiry("issued", 10), jsonWithExpiry("expired", 0))));
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthObserver observer = new OAuthObserver() {
				@Override
				public void didRequestEndpoint(@NonNull OAuthEndpoint role, @NonNull URI uri, @NonNull Integer status,
						@NonNull Duration elapsed) {
					if (role == OAuthEndpoint.TOKEN) clock.rewind(Duration.ofSeconds(30));
				}
			};
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).observer(observer).build();
			AtomicLong ticker = new AtomicLong();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build(ticker::get);
			AccessToken issued = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken();
			assertSame(issued, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class,
					source.getAccessTokenResult()).getAccessToken());
			assertEquals(1, server.getHitCount("/token"));
			ticker.set(Duration.ofSeconds(10).toNanos());
			assertEquals(OAuthException.Reason.TOKEN_EXPIRED,
					assertThrows(OAuthValidationException.class, source::getAccessTokenResult).getReason());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void localPreparationPreservesTheIssuedTokenLifetime() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(jsonWithExpiry("issued", 1)));
			var clock = TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"));
			var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
					.tokenEndpoint(server.uri("/token")).build();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).observer(new OAuthObserver() {
						@Override public void willRequestEndpoint(@NonNull OAuthEndpoint role, @NonNull URI uri) {
							if (role == OAuthEndpoint.TOKEN) {
								clock.advance(Duration.ofSeconds(2));
								try { TimeUnit.SECONDS.sleep(1); }
								catch (InterruptedException e) { Thread.currentThread().interrupt(); }
							}
						}
					}).build();
			var source = ClientCredentialsTokenSource.withClient(client).build();
			var token = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult());
			assertEquals("issued", token.getAccessToken().getValue());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void elapsedTokenRequestTimeConsumesTheProviderLifetimeWithAFrozenWallClock() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(jsonWithExpiry("issued", 1));
			server.script("/token", held);
			var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).tokenEndpoint(server.uri("/token")).build();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient())
					.clock(TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"))).build();
			var source = ClientCredentialsTokenSource.withClient(client).build();
			var attempt = new FutureTask<>(() -> assertThrows(OAuthValidationException.class, source::getAccessTokenResult).getReason());
			Thread worker = new Thread(attempt);
			try {
				worker.start();
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(5)));
				TimeUnit.SECONDS.sleep(1);
				held.release();
				assertEquals(OAuthException.Reason.TOKEN_EXPIRED, attempt.get(5, TimeUnit.SECONDS));
				assertEquals(1, server.getHitCount("/token"));
			} finally {
				held.release(); worker.interrupt(); worker.join(5000);
			}
		}
	}

	@Test
	void renewalStartsOnElapsedTimeEvenWhenTheClientClockLags() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(json("first"), json("renewed"))));
			var clock = TestClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			var ticker = new AtomicLong(Long.MAX_VALUE - Duration.ofSeconds(20).toNanos());
			var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).tokenEndpoint(server.uri("/token")).build();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret")).httpClient(TestTls.httpClient()).clock(clock).build();
			var source = ClientCredentialsTokenSource.withClient(client).fallbackCacheDuration(Duration.ofMinutes(1))
					.maximumCacheDuration(Duration.ofMinutes(1)).renewBefore(Duration.ofSeconds(15)).build(ticker::get);
			var first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			clock.advance(Duration.ofSeconds(39));
			ticker.addAndGet(Duration.ofSeconds(45).toNanos() - 1);
			assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			assertEquals(1, server.getHitCount("/token"));
			ticker.incrementAndGet();
			assertEquals("renewed", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken().getValue());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void clockRollbackInvalidatesCachedClientCredentialsToken() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(json("first"), json("replacement"))));
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			clock.advance(Duration.ofSeconds(5));
			assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			clock.rewind(Duration.ofSeconds(1));
			AccessToken replacement = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			assertEquals("replacement", replacement.getValue());
			assertEquals(2, server.getHitCount("/token"));
			clock.advance(Duration.ofSeconds(1));
			assertSame(replacement, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void explicitEmptyResourcesClearClientDefaultsForDirectAndCachedRequests() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json("default"), json("source-cleared"), json("direct-cleared"))));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.resources(List.of(URI.create("https://api.example/default")))
					.httpClient(TestTls.httpClient()).build();
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, ClientCredentialsTokenSource.withClient(client).build().getAccessTokenResult()).getAccessToken();
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, ClientCredentialsTokenSource.withClient(client).resources(List.of()).build().getAccessTokenResult()).getAccessToken();
			assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(TokenRequestOptions.builder().resources(List.of()).build())).getTokens();
			assertEquals(List.of("https://api.example/default"), QueryParameters.parse(
					server.getRequests("/token").get(0).getBodyAsString()).getValues("resource"));
			for (int index : List.of(1, 2))
				assertEquals(List.of(), QueryParameters.parse(server.getRequests("/token").get(index)
						.getBodyAsString()).getValues("resource"));
		}
	}
	@Test
	void sourceCanSendBoundedProviderSpecificTokenParameters() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json("token")));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client)
					.additionalParameters(java.util.Map.of("audience", "https://api.example/resource")).build();
			assertEquals("token", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken().getValue());
			assertEquals(List.of("https://api.example/resource"), QueryParameters.parse(
					server.getRequests("/token").get(0).getBodyAsString()).getValues("audience"));
			assertThrows(IllegalArgumentException.class, () -> ClientCredentialsTokenSource.withClient(client)
					.additionalParameters(java.util.Map.of("grant_type", "password")));
		}
	}

	@Test
	void failedEarlyRenewalServesOnlyUntilExpiryAndInvalidationForcesReplacement() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					jsonWithExpiry("first", 60),
					TestHttpsServer.Response.withStatus(503).header("Content-Type", "application/json")
							.body("{\"error\":\"server_error\"}").build(),
					jsonWithExpiry("replacement", 60))));
			TestClock clock = TestClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			clock.advance(Duration.ofSeconds(40));
			assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			assertEquals(2, server.getHitCount("/token"));
			clock.advance(Duration.ofSeconds(20));
			assertThrows(OAuthException.class, source::getAccessTokenResult);
			assertEquals(2, server.getHitCount("/token"));
			source.invalidate(first);
			assertEquals("replacement", assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken().getValue());
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test
	void clockRollbackCannotServeOldTokenDuringRenewalBackoff() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					jsonWithExpiry("first", 60),
					TestHttpsServer.Response.withStatus(503).header("Content-Type", "application/json")
							.body("{\"error\":\"server_error\"}").build())));
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			clock.advance(Duration.ofSeconds(40));
			assertSame(first, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			clock.rewind(Duration.ofSeconds(1));
			assertThrows(OAuthException.class, source::getAccessTokenResult);
			assertEquals(2, server.getHitCount("/token"));
		}
	}
	@Test
	void validCachedTokenIsAvailableWhileEarlyRenewalIsInFlight() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(jsonWithExpiry("first", 60)));
			TestClock clock = TestClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			TestHttpsServer.HeldScript held = TestHttpsServer.HeldScript.fromResponse(jsonWithExpiry("second", 60));
			server.script("/token", held);
			clock.advance(Duration.ofSeconds(40));
			ExecutorService executor = Executors.newFixedThreadPool(2);
			try {
				Future<AccessToken> renewal = executor.submit(() -> assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(2)));
				Future<AccessToken> concurrent = executor.submit(() -> assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
				assertSame(first, concurrent.get(1, TimeUnit.SECONDS));
				held.release();
				assertEquals("second", renewal.get(3, TimeUnit.SECONDS).getValue());
			} finally { held.release(); executor.shutdownNow(); }
		}
	}

	@Test
	void invalidateThenHundredCallersShareOneReplacementPost() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json("first"), json("second"))));
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).build();
			ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).build();
			AccessToken first = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			assertEquals("first", first.getValue());
			source.invalidate(first);
			int callers = 100;
			CountDownLatch start = new CountDownLatch(1);
			ExecutorService executor = Executors.newFixedThreadPool(callers);
			try {
				List<Future<AccessToken>> results = new ArrayList<>();
				for (int i = 0; i < callers; i++)
					results.add(executor.submit(() -> { start.await(); return assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken(); }));
				start.countDown();
				AccessToken second = results.get(0).get();
				assertEquals("second", second.getValue());
				for (Future<AccessToken> result : results) assertSame(second, result.get());
				assertEquals(2, server.getHitCount("/token"));
				source.invalidate(first);
				assertSame(second, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			} finally {
				executor.shutdownNow();
			}
		}
	}

	@Test
	void aRotatedClientAssertionFileIsReadAtRenewalAndAnOldTokenOutlivesAMissingOne(@TempDir @NonNull Path directory) throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(jsonWithExpiry("first", 600),
					jsonWithExpiry("second", 600), jsonWithExpiry("third", 600))));
			var clock = TestClock.fromInstant(WorkloadFixtures.NOW);
			var ticker = new AtomicLong();
			Path file = directory.resolve("token");
			Files.writeString(file, WorkloadFixtures.assertion(WorkloadFixtures.NOW.plusSeconds(600)));
			var client = WorkloadFixtures.client(WorkloadFixtures.metadata(server).build(), ClientAuthentication.fromClientAssertion(
					ClientAssertionProvider.fromFile(file), WorkloadFixtures.AUDIENCE)).clock(clock).build();
			var source = ClientCredentialsTokenSource.withClient(client).build(ticker::get);
			assertEquals("first", token(source));
			String rotated = WorkloadFixtures.assertion(WorkloadFixtures.NOW.plusSeconds(1200));
			Files.writeString(file, rotated);
			advance(clock, ticker, 540);
			assertEquals("second", token(source));
			assertEquals(List.of(rotated), WorkloadFixtures.form(server, "/token").getValues("client_assertion"));

			// The platform is late: the old token serves until it expires, and one renewal attempt follows per backoff.
			Files.delete(file);
			advance(clock, ticker, 540);
			assertEquals("second", token(source));
			Files.writeString(file, WorkloadFixtures.assertion(WorkloadFixtures.NOW.plusSeconds(1800)));
			advance(clock, ticker, 29);
			assertEquals("second", token(source));
			assertEquals(2, server.getHitCount("/token"));
			advance(clock, ticker, 1);
			assertEquals("third", token(source));
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test
	void aColdStartReportsAnUnusableClientAssertionDuringBackoffAndThenRecovers() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json("issued")));
			var ticker = new AtomicLong();
			var calls = new AtomicLong();
			var expired = new AtomicBoolean(true);
			var client = WorkloadFixtures.client(WorkloadFixtures.metadata(server).build(), ClientAuthentication.fromClientAssertion(
					budget -> {
						calls.incrementAndGet();
						return WorkloadFixtures.assertion(WorkloadFixtures.NOW.plusSeconds(expired.get() ? 0 : 60));
					}, WorkloadFixtures.AUDIENCE)).build();
			var source = ClientCredentialsTokenSource.withClient(client).build(ticker::get);
			for (int attempt = 0; attempt < 2; attempt++)
				assertEquals(OAuthException.Reason.CLIENT_ASSERTION_EXPIRED,
						assertThrows(OAuthConfigurationException.class, source::getAccessTokenResult).getReason());
			assertEquals(1, calls.get());
			expired.set(false);
			ticker.addAndGet(Duration.ofSeconds(30).toNanos());
			assertEquals("issued", token(source));
			assertEquals("issued", token(source));
			assertEquals(2, calls.get());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test
	void concurrentCallersShareOneClientAssertion() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(json("shared"));
			server.script("/token", held);
			var calls = new AtomicLong();
			var client = WorkloadFixtures.client(WorkloadFixtures.metadata(server).build(), ClientAuthentication.fromClientAssertion(
					budget -> {
						calls.incrementAndGet();
						return WorkloadFixtures.assertion();
					}, WorkloadFixtures.AUDIENCE)).build();
			var source = ClientCredentialsTokenSource.withClient(client).build();
			assertEquals(0, calls.get());
			var leader = renewal(source);
			var waiter = renewal(source);
			try {
				start(leader);
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(5)));
				start(waiter); awaitShared(waiter);
				held.release();
				assertSame(assertInstanceOf(AccessToken.class, leader.outcome.get(5, TimeUnit.SECONDS)), waiter.outcome.get(5, TimeUnit.SECONDS));
				assertEquals(1, calls.get());
			} finally {
				held.release();
				for (var caller : List.of(leader, waiter)) caller.worker.interrupt();
			}
		}
	}

	private static void advance(@NonNull TestClock clock, @NonNull AtomicLong ticker, int seconds) {
		clock.advance(Duration.ofSeconds(seconds));
		ticker.addAndGet(Duration.ofSeconds(seconds).toNanos());
	}

	private static @NonNull String token(@NonNull ClientCredentialsTokenSource source) {
		return assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken().getValue();
	}

	@Test
	void builderRejectsFallbackAboveMaximum() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
							.authorizationEndpoint(server.uri("/auth")).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).build();
			assertThrows(IllegalArgumentException.class, () -> ClientCredentialsTokenSource.withClient(client)
					.fallbackCacheDuration(Duration.ofHours(1)).maximumCacheDuration(Duration.ofMinutes(1)).build());
		}
	}

	private static TestHttpsServer.@NonNull Response json(@NonNull String token) {
		return jsonWithExpiry(token, 300);
	}

	private static TestHttpsServer.@NonNull Response jsonWithExpiry(@NonNull String token, int expiresIn) {
		return TestHttpsServer.Response.withStatus(200).header("Content-Type", "application/json")
				.body("{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" + expiresIn + "}")
				.build();
	}
}
