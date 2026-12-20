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

import com.revetsec.internal.http.Deadline;
import com.revetsec.testing.DiscoveryCacheStalenessChecks;
import com.revetsec.testing.TestHttpsServer.HeldScript;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Adds the rules of the two caches that try several well-known addresses for one issuer. */
abstract class WellKnownAddressChecks extends DiscoveryCacheStalenessChecks {
	static final String OAUTH = "/.well-known/oauth-authorization-server/tenant";
	static final String OPENID_INSERTED = "/.well-known/openid-configuration/tenant";
	static final String OPENID_APPENDED = "/tenant/.well-known/openid-configuration";

	@Override protected @NonNull String metadataPath() { return OAUTH; }

	@TestFactory @NonNull List<@NonNull DynamicTest> everyClientErrorExcept429MovesToTheNextAddress() {
		return List.of(400, 401, 403, 404, 405, 406, 410, 451, 499).stream().map(status -> DynamicTest.dynamicTest("status " + status, () -> {
			try (Fixture f = new Fixture()) {
				f.answer(status);
				f.server.script(OPENID_INSERTED, Script.fromResponse(Response.fromStatus(status)));
				f.server.script(OPENID_APPENDED, f.documentScript());
				assertNotNull(f.cache.get(deadline()));
				assertEquals(List.of(1, 1, 1), hits(f));
			}
		})).toList();
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> everyOtherAnswerIsFinal() {
		record Case(@NonNull String name, @NonNull Response response) { }
		return List.of(
				new Case("204", Response.fromStatus(204)),
				new Case("302", Response.withStatus(302).header("Location", "/elsewhere").build()),
				new Case("429", Response.fromStatus(429)),
				new Case("500", Response.fromStatus(500)),
				new Case("503", Response.fromStatus(503)),
				new Case("html", Response.withStatus(200).header("Content-Type", "text/html").body("<p>404</p>").build()),
				new Case("not JSON", documentResponse("{")),
				new Case("missing members", documentResponse("{}")),
				new Case("another issuer", documentResponse("{\"issuer\":\"https://other.example\"}")))
				.stream().map(test -> DynamicTest.dynamicTest(test.name(), () -> {
					try (Fixture f = new Fixture()) {
						f.server.script(OAUTH, Script.fromResponse(test.response()));
						f.server.script(OPENID_INSERTED, f.documentScript());
						f.server.script(OPENID_APPENDED, f.documentScript());
						f.failure();
						assertEquals(List.of(1, 0, 0), hits(f));
					}
				})).toList();
	}

	@Test void aConnectionFailureIsFinal() {
		try (Fixture f = new Fixture(Duration.ofMillis(300), STALENESS)) {
			f.server.script(OAUTH, Script.fromTarpit());
			f.server.script(OPENID_INSERTED, f.documentScript());
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, f.failure().getReason());
			assertEquals(List.of(1, 0, 0), hits(f));
		}
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> theFirstUnusualRefusalIsReportedWhenEveryAddressRefuses() {
		record Case(@NonNull List<@NonNull Integer> statuses, int reported) { }
		return List.of(
				new Case(List.of(403, 404, 404), 403),
				new Case(List.of(404, 401, 400), 401),
				new Case(List.of(405, 410, 400), 400),
				new Case(List.of(404, 405, 410), 404),
				new Case(List.of(410, 410, 410), 404))
				.stream().map(test -> DynamicTest.dynamicTest(test.statuses().toString(), () -> {
					try (Fixture f = new Fixture()) {
						List<String> paths = List.of(OAUTH, OPENID_INSERTED, OPENID_APPENDED);
						for (int n = 0; n < paths.size(); n++)
							f.server.script(paths.get(n), Script.fromResponse(Response.fromRetryAfter(test.statuses().get(n), String.valueOf(40 + n))));
						OAuthErrorResponseException failure = assertInstanceOf(OAuthErrorResponseException.class, f.failure());
						assertEquals(test.reported(), failure.getStatus());
						int source = test.statuses().indexOf(test.reported());
						assertEquals(test.reported() == 404 ? java.util.Optional.empty() : java.util.Optional.of(Duration.ofSeconds(40 + source)),
								failure.getRetryAfter());
						assertEquals(List.of(1, 1, 1), hits(f));
					}
				})).toList();
	}

	@Test void theDocumentEndsWhenItsOwnAddressRefusesEvenIfTheNextAddressIsDown() {
		try (Fixture f = new Fixture()) {
			f.expired();
			f.answer(403);
			f.server.script(OPENID_INSERTED, Script.fromResponse(Response.fromStatus(503)));
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
			assertEquals(List.of(2, 1, 0), hits(f));
			assertTrue(f.staleAnswers().isEmpty());
		}
	}

	@Test void callersStopUsingTheDocumentAsSoonAsItsOwnAddressRefuses() throws Exception {
		try (Fixture f = new Fixture()) {
			Object document = f.expired();
			f.answer(403);
			HeldScript next = HeldScript.fromScript(f.documentScript());
			f.server.script(OPENID_INSERTED, next);
			FutureTask<Object> leader = start(() -> f.cache.get(deadline()));
			FutureTask<Object> other;
			try {
				assertTrue(next.awaitHeldCount(1, Duration.ofSeconds(10)));
				other = start(() -> f.cache.get(deadline()));
			} finally {
				next.release();
			}
			Object replacement = leader.get(10, TimeUnit.SECONDS);
			assertNotSame(document, replacement);
			assertSame(replacement, other.get(10, TimeUnit.SECONDS));
		}
	}

	@Test void aDocumentFromALaterAddressOutlivesTheUsualRefusalBeforeIt() {
		try (Fixture f = new Fixture()) {
			// Some providers always refuse the first address and serve only the OpenID document.
			f.answer(400);
			Object document = f.expired(OPENID_INSERTED);
			f.server.script(OPENID_INSERTED, Script.fromResponse(Response.fromStatus(503)));
			assertSame(document, f.cache.get(deadline()));
			assertEquals(List.of(2, 2, 0), hits(f));
			assertEquals(f.server.uri(OPENID_INSERTED), f.staleAnswers().get(0).getArgument(0));
			f.pass(Duration.ofMinutes(1));
			f.server.script(OPENID_INSERTED, f.documentScript());
			assertNotSame(document, f.cache.get(deadline()));
		}
	}

	@Test void anUnavailableFirstAddressAlsoLeavesADocumentFromALaterOneInUse() {
		try (Fixture f = new Fixture()) {
			f.answer(404);
			Object document = f.expired(OPENID_APPENDED);
			f.answer(500);
			assertSame(document, f.cache.get(deadline()));
			assertEquals(List.of(2, 1, 1), hits(f));
		}
	}

	@Test void aSlowLookupOfEveryAddressIsAwaitedAndAHungOneIsReplaced() throws Exception {
		try (Fixture f = new Fixture()) {
			f.answer(404);
			f.server.script(OPENID_INSERTED, Script.fromResponse(Response.fromStatus(404)));
			HeldScript last = HeldScript.fromScript(f.documentScript());
			f.server.script(OPENID_APPENDED, last);
			FutureTask<Object> leader = start(() -> f.cache.get(Deadline.fromNow(Duration.ofSeconds(60))));
			try {
				assertTrue(last.awaitHeldCount(1, Duration.ofSeconds(10)));
				// Three requests of up to ten seconds each, and one request timeout more, may take 40 seconds.
				f.pass(Duration.ofSeconds(39));
				assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthException.class,
						() -> f.cache.get(Deadline.fromNow(Duration.ofMillis(100)))).getReason());
				assertEquals(List.of(1, 1, 1), hits(f));
				f.pass(Duration.ofSeconds(2));
				f.server.script(OPENID_APPENDED, f.documentScript());
				Object replacement = f.cache.get(deadline());
				assertEquals(List.of(2, 2, 2), hits(f));
				last.release();
				assertInstanceOf(OAuthTransportException.class,
						assertThrows(ExecutionException.class, () -> leader.get(10, TimeUnit.SECONDS)).getCause());
				assertSame(replacement, f.cache.get(deadline()));
			} finally {
				last.release();
			}
		}
	}

	static @NonNull List<@NonNull Integer> hits(DiscoveryCacheStalenessChecks.@NonNull Fixture f) {
		return List.of(f.server.getHitCount(OAUTH), f.server.getHitCount(OPENID_INSERTED), f.server.getHitCount(OPENID_APPENDED));
	}
}
