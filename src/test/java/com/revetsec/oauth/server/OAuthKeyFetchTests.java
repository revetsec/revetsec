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
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.RawResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Semaphore;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** Whether a failed fetch of keys says something about the website or only about this request. */
final class OAuthKeyFetchTests {
	private static final @NonNull Duration TIMEOUT = Duration.ofSeconds(30);
	private final @NonNull Semaphore slots = new Semaphore(1, true);
	OAuthKeyFetchTests() { }
	private HttpExchangeException.@NonNull Kind failure(@NonNull Duration time, HttpExchangeException.@NonNull Kind kind) {
		var failure = assertThrows(HttpExchangeException.class, () -> OAuthKeyFetch.run(this.slots, TIMEOUT, Deadline.fromNow(time), deadline -> { assertEquals(0, this.slots.availablePermits()); throw new HttpExchangeException(kind); }));
		assertEquals(1, this.slots.availablePermits()); return failure.getKind();
	}
	@Test void onlyATimeoutWithoutTheFullTimeIsTheRequestsOwn() {
		assertEquals(HttpExchangeException.Kind.TIMEOUT, failure(Duration.ofMinutes(5), HttpExchangeException.Kind.TIMEOUT)); assertEquals(HttpExchangeException.Kind.INTERRUPTED, failure(Duration.ofSeconds(20), HttpExchangeException.Kind.TIMEOUT));
		assertEquals(HttpExchangeException.Kind.IO, failure(Duration.ofSeconds(20), HttpExchangeException.Kind.IO)); assertEquals(HttpExchangeException.Kind.FRAMING, failure(Duration.ofSeconds(20), HttpExchangeException.Kind.FRAMING));
	}
	@Test void timeThatTheWebsiteUsedItselfCounts() {
		assertEquals(HttpExchangeException.Kind.TIMEOUT, assertThrows(HttpExchangeException.class, () -> OAuthKeyFetch.run(this.slots, Duration.ofMillis(200), Deadline.fromNow(Duration.ofSeconds(1)), deadline -> {
			OAuthIdentityAssertionFixture.pause(900); throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT); })).getKind());
	}
	@Test void noFreeSlotSaysNothingAboutTheWebsite() throws Exception {
		this.slots.acquire();
		for (Duration time : new Duration[] {Duration.ZERO, Duration.ofMillis(1)})
			assertEquals(HttpExchangeException.Kind.INTERRUPTED, assertThrows(HttpExchangeException.class, () -> OAuthKeyFetch.run(this.slots, TIMEOUT, Deadline.fromNow(time), deadline -> { throw new AssertionError("no slot"); })).getKind());
		Thread.currentThread().interrupt();
		assertEquals(HttpExchangeException.Kind.INTERRUPTED, assertThrows(HttpExchangeException.class, () -> OAuthKeyFetch.run(this.slots, TIMEOUT, Deadline.fromNow(TIMEOUT), deadline -> { throw new AssertionError("no slot"); })).getKind());
		assertTrue(Thread.interrupted()); assertEquals(0, this.slots.availablePermits());
	}
	@Test void answerIsPassedOn() throws Exception {
		RawResponse answer = OAuthIdentityAssertionFixture.response(200, "x", Map.of()); Deadline deadline = Deadline.fromNow(TIMEOUT);
		assertSame(answer, OAuthKeyFetch.run(this.slots, TIMEOUT, deadline, given -> { assertSame(deadline, given); return answer; })); assertEquals(1, this.slots.availablePermits());
	}
}
