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
package com.revetsec.internal.http;

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.jose.JwtValidationAccess;
import com.revetsec.internal.jwks.RemoteKeySourceAccess;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtValidator;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.testing.RawTlsServer;
import com.revetsec.testing.RewindableClock;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static org.junit.jupiter.api.Assertions.*;

/** The ordinary key cache over the transport that connects only to checked public addresses. */
final class PinnedKeySetTests {
	private static final @NonNull Duration WAIT = Duration.ofSeconds(10);
	private static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final TestJwk.@NonNull Fixture KEY = TestJwk.Fixture.IDP_SIGNING_EC_P256;
	private static final @NonNull String KEY_SET = TestJwk.withFixture(KEY).kid("k").toKeySetJson();
	private final @NonNull RewindableClock clock = RewindableClock.fromInstant(NOW);
	PinnedKeySetTests() { }
	private static @NonNull String response(@NonNull String type, @NonNull String body) {
		return "HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\nCache-Control: max-age=600\r\nContent-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + body;
	}
	/** Everything of the real transport except its rule against loopback addresses, which a local server cannot satisfy. */
	private @NonNull RemoteJwksSource local(@NonNull URI uri, @NonNull Duration timeout) throws Exception {
		SSLContext context = PinnedTlsContext.fromTrustStore(TestTls.trustStore()); InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
		HttpExchange exchange = HttpExchange.fromTransport((request, deadline) -> PinnedHttpsTransport.exchange(request.uri(), ResponseProfile.JWKS, loopback,
				PinnedHttpsTransport.request(request.uri(), ResponseProfile.JWKS, false), 65536, context, deadline, System.nanoTime()), OutboundUriPolicy.defaultInstance());
		return RemoteKeySourceAccess.get().remoteSource(uri, exchange, this.clock, timeout, 65536, RemoteKeySourceAccess.StaleKeys.NEVER);
	}
	private void validate(@NonNull RemoteJwksSource source, @NonNull String keyId) throws JoseException, JwksUnavailableException {
		String token = TestJws.withAlgorithm(TestJws.Algorithm.ES256).kid(keyId).payload("{\"iss\":\"https://issuer.example\",\"aud\":\"a\",\"exp\":" + (NOW.getEpochSecond() + 3600) + "}").sign(KEY.getPrivateKey());
		JwtValidator validator = JwtValidationAccess.get().buildWithoutRuntimeProbe(JwtValidator.withIssuer("https://issuer.example").jwksSource(source).expectedAudiences(Set.of("a")).allowedAlgorithms(Set.of(JwsAlgorithm.ES256)).clock(this.clock));
		JwtValidationAccess.get().validate(validator, token, Deadline.fromNow(WAIT)::remainingNanos);
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> keysAreFetchedOnceAndUsedUntilTheyExpire() {
		return Stream.of("application/jwk-set+json", "application/json").map(type -> DynamicTest.dynamicTest(type, () -> {
			try (RawTlsServer server = RawTlsServer.start()) {
				this.clock.set(NOW); server.script("/keys", RawTlsServer.Script.fromString(response(type, KEY_SET))); RemoteJwksSource source = local(server.uri("/keys"), WAIT);
				for (int i = 0; i < 3; i++) validate(source, "k");
				assertEquals(1, server.getRequests().size());
				assertEquals("GET /keys HTTP/1.1\nHost: " + server.uri("/keys").getRawAuthority() + "\nAccept: application/jwk-set+json, application/json\nAccept-Encoding: identity\nUser-Agent: Revetsec\nConnection: close",
						server.getRequests().get(0).getHead().replace("\r\n", "\n").strip());
				assertTrue(server.getConnections().get(0).awaitClientClose(WAIT));
				// An unknown key ID is looked for once, and then again only after a pause.
				for (int fetches = 2; fetches <= 3; fetches++) {
					for (int i = 0; i < 3; i++) assertEquals(JoseException.Reason.UNKNOWN_KEY, assertThrows(JoseException.class, () -> validate(source, "other")).getReason());
					assertEquals(fetches, server.getRequests().size()); this.clock.set(NOW.plusSeconds(60));
				}
				this.clock.set(NOW.plusSeconds(700)); validate(source, "k"); assertEquals(4, server.getRequests().size());
			}
		}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> answerThatIsNoKeySetIsUnavailableAndNotRepeatedAtOnce() {
		String padding = "{\"keys\":[],\"x\":\"" + "a".repeat(65536) + "\"}";
		return Stream.of("HTTP/1.1 302 Found\r\nLocation: https://localhost/other\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n",
				response("text/html", KEY_SET), response("application/json", padding), response("application/json", "{}"), response("application/json", "<"),
				response("application/json", KEY_SET).replace("Content-Type", "Content-Encoding: gzip\r\nContent-Type")).map(answer -> DynamicTest.dynamicTest(answer.substring(0, Math.min(80, answer.length())), () -> {
			try (RawTlsServer server = RawTlsServer.start()) {
				server.script("/keys", RawTlsServer.Script.fromString(answer)); RemoteJwksSource source = local(server.uri("/keys"), WAIT);
				for (int i = 0; i < 3; i++) assertThrows(JwksUnavailableException.class, () -> validate(source, "k"));
				assertEquals(1, server.getRequests().size()); assertTrue(server.getConnections().get(0).awaitClientClose(WAIT));
			}
		}));
	}
	@Test void onlyTheKeySourceItselfProvidesTheBridge() {
		RemoteKeySourceAccess.Operations installed = RemoteKeySourceAccess.get();
		assertThrows(IllegalStateException.class, () -> RemoteKeySourceAccess.install(installed));
		assertThrows(IllegalArgumentException.class, () -> RemoteKeySourceAccess.install((uri, exchange, time, timeout, bytes, policy) -> { throw new AssertionError(); }));
		assertSame(installed, RemoteKeySourceAccess.get());
	}
	@Test void largestKeySetFits() throws Exception {
		try (RawTlsServer server = RawTlsServer.start()) {
			String body = KEY_SET.substring(0, KEY_SET.length() - 1) + ",\"x\":\""; body += "a".repeat(65536 - body.length() - 2) + "\"}"; assertEquals(65536, body.length());
			server.script("/keys", RawTlsServer.Script.fromString(response("application/json", body))); validate(local(server.uri("/keys"), WAIT), "k");
		}
	}
	/** The wait for a slow website ends with the timeout of one request, not with that of the whole operation. */
	@Test void slowAnswerEndsWithTheRequestTimeout() throws Exception {
		try (RawTlsServer server = RawTlsServer.start()) {
			server.script("/keys", RawTlsServer.Script.builder().write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{}").stall().build());
			RemoteJwksSource source = local(server.uri("/keys"), Duration.ofSeconds(1));
			assertThrows(JwksUnavailableException.class, () -> validate(source, "k")); assertTrue(server.getConnections().get(0).awaitClientClose(WAIT));
		}
	}
	/** The client's own name server can answer with any address. One address that is not public refuses the whole answer. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> addressesAreCheckedForKeySetsAsForDocuments() {
		byte[] open = {8, 8, 8, 8};
		return Stream.<List<byte[]>>of(List.of(), List.of(new byte[] {127, 0, 0, 1}), List.of(new byte[] {10, 0, 0, 1}), List.of(new byte[] {(byte) 169, (byte) 254, (byte) 169, (byte) 254}), List.of(open, new byte[] {(byte) 192, (byte) 168, 0, 1}))
				.map(addresses -> DynamicTest.dynamicTest(addresses.stream().map(java.util.Arrays::toString).toList().toString(), () -> {
					AtomicInteger lookups = new AtomicInteger(); List<InetAddress> answers = new java.util.ArrayList<>(); for (byte[] address : addresses) answers.add(InetAddress.getByAddress(address));
					HttpExchangeException failure = assertThrows(HttpExchangeException.class, () -> PinnedHttpsTransport.fetch(URI.create("https://client.example.com/keys"), ResponseProfile.JWKS,
							(host, budget) -> { assertEquals("client.example.com", host); lookups.incrementAndGet(); return answers; }, 16, 65536, WAIT, Deadline.fromNow(WAIT)));
					assertEquals(HttpExchangeException.Kind.URI_REJECTED, failure.getKind()); assertEquals(1, lookups.get());
				}));
	}
	@Test void limitsAndRequestsOutsideTheTransportAreRefused() {
		for (int bytes : List.of(0, -1, 65537)) assertThrows(IllegalArgumentException.class, () -> PinnedHttpResponseReader.read(() -> -1, ResponseProfile.JWKS, bytes, Deadline.fromNow(WAIT), 0));
		AtomicInteger calls = new AtomicInteger(); URI uri = URI.create("https://client.example.com/keys");
		HttpExchange exchange = HttpExchange.fromTransport((request, deadline) -> { calls.incrementAndGet(); throw new IllegalStateException("broken"); }, OutboundUriPolicy.publicAddressesOnlyInstance());
		HttpExchangeRequest get = HttpExchangeRequest.fromDefaults(uri, ResponseProfile.JWKS);
		assertEquals(HttpExchangeException.Kind.IO, assertThrows(HttpExchangeException.class, () -> exchange.execute(get, Deadline.fromNow(WAIT))).getKind()); assertEquals(1, calls.get());
		assertThrows(HttpExchangeException.class, () -> exchange.execute(get, Deadline.fromNow(Duration.ZERO)));
		assertEquals(HttpExchangeException.Kind.URI_REJECTED, assertThrows(HttpExchangeException.class, () -> exchange.execute(HttpExchangeRequest.fromDefaults(URI.create("https://10.0.0.1/keys"), ResponseProfile.JWKS), Deadline.fromNow(WAIT))).getKind());
		// It can carry no credential, so it refuses a request that has one.
		HttpExchangeRequest post = new HttpExchangeRequest(uri, ResponseProfile.JWKS, "a=b", java.util.Map.of(), 1, 1, WAIT), header = new HttpExchangeRequest(uri, ResponseProfile.JWKS, null, java.util.Map.of("Authorization", "x"), 1, 1, WAIT);
		for (HttpExchangeRequest other : List.of(post, header)) assertThrows(IllegalArgumentException.class, () -> exchange.execute(other, Deadline.fromNow(WAIT)));
		assertEquals(1, calls.get());
		assertTrue(exchange.toString().contains("httpClient=none"));
	}
}
