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
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.internal.jose.JwtProcessor;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

final class DpopWriterTests {
	private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(1800000000), ZoneOffset.UTC);
	private static final JoseHeaderPolicy POLICY = JoseHeaderPolicy.fromSettings(8192, Set.of(JwsAlgorithm.ES256), Set.of("dpop+jwt"), true);
	private final SecureRandom random = new SecureRandom();
	private final DpopKey key = DpopKey.generate(this.random);

	private @NonNull String tokenProof(@NonNull String path) {
		return DpopProofWriter.write(this.key, "POST", URI.create("https://idp.example/" + path), false, "challenge",
				null, null, CLOCK, this.random, Deadline.fromNow(Duration.ofSeconds(3)));
	}

	@Test void proofWriterBoundsNonceMethodTargetCredentialAndTime() {
		var uri = URI.create("https://idp.example/");
		var deadline = Deadline.fromNow(Duration.ofSeconds(5));
		assertTrue(DpopProofWriter.validNonce("!#[a]~"));
		for (String nonce : List.of("", " ", "\\", "\"", "\u007f", "x".repeat(1025))) {
			assertFalse(DpopProofWriter.validNonce(nonce));
			assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.write(this.key, "GET", uri, false,
					nonce, null, null, CLOCK, this.random, deadline));
		}
		for (String method : List.of("", "A B", "GET,", "Ä", "x".repeat(100_000)))
			assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.write(this.key, method, uri, false,
					null, null, null, CLOCK, this.random, deadline));
		assertNotNull(DpopProofWriter.write(this.key, "Aa0~!", uri, false, null, null, null, CLOCK, this.random, deadline));
		for (String value : List.of("", "a,b", "x".repeat(262_145)))
			assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.requireCredential(value));
		for (String target : List.of("//example.com:", "https://example.com:" , "https://example.com/" + "a".repeat(100_000),
				"https://" + "host.".repeat(250) + "com/"))
			assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.target(URI.create(target), false));
		assertThrows(OAuthValidationException.class, () -> DpopProofWriter.write(this.key, "GET", uri, false,
				null, "credential", CLOCK.instant(), CLOCK, this.random, deadline));
		assertThrows(OAuthTransportException.class, () -> DpopProofWriter.write(this.key, "GET", uri, false,
				null, "credential", null, CLOCK, this.random, Deadline.fromNow(Duration.ZERO)));
	}

	@Test void tokenAndParNoncesFollowTheSelectedOrigins() {
		var cache = new DpopNonces(2);
		var token = URI.create("https://tokens.example/path");
		var par = URI.create("https://push.example:8443/par");
		String first = DpopProofWriter.origin(token);
		String second = DpopProofWriter.origin(par);
		cache.select(token, par);
		assertEquals("n1", cache.accept(first, java.util.Map.of("DPoP-Nonce", List.of("n1"))));
		assertEquals("n2", cache.accept(second, java.util.Map.of("DPoP-Nonce", List.of("n2"))));
		cache.select(token, par);
		assertEquals("n1", cache.lookup(first));
		assertEquals("n2", cache.lookup(second));
		cache.select(token, null);
		assertNull(cache.lookup(second));
		assertEquals("late", cache.accept(second, java.util.Map.of("DPoP-Nonce", List.of("late"))));
		assertNull(cache.lookup(second));
		cache.clear();
		assertNull(cache.lookup(first));
	}

	@Test void proofAndResponseBoundsPreserveLegitimateInputs() {
		URI target = URI.create("https://example.org/api");
		var token = AccessToken.fromValue("t", this.key);
		var signer = new DpopRequestSigner(CLOCK, false, false);
		assertTrue(DpopProofWriter.validNonce("a".repeat(1024)));
		DpopProofWriter.requireCredential("a".repeat(65536));
		assertNotNull(DpopProofWriter.write(this.key, "AZaz09!", target, false, null, "a", null, CLOCK, this.random,
				Deadline.fromNow(Duration.ofSeconds(2))));
		assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.write(this.key, "GET", target, false,
				null, "not safe", null, CLOCK, this.random, Deadline.fromNow(Duration.ofSeconds(2))));
		var uri = DpopTargetUri.fromPublicBaseUri(URI.create("https://example.org"), false);
		assertTrue(uri.matches("/AZaz09-._~", "https://example.org/%41%5A%61%7A%30%39%2D%2E%5F%7E"));
		for (int status : List.of(100, 599))
			assertInstanceOf(DpopResponseResult.NoRetry.class, signer.sign(token, "GET", target).processResponseResult(status, java.util.Map.of()));
		for (int status : List.of(99, 600))
			assertInstanceOf(DpopResponseResult.Rejected.class, signer.sign(token, "GET", target).processResponseResult(status, java.util.Map.of()));
		assertInstanceOf(DpopResponseResult.NoRetry.class, signer.sign(token, "GET", target).processResponseResult(401,
				java.util.Map.of("WWW-Authenticate", java.util.Collections.nCopies(32, "Bearer"))));
		var conflict = java.util.Map.of("DPoP-Nonce", List.of("n"), "WWW-Authenticate",
				List.of("DPoP error=use_dpop_nonce", "Bearer error=invalid_token"));
		assertInstanceOf(DpopResponseResult.Rejected.class, signer.sign(token, "GET", target).processResponseResult(401, conflict));
	}

	@Test void providerProofHasNoAccessTokenHash() throws Exception {
		String first = tokenProof("token");
		assertNotEquals(first, tokenProof("token"));
		for (String name : List.of("token", "par")) {
			String compact = tokenProof(name);
			var checked = JwtProcessor.verifyWithEmbeddedKey(compact, POLICY);
			assertEquals(this.key.getThumbprint(), checked.findKey().orElseThrow().thumbprintSha256());
			String payload = new String(checked.getPayload(), StandardCharsets.UTF_8);
			assertFalse(payload.contains("\"ath\""));
			assertTrue(payload.contains("\"nonce\":\"challenge\""));
			assertTrue(payload.contains("\"htu\":\"https://idp.example/" + name + "\""));
		}
	}

	@Test void resourceProofVerifiesWithExactMethodAndCredential() {
		URI uri = URI.create("https://EXAMPLE.org:443/raw%2FPath?secret=ignored#ignored");
		String compact = DpopProofWriter.write(this.key, "gEt", uri, false, null, "a-b==", null, CLOCK, this.random,
				Deadline.fromNow(Duration.ofSeconds(3)));
		var proof = DpopProof.fromCompact(compact, POLICY);
		assertEquals(this.key.getThumbprint(), proof.keyThumbprint());
		assertEquals("gEt", proof.method());
		assertEquals(CLOCK.instant(), proof.issuedAt());
		assertEquals("https://EXAMPLE.org:443/raw%2FPath", proof.uri());
		assertTrue(DpopTargetUri.fromPublicBaseUri(URI.create("https://example.org"), false).matches("/raw%2fPath", proof.uri()));
		var token = assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer a-b==")));
		assertTrue(proof.isForToken(token.getToken()));
		assertEquals("https://example.org/", DpopProofWriter.target(URI.create("https://example.org?x"), false));
		for (String invalid : List.of("http://localhost", "https://user@example.org", "https://example.org/../x", "/x",
				"https://example.org/%2e/x", "https://example.org:0/"))
			assertThrows(IllegalArgumentException.class, () -> DpopProofWriter.target(URI.create(invalid), false));
	}

	@Test void proofProcessingIsSingleUseAndCachesOnlyForThisOriginAndKey() throws Exception {
		URI uri = URI.create("https://example.org/path");
		var signer = new DpopRequestSigner(CLOCK, false, false);
		var token = AccessToken.fromValue("TEST-ONLY-value", this.key);
		var signed = signer.sign(token, "GET", uri);
		var headers = java.util.Map.of("DPoP-Nonce", List.of("nonce"), "WWW-Authenticate", List.of("DPoP error=\"use_dpop_nonce\""));
		var pool = java.util.concurrent.Executors.newFixedThreadPool(4);
		try {
			java.util.concurrent.Callable<DpopResponseResult> call = () -> signed.processResponseResult(401, headers);
			int prepared = 0;
			for (var future : pool.invokeAll(java.util.Collections.nCopies(12, call))) {
				if (future.get() instanceof DpopResponseResult.RetryPrepared) prepared++;
				else assertEquals(DpopResponseResult.Reason.ALREADY_PROCESSED,
						assertInstanceOf(DpopResponseResult.Rejected.class, future.get()).getReason());
			}
			assertEquals(1, prepared);
		} finally { pool.shutdownNow(); }
		var cached = signer.sign(token, "GET", URI.create("https://EXAMPLE.org:443/other"));
		assertInstanceOf(DpopResponseResult.NoRetry.class, cached.processResponseResult(401, headers));
		var another = signer.sign(token, "GET", URI.create("https://example.org:444/other"));
		assertInstanceOf(DpopResponseResult.RetryPrepared.class, another.processResponseResult(401, headers));
		var otherKey = signer.sign(AccessToken.fromValue("TEST-ONLY-value", DpopKey.generate(this.random)), "GET", uri);
		assertInstanceOf(DpopResponseResult.RetryPrepared.class, otherKey.processResponseResult(401, headers));
		for (var invalid : List.of(java.util.Map.of("DPoP-Nonce", List.of("new"), "dpop-nonce", List.of("other")),
				java.util.Map.of("DPoP-Nonce", List.of("new"), "WWW-Authenticate", List.of("DPoP error=use_dpop_nonce, DPoP error=other")),
				java.util.Map.of("WWW-Authenticate", List.of("DPoP error=use_dpop_nonce")))) {
			assertInstanceOf(DpopResponseResult.Rejected.class, signer.sign(token, "GET", uri).processResponseResult(401, invalid));
		}
		for (String bad : List.of("TEST-only a", "a=b", "x".repeat(65537)))
			assertThrows(IllegalArgumentException.class, () -> signer.sign(AccessToken.fromValue(bad, this.key), "GET", uri));
		var timed = com.revetsec.testing.TestClock.fromInstant(CLOCK.instant());
		var expiring = new AccessToken("test", "DPoP", CLOCK.instant().plusSeconds(1), this.key);
		var request = new DpopRequestSigner(timed, false, false).sign(expiring, "GET", uri);
		timed.advance(Duration.ofSeconds(1));
		assertEquals(DpopResponseResult.Reason.TOKEN_EXPIRED,
				assertInstanceOf(DpopResponseResult.Rejected.class, request.processResponseResult(401, headers)).getReason());
	}

	@Test void onlyTheProofWriterMayUseTheInternalProofEntry() throws Exception {
		Path root = Path.of("src/main/java/com/revetsec");
		try (var files = Files.walk(root)) {
			var callers = new java.util.HashSet<String>();
			for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
				if (Files.readString(file).contains("signDpopProof")) callers.add(root.relativize(file).toString());
			}
			assertEquals(Set.of("jose/JwsSigner.java", "jose/JwtValidator.java", "internal/jose/JwtValidationAccess.java",
					"oauth/DpopProofWriter.java"), callers);
		}
	}

	@Test void statusLineAndStepUpDoNotSpendAnExtraNonceRetry() {
		var signer = DpopRequestSigner.fromDefaults();
		var token = AccessToken.fromValue("TEST-ONLY-value", this.key);
		var uri = URI.create("https://api.example/orders");
		var fields = new java.util.LinkedHashMap<String, List<String>>();
		fields.put(null, List.of("HTTP/1.1 401 Unauthorized"));
		var bearer = new AccessToken("TEST-ONLY-bearer", "Bearer", null, null);
		assertThrows(IllegalArgumentException.class, () -> signer.sign(bearer, "GET", uri));
		fields.put("www-authenticate", List.of("DPoP error="));
		assertEquals(DpopResponseResult.Reason.MALFORMED_RESPONSE, assertInstanceOf(DpopResponseResult.Rejected.class,
				signer.sign(token, "GET", uri).processResponseResult(401, fields)).getReason());
		fields.put("dpop-nonce", List.of("first"));
		fields.put("www-authenticate", List.of(",DPoP error=use_dpop_nonce,"));
		var signed = signer.sign(token, "GET", uri);
		var retry = assertInstanceOf(DpopResponseResult.RetryPrepared.class, signed.processResponseResult(401, fields)).getRequest();
		assertEquals(DpopResponseResult.Reason.ALREADY_PROCESSED,
				assertInstanceOf(DpopResponseResult.Rejected.class, signed.processResponseResult(401, fields)).getReason());
		fields.remove("dpop-nonce");
		assertEquals(DpopResponseResult.Reason.MALFORMED_RESPONSE,
				assertInstanceOf(DpopResponseResult.Rejected.class, retry.processResponseResult(401, fields)).getReason());
		fields.put("www-authenticate", List.of("DPoP error=insufficient_user_authentication, acr_values=\"urn:mfa\", max_age=0"));
		assertInstanceOf(DpopResponseResult.NoRetry.class, signer.sign(token, "GET", uri).processResponseResult(401, fields));
	}

	@Test void changingTheUserInfoEndpointDiscardsThePreviousNonceEvenWhenSwitchingBack() {
		var signer = new DpopRequestSigner(CLOCK, false, true);
		var token = AccessToken.fromValue("TEST-ONLY-value", this.key);
		var first = URI.create("https://issuer.example/userinfo");
		var next = first.resolve("/moved");
		var fields = java.util.Map.of("DPoP-Nonce", List.of("one"), "WWW-Authenticate", List.of("DPoP error=use_dpop_nonce"));
		var late = signer.sign(token, "GET", first);
		assertInstanceOf(DpopResponseResult.RetryPrepared.class, signer.sign(token, "GET", first).processResponseResult(401, fields));
		assertInstanceOf(DpopResponseResult.NoRetry.class, signer.sign(token, "GET", first).processResponseResult(401, fields));
		assertInstanceOf(DpopResponseResult.NoRetry.class, signer.sign(token, "GET", next).processResponseResult(200, java.util.Map.of()));
		assertInstanceOf(DpopResponseResult.NoRetry.class, late.processResponseResult(200, fields));
		assertInstanceOf(DpopResponseResult.RetryPrepared.class, signer.sign(token, "GET", first).processResponseResult(401, fields));
	}

	@Test void countAllChallengeFieldsBeforeReadingTheirValues() {
		var token = AccessToken.fromValue("TEST-ONLY-value", this.key);
		var fields = new java.util.LinkedHashMap<String, List<String>>();
		fields.put("WWW-Authenticate", java.util.Collections.nCopies(32, "Bearer"));
		fields.put("www-authenticate", new java.util.AbstractList<>() {
			@Override public @NonNull String get(int i) { throw new AssertionError("The field count alone exceeds the limit"); }
			@Override public int size() { return 1; }
		});
		var signer = new DpopRequestSigner(CLOCK, false, false);
		var signed = signer.sign(token, "GET", URI.create("https://api.example/data"));
		assertInstanceOf(DpopResponseResult.Rejected.class, signed.processResponseResult(401, fields));
		assertFalse(signer.loopback());
		assertTrue(new DpopRequestSigner(CLOCK, true, false).loopback());
		assertTrue(signer.toString().contains("<redacted>"));
		assertTrue(signed.toString().contains("<redacted>"));
	}
}
