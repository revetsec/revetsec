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

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

final class AuthorizationCacheStalenessTests extends WellKnownAddressChecks {
	private static final String ISSUER_PARAMETER = "\"authorization_response_iss_parameter_supported\":true";
	private static final String PUSHED_REQUESTS = "\"require_pushed_authorization_requests\":true,"
			+ "\"pushed_authorization_request_endpoint\":\"https://issuer.example/par\"";
	/** The longest configurable staleness, for which an accepted document's protections last after it expires. */
	private static final Duration PROTECTED = Duration.ofHours(24);

	@Override protected @NonNull Cache create(@NonNull URI issuer, @NonNull Settings settings) {
		AuthorizationServerCache cache = new AuthorizationServerCache(issuer,
				HttpExchange.fromHttpClient(TestTls.httpClient(), OutboundUriPolicy.defaultInstance(), false),
				OutboundUriPolicy.defaultInstance(), false, settings.requestTimeout(), settings.clock(), settings.observer(),
				Duration.ofSeconds(30), Duration.ofSeconds(30), LIFETIME, COOLDOWN, settings.maximumStaleness(), settings.nanoTime());
		return new Cache() {
			@Override public @NonNull Object get(@NonNull Deadline deadline) { return cache.get(deadline); }
			@Override public @NonNull Object warmUp(@NonNull Deadline deadline) { return cache.warmUp(deadline); }
		};
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> aLaterAddressCannotDropAProtectionTheClientWasEnforcing() {
		record Case(@NonNull String name, @NonNull String before, @NonNull String after, int refusal, @NonNull Duration staleness) { }
		return List.of(
				new Case("callback issuer", ISSUER_PARAMETER, PUSHED_REQUESTS, 403, STALENESS),
				new Case("callback issuer after 404", ISSUER_PARAMETER, PUSHED_REQUESTS, 404, STALENESS),
				new Case("pushed requests", PUSHED_REQUESTS, ISSUER_PARAMETER, 403, STALENESS),
				new Case("one of two", ISSUER_PARAMETER + "," + PUSHED_REQUESTS, ISSUER_PARAMETER, 404, STALENESS),
				new Case("with zero staleness", ISSUER_PARAMETER, PUSHED_REQUESTS, 404, Duration.ZERO))
				.stream().map(test -> DynamicTest.dynamicTest(test.name(), () -> {
					try (Fixture f = new Fixture(Duration.ofSeconds(10), test.staleness())) {
						f.server.script(OAUTH, with(f, test.before()));
						f.cache.get(deadline());
						f.server.script(OPENID_INSERTED, with(f, test.after()));
						f.server.script(OPENID_APPENDED, with(f, test.after()));
						f.answer(test.refusal());
						// Refused on the first refetch, on a later one, and until the protections run out.
						for (Duration wait : List.of(LIFETIME, Duration.ofHours(1), PROTECTED.minusHours(1).minusNanos(1))) {
							f.pass(wait);
							assertEquals(test.refusal(), assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
						}
						f.pass(Duration.ofMinutes(10));
						assertInstanceOf(AuthorizationServerMetadata.class, f.cache.get(deadline()));
					}
				})).toList();
	}

	@Test void aLaterAddressWithTheSameProtectionsIsAccepted() {
		try (Fixture f = new Fixture()) {
			f.server.script(OAUTH, with(f, ISSUER_PARAMETER));
			f.cache.get(deadline());
			f.pass(LIFETIME);
			f.answer(404);
			// The inserted OpenID document dropped a protection; the appended one kept it.
			f.server.script(OPENID_INSERTED, f.documentScript());
			f.server.script(OPENID_APPENDED, with(f, ISSUER_PARAMETER + "," + PUSHED_REQUESTS));
			AuthorizationServerMetadata metadata = (AuthorizationServerMetadata) f.cache.get(deadline());
			assertEquals(true, metadata.isAuthorizationResponseIssuerSupported());
			assertEquals(true, metadata.isPushedAuthorizationRequestsRequired());
			assertEquals(List.of(2, 1, 1), hits(f));
		}
	}

	@Test void anAddressMayChangeItsOwnDocumentAndAnEarlierOneMayReturn() {
		try (Fixture f = new Fixture()) {
			f.answer(404);
			f.server.script(OPENID_INSERTED, with(f, ISSUER_PARAMETER));
			f.cache.get(deadline());
			f.pass(LIFETIME);
			f.server.script(OPENID_INSERTED, f.documentScript());
			assertEquals(false, ((AuthorizationServerMetadata) f.cache.get(deadline())).isAuthorizationResponseIssuerSupported());
			f.pass(LIFETIME);
			f.server.script(OPENID_INSERTED, with(f, ISSUER_PARAMETER));
			f.cache.get(deadline());
			f.pass(LIFETIME);
			f.server.script(OAUTH, f.documentScript());
			AuthorizationServerMetadata preferred = (AuthorizationServerMetadata) f.cache.get(deadline());
			assertEquals(false, preferred.isAuthorizationResponseIssuerSupported());
			assertSame(preferred, f.cache.get(deadline()));
			assertEquals(List.of(4, 3, 0), hits(f));
		}
	}

	@Test void anOutageNeverSwitchesToAWeakerDocument() {
		try (Fixture f = new Fixture()) {
			f.server.script(OAUTH, with(f, ISSUER_PARAMETER));
			Object document = f.cache.get(deadline());
			f.server.script(OPENID_INSERTED, f.documentScript());
			f.pass(LIFETIME);
			f.answer(503);
			assertSame(document, f.cache.get(deadline()));
			assertEquals(List.of(2, 0, 0), hits(f));
		}
	}

	private static @NonNull Script with(@NonNull Fixture f, @NonNull String members) {
		Response response = documentResponse("{" + members + "," + document(f.server, f.issuer().toString()).substring(1));
		return Script.fromResponse(response);
	}
}
