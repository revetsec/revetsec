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
import com.revetsec.internal.http.UriChecks;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class ResourceCacheStalenessTests extends WellKnownAddressChecks {
	private final AtomicBoolean conversionFails = new AtomicBoolean();

	@Test void anUnexpectedFailureWhileReadingADocumentEndsTheLastOne() {
		try (Fixture f = new Fixture()) {
			f.expired();
			this.conversionFails.set(true);
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, f.failure().getReason());
			f.answer(503);
			f.pass(COOLDOWN);
			assertEquals(503, assertInstanceOf(OAuthErrorResponseException.class, f.failure()).getStatus());
			assertTrue(f.staleAnswers().isEmpty());
		}
	}

	@Override protected @NonNull Cache create(@NonNull URI issuer, @NonNull Settings settings) {
		ResourceServerMetadataCache<ResourceServerMetadata> cache = new ResourceServerMetadataCache<>(issuer,
				ResourceServerMetadata.Role.INTROSPECTION,
				HttpExchange.fromHttpClient(TestTls.httpClient(), OutboundUriPolicy.defaultInstance(), false),
				OutboundUriPolicy.defaultInstance(), false, settings.requestTimeout(), settings.clock(), settings.observer(),
				Duration.ofSeconds(30), Duration.ofSeconds(30), LIFETIME, COOLDOWN, settings.maximumStaleness(), metadata -> {
					if (this.conversionFails.get()) throw new IllegalStateException("TEST-ONLY-unexpected");
					if (!UriChecks.isPermitted(metadata.endpoint(), OutboundUriPolicy.defaultInstance(), false))
						throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
					return metadata;
				}, settings.nanoTime());
		return new Cache() {
			@Override public @NonNull Object get(@NonNull Deadline deadline) { return cache.get(deadline); }
			@Override public @NonNull Object warmUp(@NonNull Deadline deadline) { return cache.warmUp(deadline); }
		};
	}
}
