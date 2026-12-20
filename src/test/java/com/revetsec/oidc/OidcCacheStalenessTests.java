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

package com.revetsec.oidc;

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.http.UriChecks;
import com.revetsec.testing.DiscoveryCacheStalenessChecks;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.time.Duration;

final class OidcCacheStalenessTests extends DiscoveryCacheStalenessChecks {
	@Override protected @NonNull Cache create(@NonNull URI issuer, @NonNull Settings settings) {
		OidcProviderCache<OidcProviderMetadata> cache = new OidcProviderCache<>(issuer,
				HttpExchange.fromHttpClient(TestTls.httpClient(), OutboundUriPolicy.defaultInstance(), false),
				OutboundUriPolicy.defaultInstance(), false, settings.requestTimeout(), settings.clock(), settings.observer(),
				Duration.ofSeconds(30), Duration.ofSeconds(30), LIFETIME, COOLDOWN, settings.maximumStaleness(), metadata -> {
					if (!UriChecks.isPermitted(metadata.getJwksUri(), OutboundUriPolicy.defaultInstance(), false))
						throw new IllegalArgumentException("TEST-ONLY-refused");
					return metadata;
				}, settings.nanoTime());
		return new Cache() {
			@Override public @NonNull Object get(@NonNull Deadline deadline) { return cache.get(deadline); }
			@Override public @NonNull Object warmUp(@NonNull Deadline deadline) { return cache.warmUp(deadline); }
		};
	}

	@Override protected @NonNull String metadataPath() { return "/tenant/.well-known/openid-configuration"; }
}
