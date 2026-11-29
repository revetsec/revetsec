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

package com.revetsec.internal.oauth;

import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.oauth.OAuthException;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;

/** Failure backoff shared by OAuth and OIDC metadata discovery. */
@ThreadSafe
public final class DiscoveryBackoff {
	private static final Duration MAXIMUM = Duration.ofMinutes(10);

	private DiscoveryBackoff() { }

	/** Returns the shared delay after a failure. The caches supply a bounded cooldown and failure count (1–5). */
	public static long delayNanos(@NonNull Duration cooldown, int consecutiveFailures, @NonNull OAuthException failure) {
		long cooldownNanos = cooldown.toNanos();
		long multiplier = Math.min(1L << (consecutiveFailures - 1), 10L);
		long local = Math.min(cooldownNanos * multiplier, MAXIMUM.toNanos());
		if (failure instanceof OAuthErrorResponseException response) {
			Duration requested = response.getRetryAfter().orElse(Duration.ZERO);
			if (requested.compareTo(MAXIMUM) >= 0) return MAXIMUM.toNanos();
			return Math.max(local, requested.toNanos());
		}
		return local;
	}
}
