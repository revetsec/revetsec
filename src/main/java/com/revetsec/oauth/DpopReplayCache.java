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

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;

/**
 * Records used DPoP proofs, so that each one is accepted once (RFC 9449 section 11.1). Share one cache between every
 * node that serves the API: a cache that one node does not see cannot stop a proof replayed there. The nodes also need
 * the same {@link DpopAccessTokenValidator.Builder#proofWindow proof window}, which decides the retention.
 * <p>
 * The key is a SHA-256 hash of the proof key's thumbprint and the proof's jti, in URL-safe Base64. No token, URI or
 * identity is stored. The cache never validates a proof by itself.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public interface DpopReplayCache {
	/**
	 * Records a key if it is not already present, as one atomic operation. A shared implementation must make the key
	 * visible to all nodes before it returns {@link MarkResult#MARKED}, must keep it for at least the whole retention,
	 * and must never evict a live key to make room.
	 * <p>
	 * The retention is a length of time, not an instant: count it from the write on the backend's own clock, so that a
	 * difference between the clocks of a node and the backend cannot shorten it. Round it up, never down.
	 *
	 * @param key the Revetsec-generated replay key, 43 URL-safe characters
	 * @param retention how long to keep the key, always positive
	 * @param remaining positive time budget for this call
	 * @return an explicit outcome; only {@link MarkResult#MARKED} lets the request through
	 * @since 1.2.0
	 */
	@NonNull MarkResult markIfAbsent(@NonNull String key, @NonNull Duration retention, @NonNull Duration remaining);

	/**
	 * Outcomes of an atomic replay check. A retry after INDETERMINATE cannot be interpreted as fresh.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@Immutable
	enum MarkResult {
		/** This call recorded the key. */ MARKED,
		/** The key was already recorded and is still live. */ ALREADY_PRESENT,
		/** The cache has no room for another live key. */ CAPACITY_REFUSED,
		/** The cache could not attempt the write. */ UNAVAILABLE,
		/** The backend may or may not have completed the write. */ INDETERMINATE
	}
}
