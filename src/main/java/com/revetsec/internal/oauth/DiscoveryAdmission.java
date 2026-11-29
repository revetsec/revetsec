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

import com.revetsec.internal.http.Deadline;
import com.revetsec.oauth.OAuthException;
import org.jspecify.annotations.NonNull;

import java.time.Clock;
import java.time.Instant;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/** Orders discovery clock observations without holding cache state while an application clock runs. */
public final class DiscoveryAdmission implements AutoCloseable {
	private final @NonNull ReentrantLock state;
	private final @NonNull Instant now;

	private DiscoveryAdmission(@NonNull ReentrantLock state, @NonNull Instant now) {
		this.state = state;
		this.now = now;
	}

	/** Returns with the state lock held, so no newer observation can be applied before this one. */
	public static @NonNull DiscoveryAdmission enter(@NonNull ReentrantLock observations, @NonNull ReentrantLock state,
			@NonNull Clock clock, @NonNull Deadline deadline) {
		acquire(observations, deadline);
		try {
			requireActive(deadline);
			Instant now = OAuthClock.read(clock);
			DiscoveryAdmission admission = new DiscoveryAdmission(state, now);
			acquire(state, deadline);
			return admission;
		} finally {
			observations.unlock();
		}
	}

	private static void acquire(@NonNull ReentrantLock lock, @NonNull Deadline deadline) {
		try {
			if (!lock.tryLock(requireActive(deadline), TimeUnit.NANOSECONDS))
				throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.NETWORK_FAILURE);
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.INTERRUPTED);
		}
	}

	private static long requireActive(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted())
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.INTERRUPTED);
		long remaining = deadline.remainingNanos();
		if (remaining <= 0)
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.NETWORK_FAILURE);
		return remaining;
	}

	/** Returns the serialized wall-clock reading for this lookup. */
	public @NonNull Instant now() { return this.now; }
	@Override public void close() { this.state.unlock(); }
}
