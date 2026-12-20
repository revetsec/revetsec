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
package com.revetsec.internal.jwks;

import com.revetsec.internal.http.HttpExchange;
import com.revetsec.jose.RemoteJwksSource;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.lang.invoke.MethodHandles;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/** Internal access to {@link RemoteJwksSource} over a caller's own exchange. */
@ThreadSafe
public final class RemoteKeySourceAccess {
	private static final @NonNull AtomicReference<@Nullable Operations> REGISTERED = new AtomicReference<>();

	private RemoteKeySourceAccess() { }

	/** The general validator policy and the stricter policies of issuer-managed key sources. */
	public enum StaleKeys { DEFAULT, TEMPORARY_FAILURES_ONLY, NEVER }

	@ThreadSafe
	public interface Operations {
		/**
		 * A remote key source for a key-set address that the application did not choose. The caller has checked the address, and
		 * its exchange decides which network addresses may be reached. Lifetimes, cooldowns and backoff are the defaults of
		 * {@link RemoteJwksSource}.
		 */
		@NonNull RemoteJwksSource remoteSource(@NonNull URI uri, @NonNull HttpExchange exchange, @NonNull Clock clock,
				@NonNull Duration requestTimeout, int maximumResponseBytes, @NonNull StaleKeys staleKeys);
	}

	public static void install(@NonNull Operations operations) {
		if (requireNonNull(operations).getClass().getNestHost() != RemoteJwksSource.class)
			throw new IllegalArgumentException("Only RemoteJwksSource installs these operations.");
		if (!REGISTERED.compareAndSet(null, operations))
			throw new IllegalStateException("The remote key source operations are installed.");
	}

	public static @NonNull Operations get() {
		try { MethodHandles.lookup().ensureInitialized(RemoteJwksSource.class); }
		catch (IllegalAccessException impossible) { throw new IllegalStateException("RemoteJwksSource cannot be initialized."); }
		return requireNonNull(REGISTERED.get());
	}
}
