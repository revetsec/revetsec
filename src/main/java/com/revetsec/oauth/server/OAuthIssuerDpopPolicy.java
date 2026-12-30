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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import com.revetsec.internal.Limits;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.oauth.DpopReplayCache;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Enables ES256 client proofs for this issuer. All serving nodes must share a replay domain,
 * compatible proof windows and clock bounds. Retain marks across restarts for the full requested lifetime.
 * @since 1.3.0
 */
@Immutable
public final class OAuthIssuerDpopPolicy {
	final @NonNull DpopReplayCache cache;
	final @NonNull Duration window;
	final int maximum;
	final @NonNull Map<@NonNull String, @NonNull URI> origins;

	private OAuthIssuerDpopPolicy(@NonNull Builder builder) {
		this.cache = builder.cache;
		this.window = builder.window;
		this.maximum = builder.maximum;
		this.origins = builder.origins;
	}

	void check(@NonNull URI token, boolean loopback, @NonNull Set<@NonNull String> users, @NonNull Set<@NonNull String> machines) {
		OidcTransactionAccess.get().proofOrigin(token, loopback);
		this.origins.forEach((resource, origin) -> {
			if (!users.contains(resource) && !machines.contains(resource)) throw OAuthServerConfiguration.invalid();
			OidcTransactionAccess.get().proofOrigin(origin, loopback);
		});
	}

	/** Starts a policy with an explicit atomic replay cache.
	 * @param cache shared replay cache
	 * @return a new builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder withReplayCache(@NonNull DpopReplayCache cache) {
		return new Builder(requireNonNull(cache));
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "OAuthIssuerDpopPolicy{<redacted>}"; }

	/** Mutable settings for proof verification.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @NonNull DpopReplayCache cache;
		private @NonNull Duration window = Limits.DPOP_PROOF_WINDOW.getDefaultDuration();
		private int maximum = Limits.DPOP_PROOF_SIZE.getDefaultIntValue();
		private @NonNull Map<@NonNull String, @NonNull URI> origins = Map.of();

		private Builder(@NonNull DpopReplayCache cache) { this.cache = cache; }

		/** Sets the inclusive past and future proof allowance.
		 * @param value time window or null for 60 seconds
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder proofWindow(@Nullable Duration value) {
			this.window = value == null ? Limits.DPOP_PROOF_WINDOW.getDefaultDuration() : Limits.DPOP_PROOF_WINDOW.require(value);
			return this;
		}

		/** Bounds compact proofs before parsing.
		 * @param value character limit or null for 8192
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder maximumProofLength(@Nullable Integer value) {
			this.maximum = value == null ? Limits.DPOP_PROOF_SIZE.getDefaultIntValue() : Limits.DPOP_PROOF_SIZE.require(value);
			return this;
		}

		/** Replaces the trusted public origins for online proof checks. Pass the full raw path on each call.
		 * @param value exact resource identifiers and origins, or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder publicOriginsByResource(@Nullable Map<@NonNull String, @NonNull URI> value) {
			Map<String, URI> copy = value == null ? Map.of() : Map.copyOf(value);
			for (URI origin : copy.values()) {
				if (origin.getRawPath() == null || !(origin.getRawPath().isEmpty() || origin.getRawPath().equals("/")))
					throw new IllegalArgumentException("Expected a public origin without a path prefix.");
				OidcTransactionAccess.get().proofOrigin(origin, true);
			}
			this.origins = copy;
			return this;
		}

		/** Snapshots these settings.
		 * @return a policy
		 * @since 1.3.0
		 */
		public @NonNull OAuthIssuerDpopPolicy build() { return new OAuthIssuerDpopPolicy(this); }

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "OAuthIssuerDpopPolicy.Builder{<redacted>}"; }
	}
}
