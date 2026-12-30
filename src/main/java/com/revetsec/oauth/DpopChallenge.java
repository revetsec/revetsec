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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * A bounded WWW-Authenticate DPoP value (RFC 9449 section 7.1), which always lists the proof algorithms in algs.
 * Supply only trusted application configuration, never reflected token/provider error text. Answer with the status
 * of the {@link DpopError}, or 401 without an error when the request carried no DPoP credential.
 * <p>
 * An API that accepts both schemes adds two separate WWW-Authenticate fields, one with a {@link BearerChallenge}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class DpopChallenge {
	private final @NonNull String headerValue;
	private DpopChallenge(@NonNull String headerValue) { this.headerValue = headerValue; }
	/**
	 * Starts a challenge with the accepted proof algorithms and an 8 KiB rendered field limit.
	 * @param algorithms the accepted algorithms, normally {@link DpopAccessTokenValidator#getAllowedAlgorithms()}
	 * @return the builder
	 * @throws NullPointerException if the set or an element is null
	 * @throws IllegalArgumentException if the set is empty or holds an HMAC algorithm
	 * @since 1.2.0
	 */
	public static @NonNull Builder withAlgorithms(@NonNull Set<@NonNull JwsAlgorithm> algorithms) { return new Builder(algorithms); }
	/**
	 * Returns the complete ASCII field value, suitable for WWW-Authenticate.
	 * @return the header value
	 * @since 1.2.0
	 */
	public @NonNull String getHeaderValue() { return this.headerValue; }
	/**
	 * Redacts challenge configuration from diagnostic text.
	 * @return the redacted description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() { return "DpopChallenge{parameters=<redacted>}"; }

	/**
	 * Mutable challenge configuration. Null property values restore omission or the documented default.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull String algorithms;
		private final @NonNull ChallengeParameters parameters = new ChallengeParameters();
		private Builder(@NonNull Set<@NonNull JwsAlgorithm> algorithms) {
			this.algorithms = DpopProof.requireAlgorithms(algorithms).stream().map(JwsAlgorithm::getWireValue)
					.collect(Collectors.joining(" "));
		}
		/**
		 * Sets a quoted ASCII realm. Quote/backslash are escaped; controls and non-ASCII are rejected.
		 * @param value the realm, or null to omit
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder realm(@Nullable String value) { this.parameters.realm(value); return this; }
		/**
		 * Sets the protocol error. Omit for a request that carried no DPoP credential.
		 * @param value the error, or null to omit
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder error(@Nullable DpopError value) {
			this.parameters.error(value == null ? null : value.getWireValue()); return this;
		}
		/** Adds RFC 9470 requirements and implies insufficient user authentication at build time.
		 * An explicit conflicting error is refused in either setter order.
		 * @param value requirements or null to clear only the implied error and hints
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder stepUpRequirements(@Nullable StepUpRequirements value) {
			this.parameters.requirements(value);
			return this;
		}

		/**
		 * Sets trusted ASCII prose satisfying RFC 6750's error_description grammar; quotes/backslashes are invalid.
		 * @param value the description, or null to omit
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder errorDescription(@Nullable String value) { this.parameters.errorDescription(value); return this; }
		/**
		 * Replaces required scopes, preserving first-occurrence order and removing duplicates.
		 * @param value the scope tokens, or null/empty to omit
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder scopes(@Nullable List<@NonNull String> value) { this.parameters.scopes(value); return this; }
		/**
		 * Sets the trusted resource metadata location. HTTPS is required except explicit loopback HTTP.
		 * @param value the metadata URI, or null to omit
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder resourceMetadata(@Nullable URI value) { this.parameters.resourceMetadata(value); return this; }
		/**
		 * Sets the rendered ASCII field byte limit, including quote/backslash expansion.
		 * @param value the limit from 1 KiB through 64 KiB, or null to restore 8 KiB
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder maximumHeaderLength(@Nullable Integer value) { this.parameters.maximumHeaderLength(value); return this; }
		/**
		 * Permits plain HTTP only to an existing recognized loopback literal or exactly localhost, for local tests.
		 * @param value whether to allow local HTTP, or null to restore false
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder allowInsecureLoopback(@Nullable Boolean value) { this.parameters.allowInsecureLoopback(value); return this; }
		/**
		 * Builds the field without I/O.
		 * @return the immutable challenge
		 * @throws IllegalArgumentException if the supplied configuration is incompatible, unsafe or oversized
		 * @since 1.2.0
		 */
		public @NonNull DpopChallenge build() { return new DpopChallenge(this.parameters.render("DPoP", this.algorithms)); }
	}
}
