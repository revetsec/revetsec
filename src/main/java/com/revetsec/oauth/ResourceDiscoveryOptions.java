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
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.NotThreadSafe;

/**
 * Local policy for parsing resource metadata and challenge URIs. No network requests are made.
 * @since 1.3.0
 */
@Immutable
public final class ResourceDiscoveryOptions {
	private final boolean loopback;
	private ResourceDiscoveryOptions(boolean loopback) { this.loopback = loopback; }

	/** Starts with HTTPS required.
	 * @return a fresh builder
	 * @since 1.3.0
	 */
	public static @NonNull Builder builder() { return new Builder(); }

	/** Uses the default HTTPS policy.
	 * @return fresh defaults
	 * @since 1.3.0
	 */
	public static @NonNull ResourceDiscoveryOptions fromDefaults() { return builder().build(); }

	/** Indicates whether HTTP is accepted on loopback.
	 * @return the configured permission
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Boolean isInsecureLoopbackAllowed() { return this.loopback; }

	/** Mutable configuration for one application policy.
	 * @since 1.3.0
	 */
	@CheckReturnValue @NotThreadSafe public static final class Builder {
		private boolean loopback;
		private Builder() {}

		/** Enables HTTP on loopback only for local testing. Null restores HTTPS.
		 * @param value whether to allow loopback HTTP
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder allowInsecureLoopback(@Nullable Boolean value) {
			this.loopback = Boolean.TRUE.equals(value);
			return this;
		}

		/** Captures this policy.
		 * @return immutable options
		 * @since 1.3.0
		 */
		public @NonNull ResourceDiscoveryOptions build() { return new ResourceDiscoveryOptions(this.loopback); }
	}
}
