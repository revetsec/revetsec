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

import com.revetsec.oauth.OAuthEndpointError;

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;

/**
 * The result of starting an OpenID Connect device authentication. Future releases may add variants.
 * @since 1.1.0
 */
@ThreadSafe
public abstract sealed class OidcDeviceAuthenticationStartResult {
	private OidcDeviceAuthenticationStartResult() { }

	/** The server supplied instructions for the user and a pollable authorization.
	 * @since 1.1.0
	 */
	@ThreadSafe
	public static final class Started extends OidcDeviceAuthenticationStartResult {
		private final @NonNull OidcDeviceAuthentication authorization;
		Started(@NonNull OidcDeviceAuthentication authorization) { this.authorization = authorization; }
		/** Returns the device authorization for this user interaction.
		 * @return the authorization
		 * @since 1.1.0
		 */
		public @NonNull OidcDeviceAuthentication getDeviceAuthentication() { return this.authorization; }
	}

	/** The device grant expired or its first permitted poll would reach or exceed its expiry. Start a fresh grant.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Expired extends OidcDeviceAuthenticationStartResult {
		static final @NonNull Expired INSTANCE = new Expired();
		private Expired() { }
	}

	/** The endpoint rejected the initial request.
	 * @since 1.1.0
	 */
	@Immutable
	public static final class Rejected extends OidcDeviceAuthenticationStartResult {
		private final @NonNull OAuthEndpointError error;
		Rejected(@NonNull OAuthEndpointError error) {
			this.error = error;
		}
		/** Returns the fixed error category.
		 * @return endpoint error
		 * @since 1.1.0
		 */
		public @NonNull OAuthEndpointError getError() { return this.error; }
	}

	/** Returns a redacted description.
	 * @return outcome kind
	 * @since 1.1.0
	 */
	@Override public final @NonNull String toString() {
		return "OidcDeviceAuthenticationStartResult{outcome=" + getClass().getSimpleName() + "}";
	}
}
