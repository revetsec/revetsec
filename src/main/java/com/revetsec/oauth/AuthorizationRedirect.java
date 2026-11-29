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
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.net.URI;
import java.time.Duration;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * A browser redirect and its pending authorization. The authorization URI contains transient state and must not be
 * logged. Store or seal the pending object before sending the redirect. Applications set and clear cookies.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class AuthorizationRedirect {
	private final @NonNull URI authorizationUri;
	private final @NonNull PendingAuthorization pendingAuthorization;
	private final @Nullable PushedAuthorizationResponse pushed;

	AuthorizationRedirect(@NonNull URI authorizationUri, @NonNull PendingAuthorization pendingAuthorization,
			@Nullable PushedAuthorizationResponse pushed) {
		this.authorizationUri = requireNonNull(authorizationUri);
		this.pendingAuthorization = requireNonNull(pendingAuthorization);
		this.pushed = pushed;
	}

	/**
	 * Returns the browser redirect URI. A direct authorization request carries state and the PKCE challenge
	 * in the query. For PAR, those parameters were sent to the provider and the redirect carries the
	 * client ID and opaque request URI.
	 *
	 * @return the URI
	 * @since 1.0.0
	 */
	public @NonNull URI getAuthorizationUri() { return this.authorizationUri; }

	/**
	 * Returns the time remaining to redeem the provider's pushed request URI. Each call measures elapsed
	 * time since the request was submitted. Check after saving pending state and before sending the browser
	 * redirect. Start a new authorization if the duration is zero. Once the provider has redeemed the URI,
	 * the pending authorization's own expiry governs callback completion.
	 *
	 * @return the remaining duration, zero when expired, or empty for a direct authorization request
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull Duration> getRemainingPushedRequestUriLifetime() {
		return this.pushed == null ? Optional.empty() : Optional.of(this.pushed.remainingLifetime());
	}

	/**
	 * Returns the pending authorization to seal or store.
	 *
	 * @return pending authorization
	 * @since 1.0.0
	 */
	public @NonNull PendingAuthorization getPendingAuthorization() { return this.pendingAuthorization; }

	/**
	 * Returns an optional per-flow cookie name. The suffix selects a cookie, not authenticates it.
	 *
	 * @return cookie name
	 * @since 1.0.0
	 */
	public @NonNull String getPerFlowCookieName() {
		return OAuthCookieNames.fromState(this.pendingAuthorization.state());
	}

	/**
	 * Redacts the authorization URI and pending secrets.
	 *
	 * @return a redacted description
	 * @since 1.0.0
	 */
	@Override
	public @NonNull String toString() { return "AuthorizationRedirect{uri=<redacted>}"; }
}
