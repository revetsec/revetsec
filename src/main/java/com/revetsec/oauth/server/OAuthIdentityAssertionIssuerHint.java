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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.util.Optional;
import static java.util.Objects.requireNonNull;

/**
 * What an identity assertion says about its issuer before anything has been verified. Use it to select a configured
 * connection, never to identify a user. Only Revetsec creates it.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class OAuthIdentityAssertionIssuerHint {
	private final @NonNull String issuer;
	private final @Nullable String tenant, audienceTenant;
	OAuthIdentityAssertionIssuerHint(@NonNull String issuer, @Nullable String tenant, @Nullable String audienceTenant) {
		this.issuer = requireNonNull(issuer); this.tenant = tenant; this.audienceTenant = audienceTenant;
	}
	/**
	 * Returns the unverified {@code iss} claim, the identity provider that the assertion claims to come from.
	 * @return the issuer exactly as sent
	 * @since 1.2.0
	 */
	public @NonNull String getIssuer() { return this.issuer; }
	/**
	 * Returns the unverified {@code tenant} claim, the customer inside an issuer that several customers share.
	 * @return the tenant exactly as sent, or empty
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getTenant() { return Optional.ofNullable(this.tenant); }
	/**
	 * Returns the unverified {@code aud_tenant} claim, the workspace or organization of your application that the assertion
	 * is meant for.
	 * @return the audience tenant exactly as sent, or empty
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getAudienceTenant() { return Optional.ofNullable(this.audienceTenant); }
	/**
	 * Returns a fixed description without the unverified values.
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "OAuthIdentityAssertionIssuerHint{<redacted>}"; }
}
