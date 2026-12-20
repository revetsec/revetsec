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
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;

/**
 * What the application trusts about one identity provider of one customer.
 * {@link OAuthIdentityAssertionAuthorizer#findIssuer} returns it.
 * <p>
 * The issuer and the tenants are the values that you stored with the connection. Revetsec compares them with the assertion
 * character by character. Never copy them from the hint, because then nothing is compared.
 * <p>
 * Without {@link Builder#jwksSource(JwksSource)} the issuer must be an {@code https} URL without a query. Revetsec then
 * reads {@code /.well-known/openid-configuration} below it, and the keys at the {@code jwks_uri} that this document names.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class OAuthIdentityAssertionIssuer {
	private static final @NonNull Set<@NonNull JwsAlgorithm> DEFAULT_ALGORITHMS = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256);
	private final @NonNull String issuer, connectionId;
	private final @Nullable String tenant, audienceTenant;
	private final @Nullable JwksSource jwksSource;
	private final @NonNull Set<@NonNull JwsAlgorithm> allowedAlgorithms;
	private OAuthIdentityAssertionIssuer(@NonNull Builder builder, @NonNull String connectionId) {
		this.issuer = builder.issuer; this.connectionId = connectionId; this.tenant = builder.tenant; this.audienceTenant = builder.audienceTenant;
		this.jwksSource = builder.jwksSource; this.allowedAlgorithms = Set.copyOf(builder.allowedAlgorithms);
	}
	/**
	 * Trusts an issuer that belongs to one customer alone, with keys from its discovery document.
	 * @param issuer the exact issuer that you stored with the connection, not the one from the hint
	 * @param connectionId your own stable ID of this customer connection
	 * @return the trusted issuer
	 * @throws NullPointerException if a value is null
	 * @throws IllegalArgumentException if a value is empty, too long or has control characters
	 * @since 1.2.0
	 */
	@CheckReturnValue public static @NonNull OAuthIdentityAssertionIssuer fromIssuerAndConnectionId(@NonNull String issuer, @NonNull String connectionId) {
		return withIssuer(issuer).connectionId(requireNonNull(connectionId)).build();
	}
	/**
	 * Starts a trusted issuer with more settings. {@link Builder#connectionId(String)} is required.
	 * @param issuer the exact issuer that you stored with the connection, not the one from the hint
	 * @return the builder
	 * @throws NullPointerException if the issuer is null
	 * @throws IllegalArgumentException if the issuer is empty, too long or has control characters
	 * @since 1.2.0
	 */
	@CheckReturnValue public static @NonNull Builder withIssuer(@NonNull String issuer) { return new Builder(issuer); }
	/**
	 * Returns the issuer that the assertion must name in its {@code iss} claim.
	 * @return the issuer as you stored it
	 * @since 1.2.0
	 */
	public @NonNull String getIssuer() { return this.issuer; }
	/**
	 * Returns the application's ID of the customer connection.
	 * @return the ID
	 * @since 1.2.0
	 */
	public @NonNull String getConnectionId() { return this.connectionId; }
	/**
	 * Returns the tenant that the assertion must name.
	 * @return the tenant, or empty if the assertion must not name one
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getTenant() { return Optional.ofNullable(this.tenant); }
	/**
	 * Returns the audience tenant that the assertion must name.
	 * @return the audience tenant, or empty if the assertion must not name one
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getAudienceTenant() { return Optional.ofNullable(this.audienceTenant); }
	/**
	 * Returns the configured keys.
	 * @return the key source, or empty if the keys come from the issuer's discovery document
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull JwksSource> getJwksSource() { return Optional.ofNullable(this.jwksSource); }
	/**
	 * Returns the signing algorithms that this issuer may use.
	 * @return an immutable set
	 * @since 1.2.0
	 */
	public @NonNull Set<@NonNull JwsAlgorithm> getAllowedAlgorithms() { return this.allowedAlgorithms; }
	/**
	 * Returns a fixed description without configuration.
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "OAuthIdentityAssertionIssuer{<redacted>}"; }
	/**
	 * Builds one trusted issuer. A null value restores the default of a setting.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @NonNull String issuer;
		private @Nullable String connectionId, tenant, audienceTenant;
		private @Nullable JwksSource jwksSource;
		private @NonNull Set<@NonNull JwsAlgorithm> allowedAlgorithms = DEFAULT_ALGORITHMS;
		private Builder(@NonNull String issuer) { this.issuer = text(requireNonNull(issuer)); }
		/**
		 * Sets your own stable ID of this customer connection. It is required, and it comes back in
		 * {@link OAuthIdentityAssertionContext#getConnectionId()}.
		 * @param value the ID, or null to clear it
		 * @return this builder
		 * @throws IllegalArgumentException if the value is empty, too long or has control characters
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder connectionId(@Nullable String value) { this.connectionId = value == null ? null : text(value); return this; }
		/**
		 * Sets the customer inside an issuer that several customers share. The assertion's {@code tenant} claim must then be
		 * present and equal. Without this setting, an assertion that carries a {@code tenant} claim is refused.
		 * <p>
		 * <strong>This setting is mandatory for a shared issuer.</strong> Revetsec cannot tell that an issuer is shared. If you
		 * leave the tenant out for one, every customer of that identity provider whose assertions lack the claim can sign in
		 * through this connection.
		 * @param value the exact tenant, or null if the issuer belongs to this customer alone
		 * @return this builder
		 * @throws IllegalArgumentException if the value is empty, too long or has control characters
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder tenant(@Nullable String value) { this.tenant = value == null ? null : text(value); return this; }
		/**
		 * Sets the workspace or organization of your own application that this connection serves. The assertion's
		 * {@code aud_tenant} claim must then be present and equal. Without this setting, an assertion that carries the claim is
		 * refused, because it may be meant for another workspace.
		 * @param value the exact value that the identity provider sends, or null if it sends none
		 * @return this builder
		 * @throws IllegalArgumentException if the value is empty, too long or has control characters
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder audienceTenant(@Nullable String value) { this.audienceTenant = value == null ? null : text(value); return this; }
		/**
		 * Sets the issuer's keys, instead of reading them through its discovery document. Use it for pinned keys, for a provider
		 * on a private network, or for one that publishes its metadata elsewhere. Return the same source for the same issuer
		 * each time, because a remote source keeps its cached keys and its waiting times in the object.
		 * @param value the keys of this issuer alone, or null for discovery
		 * @return this builder
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder jwksSource(@Nullable JwksSource value) { this.jwksSource = value; return this; }
		/**
		 * Sets the signing algorithms that this issuer may use. The default is RS256 and ES256.
		 * @param value a non-empty set, or null for the default. The set is copied
		 * @return this builder
		 * @throws NullPointerException if an element is null
		 * @throws IllegalArgumentException if the set is empty or has an HMAC or ML-DSA algorithm
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder allowedAlgorithms(@Nullable Set<@NonNull JwsAlgorithm> value) {
			Set<JwsAlgorithm> copy = value == null ? DEFAULT_ALGORITHMS : OAuthClientAssertionVerifier.checkedAlgorithms(value);
			if (copy.isEmpty()) throw OAuthServerConfiguration.invalid();
			this.allowedAlgorithms = copy; return this;
		}
		/**
		 * Builds the trusted issuer. Nothing is fetched.
		 * @return the immutable value
		 * @throws IllegalStateException if the connection ID is missing
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull OAuthIdentityAssertionIssuer build() {
			if (this.connectionId == null) throw new IllegalStateException("A trusted issuer requires a connection ID.");
			return new OAuthIdentityAssertionIssuer(this, this.connectionId);
		}
		private static @NonNull String text(@NonNull String value) { return OAuthServerConfiguration.text(value, OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH); }
	}
}
