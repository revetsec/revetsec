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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Immutable application-owned client registration. Identifiers and redirects retain their exact spelling.
 * This configuration grants no user identity or permission. HTTP redirects are admitted only for the exact
 * literal loopbacks 127.0.0.1/[::1] or localhost; their use still requires the server's separate explicit opt-ins.
 * <p>
 * One registration has one kind of role, which {@link Builder#build()} checks:
 * <ul>
 * <li>an application that acts for its users: authorization codes, refresh tokens, identity assertions or several of them;</li>
 * <li>a machine that gets tokens for itself: {@link Builder#clientCredentialsPermitted(Boolean)} for exactly one resource;</li>
 * <li>a resource server that checks tokens: {@link Builder#introspectionResources(Set)}.</li>
 * </ul>
 * A program that needs two of these roles gets two client IDs, so that stealing the secret of one does not give the other.
 * <p>
 * Carrier bounds admit the server's maximum configurable capacities; the server applies its configured limits.
 * You can edit a registration while its sign-ins and refresh tokens are in use. They continue as long as the current
 * registration permits what the user approved: the redirect URI that was used, the grant type, the resource and the
 * scopes. A client that had to authenticate when it received a grant must still authenticate. Withdrawing one of these
 * refuses the sign-in, code or refresh token but does not end the grant or its issued access tokens, and restoring it
 * restores their use. Use trusted grant/subject/issuer management revocation for a permanent end.
 * A token that a machine got for itself is compared with the current registration at each use, so there a withdrawn
 * permission, resource or scope also refuses the tokens that were issued with it, until you restore it.
 * See {@link Builder#configurationVersion(String)} for the one change that refuses all of them at once.
 * Construction performs no callback or I/O.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class OAuthServerClientRegistration {
	private final @NonNull String clientId;
	private final @NonNull List<@NonNull URI> redirectUris;
	private final @NonNull OAuthServerClientAuthentication authentication;
	private final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> allowedScopesByResource;
	private final boolean refreshTokenPermitted;
	private final boolean authorizationCodePermitted;
	private final boolean requireDpop;

/** Returns whether this registration requires a DPoP proof at the token endpoint.
	 * @return whether this registration requires a DPoP proof at the token endpoint
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Boolean isDpopRequired() { return this.requireDpop; }
	private final boolean identityAssertionPermitted;
	private final boolean clientCredentialsPermitted;
	private final @NonNull Set<@NonNull String> introspectionResources;
	private final @Nullable String clientName;
	private final @NonNull String configurationVersion;
	private OAuthServerClientRegistration(@NonNull Builder builder, @NonNull String version,
			@NonNull List<@NonNull URI> redirects,
			@NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> resources) {
		this.clientId = builder.clientId; this.redirectUris = List.copyOf(redirects); this.authentication = builder.authentication;
		this.allowedScopesByResource = Map.copyOf(resources); this.refreshTokenPermitted = builder.refreshTokenPermitted;
		this.authorizationCodePermitted = builder.authorizationCodePermitted;
		this.requireDpop = builder.requireDpop;
		this.identityAssertionPermitted = builder.identityAssertionPermitted;
		this.clientCredentialsPermitted = builder.clientCredentialsPermitted;
		this.introspectionResources = builder.introspectionResources; this.clientName = builder.clientName;
		this.configurationVersion = version;
	}
	/**
	 * Starts a public-client registration permitting authorization codes and no refresh tokens.
	 * @param clientId the exact nonempty identifier, at most 4096 UTF-16 code units
	 * @return the builder
	 * @throws NullPointerException if clientId is null
	 * @throws IllegalArgumentException if clientId is invalid
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull Builder withClientId(@NonNull String clientId) { return new Builder(clientId); }
	/**
	 * Returns the exact client identifier.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull String getClientId() { return this.clientId; }
	/**
	 * Returns an immutable redirect list in configured order; URI spelling is unchanged.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull List<@NonNull URI> getRedirectUris() { return this.redirectUris; }
	/**
	 * Returns the trusted authentication policy.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull OAuthServerClientAuthentication getAuthentication() { return this.authentication; }
	/**
	 * Returns the immutable exact resource/scope registry.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> getAllowedScopesByResource() { return this.allowedScopesByResource; }
	/**
	 * Returns whether this client permits refresh, subject to server and application approval.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull Boolean isRefreshTokenPermitted() { return this.refreshTokenPermitted; }
	/**
	 * Returns whether this client may request authorization codes.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull Boolean isAuthorizationCodePermitted() { return this.authorizationCodePermitted; }
	/**
	 * Returns whether this client may exchange identity assertions for access tokens of their users.
	 * @return the configured value
	 * @since 1.2.0
	 */
	public @NonNull Boolean isIdentityAssertionPermitted() { return this.identityAssertionPermitted; }
	/**
	 * Returns whether this client may get access tokens for itself, without a user.
	 * @return the configured value
	 * @since 1.2.0
	 */
	public @NonNull Boolean isClientCredentialsPermitted() { return this.clientCredentialsPermitted; }
	/** Whether any grant may give this client a token. A client that checks tokens must never be one that gets them. */
	boolean isTokenClient() {
		return this.authorizationCodePermitted || this.refreshTokenPermitted || this.identityAssertionPermitted || this.clientCredentialsPermitted;
	}
	/**
	 * Returns the explicit resources whose tokens this client may introspect.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getIntrospectionResources() { return this.introspectionResources; }
	/**
	 * Returns optional display text, which applications must escape before rendering.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull String> getClientName() { return Optional.ofNullable(this.clientName); }
	/**
	 * Returns the application's version of this client, to which its sign-ins and grants are bound.
	 * @return the configured value
	 * @since 1.0.0
	 */
	public @NonNull String getConfigurationVersion() { return this.configurationVersion; }
	/**
	 * Redacts identifiers, callbacks and registration values from diagnostics.
	 * @return a fixed description
	 * @since 1.0.0
	 */
	@Override public @NonNull String toString() { return "OAuthServerClientRegistration{configuration=<redacted>}"; }
	/**
	 * Replacing, snapshotting registration builder. Null setters reset defaults or clear required values.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull String clientId;
		private @Nullable List<@NonNull URI> redirectUris;
		private @NonNull OAuthServerClientAuthentication authentication = OAuthServerClientAuthentication.publicClientInstance();
		private @Nullable Map<@NonNull String, @NonNull Set<@NonNull String>> allowedScopesByResource;
		private boolean refreshTokenPermitted;
		private boolean authorizationCodePermitted = true;
		private boolean requireDpop;

		/** Requires proof at the token endpoint. A policy edit does not change ownership or remove a binding.
		 * @param value true to require a proof, null or false for optional proofs
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder requireDpop(@Nullable Boolean value) {
			this.requireDpop = Boolean.TRUE.equals(value);
			return this;
		}
		private boolean identityAssertionPermitted;
		private boolean clientCredentialsPermitted;
		private @NonNull Set<@NonNull String> introspectionResources = Set.of();
		private @Nullable String clientName;
		private @Nullable String configurationVersion;
		private Builder(@NonNull String clientId) {
			this.clientId = OAuthServerConfiguration.text(clientId, OAuthServerConfiguration.MAXIMUM_CLIENT_ID_LENGTH);
		}
		/**
		 * Snapshots at most 64 distinct exact redirects. Null clears them. Authorization codes require them; a registration
		 * without {@linkplain #authorizationCodePermitted(Boolean) that permission} has none.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder redirectUris(@Nullable List<@NonNull URI> value) {
			this.redirectUris = value == null || (value.isEmpty() && !this.authorizationCodePermitted) ? null : OAuthServerConfiguration.redirects(value);
			return this;
		}
		/**
		 * Replaces authentication; null resets to public authentication.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authentication(@Nullable OAuthServerClientAuthentication value) {
			this.authentication = value == null ? OAuthServerClientAuthentication.publicClientInstance() : value;
			return this;
		}
		/**
		 * Snapshots exact resource/scopes. Null clears them. Authorization codes, identity assertions and client credentials
		 * require them; a registration with none of these permissions has none. Empty scope sets are allowed, except
		 * with {@link #clientCredentialsPermitted(Boolean)}.
		 * Use the spelling of each resource from {@link OAuthAuthorizationServer.Builder#resources(Map)} or
		 * {@link OAuthAuthorizationServer.Builder#clientCredentialsResources(Map)}.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @throws IllegalArgumentException if a value is invalid, or an http(s) resource without a path appears both
		 * with and without the slash
		 * @since 1.0.0
		 */
		public @NonNull Builder allowedScopesByResource(@Nullable Map<@NonNull String, @NonNull Set<@NonNull String>> value) {
			this.allowedScopesByResource = value == null || (value.isEmpty() && !this.authorizationCodePermitted) ? null
					: OAuthServerConfiguration.resources(value, OAuthServerConfiguration.MAXIMUM_RESOURCES);
			return this;
		}
		/**
		 * Sets refresh permission; null resets to false.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder refreshTokenPermitted(@Nullable Boolean value) {
			this.refreshTokenPermitted = Boolean.TRUE.equals(value);
			return this;
		}
		/**
		 * Sets code permission; null resets to true. While it is false, {@link #build()} leaves out the redirect URIs, and the
		 * scopes if no other permission uses them. The builder keeps both, so they return with the permission.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authorizationCodePermitted(@Nullable Boolean value) {
			this.authorizationCodePermitted = value == null || value;
			return this;
		}
		/**
		 * Sets whether this client may exchange identity assertions for access tokens of their users; null resets to false.
		 * The client must authenticate, and {@link #allowedScopesByResource(Map)} limits what it can get. The issuer must also
		 * offer this grant.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder identityAssertionPermitted(@Nullable Boolean value) {
			this.identityAssertionPermitted = Boolean.TRUE.equals(value);
			return this;
		}
		/**
		 * Sets whether this client may get access tokens for itself, without a user; null resets to false. The client must
		 * authenticate and can have no other role, so also set {@link #authorizationCodePermitted(Boolean)} to false.
		 * {@link #allowedScopesByResource(Map)} must name exactly one resource with at least one scope, so that a request need
		 * not say which resource it means. The issuer must also offer the resource, with
		 * {@link OAuthAuthorizationServer.Builder#clientCredentialsResources(Map)}. Switching this off refuses new requests and
		 * the next use of every token that the client already has. Those that have not expired work again if you switch it on
		 * again, unless you also change the {@link #configurationVersion(String)}.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder clientCredentialsPermitted(@Nullable Boolean value) {
			this.clientCredentialsPermitted = Boolean.TRUE.equals(value);
			return this;
		}
		/**
		 * Snapshots explicit introspection authority; null resets to empty. The client must have a secret, which it sends in the
		 * Basic header, because introspection accepts no other authentication, and can have no other role, so also set {@link #authorizationCodePermitted(Boolean)} to
		 * false. Build checks both.
		 * Use the spelling of each resource from {@link OAuthAuthorizationServer.Builder#resources(Map)} or
		 * {@link OAuthAuthorizationServer.Builder#clientCredentialsResources(Map)}. If the issuer has exactly one of them, the
		 * client need not send the {@code resource} parameter. {@link com.revetsec.oauth.TokenIntrospectionClient} does not
		 * send it, so register one client for each resource for that.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @throws IllegalArgumentException if a value is invalid, or an http(s) resource without a path appears both
		 * with and without the slash
		 * @since 1.0.0
		 */
		public @NonNull Builder introspectionResources(@Nullable Set<@NonNull String> value) {
			this.introspectionResources = value == null ? Set.of() : OAuthServerConfiguration.introspectionResources(value);
			return this;
		}
		/**
		 * Sets optional display text, at most 4096 UTF-16 code units; null clears it.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder clientName(@Nullable String value) {
			this.clientName = value == null ? null : OAuthServerConfiguration.text(value, OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
			return this;
		}
		/**
		 * Sets the required nonempty application configuration version, at most 4096 UTF-16 code units; null clears it.
		 * Keep the value for ordinary edits, including a rotated secret or key. Change it when the client must sign in
		 * again for everything, for example because its identifier now belongs to another application: pending
		 * interactions, codes and refresh tokens from the old version are then refused. The client can still revoke its
		 * tokens. Issued access tokens of users stay valid until they expire. Access tokens that the client got for itself
		 * are refused at their next use. Change the version if the client's secret or private key leaks, because
		 * removing that alone stops only new tokens. The version is compared for equality and is
		 * not a revocation; setting it back restores the old ones unless management revocation also ended them, so
		 * never use a value twice.
		 * @param value the replacement value, or null to reset
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder configurationVersion(@Nullable String value) {
			this.configurationVersion = value == null ? null : OAuthServerConfiguration.text(value, OAuthServerConfiguration.MAXIMUM_TEXT_LENGTH);
			return this;
		}
		/**
		 * Builds without invoking application callbacks or performing I/O.
		 * @return the immutable registration
		 * @throws IllegalStateException if the version, or redirects or scopes that a permission requires, are missing
		 * @throws IllegalArgumentException if the registration mixes roles, if a role that requires authentication has none, if
		 * introspection is combined with a key instead of a secret, or if a client-credentials registration does not name
		 * exactly one resource with at least one scope
		 * @since 1.0.0
		 */
		public @NonNull OAuthServerClientRegistration build() {
			String version = this.configurationVersion;
			if (version == null) throw new IllegalStateException("A client configuration version is required.");
			List<URI> redirects = this.redirectUris;
			Map<String, Set<String>> resources = this.allowedScopesByResource;
			if (this.authorizationCodePermitted && (redirects == null || resources == null))
				throw new IllegalStateException("Authorization-code client configuration is required.");
			if (this.requireDpop && !this.introspectionResources.isEmpty()) throw OAuthServerConfiguration.invalid();
			boolean usesScopes = this.authorizationCodePermitted || this.identityAssertionPermitted || this.clientCredentialsPermitted;
			if (usesScopes && resources == null) throw new IllegalStateException("Client resources and scopes are required.");
			boolean introspects = !this.introspectionResources.isEmpty();
			boolean actsForUsers = this.authorizationCodePermitted || this.refreshTokenPermitted || this.identityAssertionPermitted;
			if ((actsForUsers ? 1 : 0) + (this.clientCredentialsPermitted ? 1 : 0) + (introspects ? 1 : 0) > 1) throw OAuthServerConfiguration.invalid();
			if ((this.identityAssertionPermitted || this.clientCredentialsPermitted) && !this.authentication.isConfidential())
				throw OAuthServerConfiguration.invalid();
			if (introspects && this.authentication.method() != OAuthServerClientIdentity.Method.CLIENT_SECRET) throw OAuthServerConfiguration.invalid();
			if (this.clientCredentialsPermitted && resources != null
					&& (resources.size() != 1 || resources.values().iterator().next().isEmpty())) throw OAuthServerConfiguration.invalid();
			return new OAuthServerClientRegistration(this, version, !this.authorizationCodePermitted || redirects == null ? List.of() : redirects,
					!usesScopes || resources == null ? Map.of() : resources);
		}
		/**
		 * Redacts mutable registration configuration from diagnostics.
		 * @return a fixed description
		 * @since 1.0.0
		 */
		@Override public @NonNull String toString() { return "OAuthServerClientRegistration.Builder{configuration=<redacted>}"; }
	}
}
