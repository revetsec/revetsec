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
import com.revetsec.internal.Limits;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.time.Duration;
import java.util.Optional;
import static java.util.Objects.requireNonNull;

/**
 * Lets clients exchange a customer's identity assertion for an access token, without sending the user through a browser
 * (Identity Assertion JWT Authorization Grant, ID-JAG). The default is disabled.
 * <p>
 * This follows draft-ietf-oauth-identity-assertion-authz-grant-06. It is an IETF draft, so a later Revetsec release may change this feature
 * together with it.
 * <p>
 * The client must be confidential. A registered client also needs
 * {@link OAuthServerClientRegistration.Builder#identityAssertionPermitted(Boolean)}. A client that only its metadata document
 * describes permits itself: it may use this grant as soon as its own document lists the grant type. That is acceptable
 * because the customer's identity provider must name the client in the assertion, and because your
 * {@link OAuthIdentityAssertionAuthorizer} then decides, so check {@link OAuthIdentityAssertionContext#getClientId()} there. The
 * hard limit for such clients is {@link OAuthClientMetadataPolicy.Builder#allowedOrigins(java.util.Set)}. Their document is
 * reused as long as it is fresh.
 * <p>
 * Each assertion works once. The token has one resource and the ordinary access-token lifetime, and there is never a refresh
 * token, so that the identity provider is asked again each time. Building a policy fetches nothing and calls nothing.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class OAuthIdentityAssertionPolicy {
	private static final @NonNull OAuthIdentityAssertionPolicy DISABLED = new OAuthIdentityAssertionPolicy(new Builder(null));
	private final @Nullable OAuthIdentityAssertionAuthorizer authorizer;
	private final @Nullable OAuthServerAddressResolver addressResolver;
	private final @NonNull Duration maximumAssertionLifetime;
	private final @NonNull Integer maximumCachedKeySets, maximumConcurrentFetches;
	private OAuthIdentityAssertionPolicy(@NonNull Builder builder) {
		this.authorizer = builder.authorizer; this.addressResolver = builder.addressResolver; this.maximumAssertionLifetime = builder.maximumAssertionLifetime;
		this.maximumCachedKeySets = builder.maximumCachedKeySets; this.maximumConcurrentFetches = builder.maximumConcurrentFetches;
	}
	/**
	 * Returns the disabled default.
	 * @return the disabled policy
	 * @since 1.2.0
	 */
	@CheckReturnValue public static @NonNull OAuthIdentityAssertionPolicy disabledInstance() { return DISABLED; }
	/**
	 * Starts an enabled policy.
	 * @param authorizer the application's decisions about identity providers and users
	 * @return the builder
	 * @throws NullPointerException if the authorizer is null
	 * @since 1.2.0
	 */
	@CheckReturnValue public static @NonNull Builder withAuthorizer(@NonNull OAuthIdentityAssertionAuthorizer authorizer) { return new Builder(requireNonNull(authorizer)); }
	/**
	 * Returns whether the grant is available.
	 * @return true unless this is the disabled policy
	 * @since 1.2.0
	 */
	public @NonNull Boolean getEnabled() { return this.authorizer != null; }
	/**
	 * Returns the application's authorizer.
	 * @return empty only for the disabled policy
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull OAuthIdentityAssertionAuthorizer> getAuthorizer() { return Optional.ofNullable(this.authorizer); }
	/**
	 * Returns the resolver for the addresses of identity providers.
	 * @return empty if every trusted issuer brings its own key source
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull OAuthServerAddressResolver> getAddressResolver() { return Optional.ofNullable(this.addressResolver); }
	/**
	 * Returns how long an assertion may be valid.
	 * @return the longest accepted time from {@code iat} to {@code exp}
	 * @since 1.2.0
	 */
	public @NonNull Duration getMaximumAssertionLifetime() { return this.maximumAssertionLifetime; }
	/**
	 * Returns how many identity providers' key sets are kept.
	 * @return the configured limit
	 * @since 1.2.0
	 */
	public @NonNull Integer getMaximumCachedKeySets() { return this.maximumCachedKeySets; }
	/**
	 * Returns how many fetches from identity providers may run at once.
	 * @return the configured limit
	 * @since 1.2.0
	 */
	public @NonNull Integer getMaximumConcurrentFetches() { return this.maximumConcurrentFetches; }
	/**
	 * Returns a description without application objects.
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "OAuthIdentityAssertionPolicy{enabled=" + getEnabled() + ", configuration=redacted}"; }
	/**
	 * Builds an enabled policy. A null value restores the default of a setting.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @Nullable OAuthIdentityAssertionAuthorizer authorizer;
		private @Nullable OAuthServerAddressResolver addressResolver;
		private @NonNull Duration maximumAssertionLifetime = Limits.AS_IDENTITY_ASSERTION_LIFETIME.getDefaultDuration();
		private @NonNull Integer maximumCachedKeySets = Limits.AS_IDENTITY_ISSUER_CACHE_ENTRIES.getDefaultIntValue();
		private @NonNull Integer maximumConcurrentFetches = Limits.AS_IDENTITY_ISSUER_CONCURRENT_FETCHES.getDefaultIntValue();
		private Builder(@Nullable OAuthIdentityAssertionAuthorizer authorizer) { this.authorizer = authorizer; }
		/**
		 * Sets the resolver for issuers whose keys come from their discovery document. Customers choose those addresses, so
		 * Revetsec connects only to public addresses that this resolver returned, over HTTPS and without following redirects.
		 * The resolver of {@link OAuthClientMetadataPolicy} can be used here too. Without one, an issuer that has no
		 * {@link OAuthIdentityAssertionIssuer.Builder#jwksSource(com.revetsec.jose.JwksSource) key source} of its own fails as an
		 * invalid configuration when it is first used.
		 * @param value the resolver, or null for none
		 * @return this builder
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder addressResolver(@Nullable OAuthServerAddressResolver value) { this.addressResolver = value; return this; }
		/**
		 * Sets how long an assertion may be valid, from its {@code iat} to its {@code exp}. The default is 10 minutes. An assertion
		 * that is valid for longer is refused. After a restore from a backup, used assertions are forgotten, so a longer
		 * lifetime also means a longer wait before the token endpoint may open again.
		 * @param value from 1 minute to 1 hour, or null for the default
		 * @return this builder
		 * @throws IllegalArgumentException if outside this range
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder maximumAssertionLifetime(@Nullable Duration value) {
			this.maximumAssertionLifetime = value == null ? Limits.AS_IDENTITY_ASSERTION_LIFETIME.getDefaultDuration() : Limits.AS_IDENTITY_ASSERTION_LIFETIME.require(value); return this;
		}
		/**
		 * Sets for how many identity providers the discovery document and the keys are kept in this process. The default is 256.
		 * If more are in use, the least recently used one is dropped and fetched again later.
		 * <p>
		 * Set it to at least the number of identity providers that you trust without a
		 * {@linkplain OAuthIdentityAssertionIssuer.Builder#jwksSource(com.revetsec.jose.JwksSource) key source} of their own. A
		 * dropped entry also forgets that a provider did not answer or that its keys were just fetched. With a smaller value,
		 * someone who sends forged assertions that name your trusted providers in turn can cause new fetches with each request.
		 * @param value from 1 to 4096, or null for the default
		 * @return this builder
		 * @throws IllegalArgumentException if outside this range
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder maximumCachedKeySets(@Nullable Integer value) {
			this.maximumCachedKeySets = value == null ? Limits.AS_IDENTITY_ISSUER_CACHE_ENTRIES.getDefaultIntValue() : Limits.AS_IDENTITY_ISSUER_CACHE_ENTRIES.require(value); return this;
		}
		/**
		 * Sets how many fetches from identity providers may run at once. The default is 8. Further requests wait within their
		 * own time limit. Requests for the same identity provider share one fetch. A provider that does not answer holds its
		 * fetch for the whole request timeout, so raise this if you trust many providers: a request that waited too long for
		 * a fetch cannot use expired keys.
		 * @param value from 1 to 64, or null for the default
		 * @return this builder
		 * @throws IllegalArgumentException if outside this range
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull Builder maximumConcurrentFetches(@Nullable Integer value) {
			this.maximumConcurrentFetches = value == null ? Limits.AS_IDENTITY_ISSUER_CONCURRENT_FETCHES.getDefaultIntValue() : Limits.AS_IDENTITY_ISSUER_CONCURRENT_FETCHES.require(value); return this;
		}
		/**
		 * Builds the policy without calling the authorizer or the resolver.
		 * @return the immutable policy
		 * @since 1.2.0
		 */
		@CheckReturnValue public @NonNull OAuthIdentityAssertionPolicy build() { return new OAuthIdentityAssertionPolicy(this); }
	}
}
