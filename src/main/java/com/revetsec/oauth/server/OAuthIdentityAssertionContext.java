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

import com.revetsec.jose.JwtClaims;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;

/**
 * The facts of a checked identity assertion and of the request that presented it, for
 * {@link OAuthIdentityAssertionAuthorizer#authorizeIdentityAssertion}. Only Revetsec creates it, after it checked the
 * issuer, the signature, the times, the tenants, the audience and the client, and found the assertion unused.
 * <p>
 * The user is identified by the connection, the issuer, the tenant and the subject together. A subject alone says nothing:
 * two identity providers can use the same one for different people.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class OAuthIdentityAssertionContext {
	private final @NonNull String connectionId, clientId, resource, grantValue;
	private final @NonNull Set<@NonNull String> scopes;
	private final @NonNull JwtClaims claims;
	private final @Nullable String tenant, audienceTenant;
	OAuthIdentityAssertionContext(@NonNull String connectionId, @NonNull JwtClaims claims, @Nullable String tenant, @Nullable String audienceTenant,
			@NonNull String clientId, @NonNull String resource, @NonNull Set<@NonNull String> scopes, @NonNull String grantValue) {
		this.connectionId = requireNonNull(connectionId); this.claims = requireNonNull(claims); this.tenant = tenant; this.audienceTenant = audienceTenant;
		this.clientId = requireNonNull(clientId); this.resource = requireNonNull(resource); this.scopes = Set.copyOf(scopes); this.grantValue = requireNonNull(grantValue);
	}
	/**
	 * Returns the connection that {@link OAuthIdentityAssertionAuthorizer#findIssuer} selected.
	 * @return the application's own connection ID
	 * @since 1.2.0
	 */
	public @NonNull String getConnectionId() { return this.connectionId; }
	/**
	 * Returns the identity provider that signed the assertion.
	 * @return the checked {@code iss} claim
	 * @since 1.2.0
	 */
	public @NonNull String getIssuer() { return this.claims.getIssuer().orElseThrow(); }
	/**
	 * Returns the user's ID at the identity provider. It can differ from the ID that the same provider sends in SAML
	 * responses; see {@code sub_id} in {@link #getClaims()}.
	 * @return the checked {@code sub} claim
	 * @since 1.2.0
	 */
	public @NonNull String getSubject() { return this.claims.getSubject().orElseThrow(); }
	/**
	 * Returns the customer inside an issuer that several customers share.
	 * @return the checked {@code tenant} claim, or empty if the trusted issuer names none
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getTenant() { return Optional.ofNullable(this.tenant); }
	/**
	 * Returns the workspace or organization of the application that the assertion is meant for.
	 * @return the checked {@code aud_tenant} claim, or empty if the trusted issuer names none
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getAudienceTenant() { return Optional.ofNullable(this.audienceTenant); }
	/**
	 * Returns the email address that the identity provider sent. The customer's administrator controls it, so it is no
	 * identity: use it to find an existing account only if this connection is authoritative for the address's domain, and
	 * then store the issuer, tenant and subject with that account and use them from then on.
	 * @return the {@code email} claim, or empty if it is absent or not a string
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getEmail() {
		return this.claims.getClaim("email").filter(JsonString.class::isInstance).map(value -> ((JsonString) value).getValue());
	}
	/**
	 * Returns the client that presented the assertion and proved its identity. A client without a registration describes
	 * itself on its own website, and the identity provider decided to name it, so check here whether this customer may use it.
	 * @return the exact client ID
	 * @since 1.2.0
	 */
	public @NonNull String getClientId() { return this.clientId; }
	/**
	 * Returns the one resource that the token will be for.
	 * @return the resource exactly as configured
	 * @since 1.2.0
	 */
	public @NonNull String getResource() { return this.resource; }
	/**
	 * Returns the most scopes that the token can have: what was asked for, limited by the assertion, the client and this issuer.
	 * @return an immutable, non-empty set
	 * @since 1.2.0
	 */
	public @NonNull Set<@NonNull String> getScopes() { return this.scopes; }
	/**
	 * Returns the handle for {@link OAuthAuthorizationServer#revokeGrant(String)}. It is sensitive; never log it or give it to
	 * the client. It stays the same if the authorizer is called again for the same request.
	 * <p>
	 * The grant does not exist yet when you get its handle. While the request still runs, {@code revokeGrant} finds nothing,
	 * returns normally and does not stop the grant from being created. To end the access of a user whose request may still be
	 * running, first refuse the user in the authorizer and then call {@link OAuthAuthorizationServer#revokeSubject(String)}. Or
	 * call {@code revokeGrant} again after the {@code totalDeadline} of a request. If the request failed, the grant never
	 * exists, and revoking its handle does nothing.
	 * @return the grant handle
	 * @since 1.2.0
	 */
	public @NonNull String getGrantValue() { return this.grantValue; }
	/**
	 * Returns all claims of the assertion, for example {@code auth_time}, {@code acr}, {@code amr}, {@code act} and
	 * {@code sub_id}. Revetsec does not interpret claims that this class has no method for.
	 * @return the claims of the verified assertion
	 * @since 1.2.0
	 */
	public @NonNull JwtClaims getClaims() { return this.claims; }
	/**
	 * Returns a fixed description without user data.
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "OAuthIdentityAssertionContext{<redacted>}"; }
}
