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
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;
import java.util.Optional;

/**
 * The application's two decisions about identity assertions (ID-JAG): which identity providers it trusts, and what the user
 * of a checked assertion may do. {@link OAuthIdentityAssertionPolicy} turns the grant on with it.
 * <p>
 * Both methods run on the thread of the token request, outside every store transaction, and must be safe for concurrent
 * callers. A null result, an exception or a used-up time budget refuses the request with a 503 response, and the assertion
 * stays usable.
 * <p>
 * {@link OAuthGrantPolicy} is not called for this grant. A ban that only that policy enforces does not apply here.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public interface OAuthIdentityAssertionAuthorizer {
	/**
	 * Returns what the application trusts about an identity provider, or nothing if it does not trust it.
	 * <p>
	 * Anyone can send an assertion, and nothing in the hint has been checked yet. So only look the connection up: do not
	 * create or change anything, and do not choose a user. Find the connection by the issuer, the tenant and the audience
	 * tenant together, and return the values that you stored with it. Revetsec compares them with the assertion character by
	 * character. One combination must belong to at most one connection, stored only after that customer proved to control it;
	 * if you find more than one, return nothing. Revetsec fetches nothing from an issuer that this method does not return.
	 * <p>
	 * Revetsec calls this method at least twice for each request: first before any check of the signature, and again after it
	 * has read the user's revocation state. The second answer must be the same connection. So an application that first stops
	 * returning a connection and then revokes the access of its users can be sure that no request in between gets a token.
	 *
	 * @param hint what the assertion says about its issuer, unverified
	 * @param remainingTime the positive time left for this request
	 * @return the trusted issuer, or empty
	 * @since 1.2.0
	 */
	@NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remainingTime);

	/**
	 * Decides who the user of a checked assertion is and what the client may do for this user.
	 * <p>
	 * Return {@link OAuthAuthorizationDecision#deniedInstance()} for an unknown, disabled or banned account, and for a client
	 * that this customer should not use: check {@link OAuthIdentityAssertionContext#getClientId()}. This check is what keeps a
	 * disabled account out. {@link OAuthAuthorizationServer#revokeSubject(String)} ends only the access that exists at that
	 * moment, and a client that still holds an unused assertion can ask for a new token right afterwards.
	 * <p>
	 * The decision may only narrow the request: exactly {@link OAuthIdentityAssertionContext#getResource()}, some or all of
	 * {@link OAuthIdentityAssertionContext#getScopes()}, and no refresh token. Anything wider fails the request as an invalid
	 * configuration. No scopes at all counts as a denial. To create an account at the first sign-in, create it and call
	 * {@link OAuthAuthorizationServer#establishNewSubject(String)} before you return; both must tolerate being repeated. An
	 * account that existed before also needs that call once. Without it, each request for the account fails with
	 * {@link OAuthServerException.Reason#STORE_CORRUPT}.
	 * <p>
	 * Revetsec calls this method at least twice for each request: once to learn who the user is, and again after it has read
	 * that user's revocation state. So an application that first disables an account and then calls {@code revokeSubject} can be
	 * sure that no request in between gets a token. It calls the method again if another request changed the store meanwhile.
	 * The second answer must name the same user. Do not count the calls as sign-ins.
	 *
	 * @param context the checked facts
	 * @param remainingTime the positive time left for this request
	 * @return the decision
	 * @since 1.2.0
	 */
	@NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remainingTime);
}
