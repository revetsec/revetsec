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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import java.time.Instant;

/**
 * An identity checked against a configured provider, recipient and login nonce.
 * Use the account issuer and subject within the same application and registration.
 * Session admission and one-time use of the attempt belong to the application.
 * @since 1.3.0
 */
@Immutable
public final class BackendIdentity {
	/** The configured verification profile.
	 * @since 1.3.0
	 */
	@Immutable public enum Provider {
		/** Google web sign-in. */ GOOGLE,
		/** Native Sign in with Apple. */ APPLE
	}

	private final @NonNull Provider provider;
	private final @NonNull String issuer;
	private final @NonNull String accountIssuer;
	private final @NonNull String subject;
	private final @NonNull Instant issuedAt;
	private final @NonNull Instant expiresAt;

	BackendIdentity(@NonNull Provider provider, @NonNull String issuer, @NonNull String accountIssuer, @NonNull String subject, @NonNull Instant issuedAt, @NonNull Instant expiresAt) {
		this.provider = provider;
		this.issuer = issuer;
		this.accountIssuer = accountIssuer;
		this.subject = subject;
		this.issuedAt = issuedAt;
		this.expiresAt = expiresAt;
	}

	/** Returns the trusted provider profile.
	 * @return the trusted provider profile
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Provider getProvider() { return this.provider; }

	/** Returns the exact verified issuer.
	 * @return the exact verified issuer
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getIssuer() { return this.issuer; }

	/** Returns the account issuer, canonicalized for Google only.
	 * @return the account issuer, canonicalized for Google only
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getAccountIssuer() { return this.accountIssuer; }

	/** Returns the case-sensitive subject.
	 * @return the case-sensitive subject
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getSubject() { return this.subject; }

	/** Returns the issuance time.
	 * @return the issuance time
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Instant getIssuedAt() { return this.issuedAt; }

	/** Returns the expiration time.
	 * @return the expiration time
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Instant getExpiresAt() { return this.expiresAt; }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "BackendIdentity{<redacted>}"; }
}
