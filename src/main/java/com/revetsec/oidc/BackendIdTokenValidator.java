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
import com.revetsec.internal.Limits;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.jose.JwtValidationAccess;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtClaims;
import com.revetsec.jose.JwtValidator;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oidc.BackendIdTokenResult.Reason;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Set;

import static com.revetsec.oidc.BackendIdTokenResult.reject;
import static java.util.Objects.requireNonNull;

/**
 * Verifies a Google web or native Apple ID token for a previously claimed login attempt.
 * Choose the profile from trusted configuration. The application binds and consumes the attempt
 * and checks account eligibility. This operation takes no code or access token and gives hash
 * claims no authority. Use a full OIDC flow when those bindings are needed.
 * @since 1.3.0
 */
@ThreadSafe
public final class BackendIdTokenValidator {
	private static final String GOOGLE = "https://accounts.google.com";
	private static final String APPLE = "https://appleid.apple.com";
	private static final Duration SKEW = Duration.ofSeconds(60);
	private final BackendIdentity.@NonNull Provider provider;
	private final @NonNull String recipient;
	private final @Nullable String domain;
	private final @NonNull JwtValidator primary;
	private final @Nullable JwtValidator legacy;

	private BackendIdTokenValidator(BackendIdentity.@NonNull Provider provider, @NonNull String recipient, @Nullable JwksSource primary,
			@Nullable JwksSource legacy, @Nullable String domain, @NonNull Clock clock) {
		this.provider = provider;
		this.recipient = recipient;
		this.domain = domain;
		Clock time = new CheckedClock(clock);
		this.primary = validator(provider == BackendIdentity.Provider.GOOGLE ? GOOGLE : APPLE, primary, time);
		this.legacy = provider == BackendIdentity.Provider.GOOGLE ? validator("accounts.google.com", legacy, time) : null;
	}

	private @NonNull JwtValidator validator(@NonNull String issuer, @Nullable JwksSource source, @NonNull Clock time) {
		if (source == null) {
			URI uri = URI.create(this.provider == BackendIdentity.Provider.GOOGLE
					? "https://www.googleapis.com/oauth2/v3/certs" : "https://appleid.apple.com/auth/keys");
			source = RemoteJwksSource.withUri(uri).clock(time).requestTimeout(Duration.ofSeconds(1))
					.maximumResponseBytes(65_536).maximumKeys(8).maximumStaleness(Duration.ZERO).build();
		}
		return JwtValidator.withIssuer(issuer).jwksSource(source).expectedAudiences(Set.of(this.recipient))
				.allowedAlgorithms(Set.of(JwsAlgorithm.RS256)).requiredClaims(Set.of("sub", "iat", "nonce"))
				.maximumTokenLength(8192).clockSkew(SKEW).clock(time).build();
	}

	private static @NonNull String configured(@NonNull String value) {
		if (requireNonNull(value).isEmpty() || value.length() > 1024 || !value.chars().allMatch(c -> c >= 33 && c <= 126))
			throw new IllegalArgumentException("Provider configuration requires a bounded nonempty visible ASCII value.");
		return value;
	}

	/** Starts verification configuration for one Google web client ID.
	 * @param recipient the trusted Google web client ID
	 * @return a new builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull GoogleBuilder withGoogleWebClientId(@NonNull String recipient) {
		return new GoogleBuilder(configured(recipient));
	}

	/** Uses the default provider key sources and UTC clock.
	 * @param recipient the trusted Google web client ID
	 * @return a reusable validator
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull BackendIdTokenValidator fromGoogleWebClientId(@NonNull String recipient) {
		return withGoogleWebClientId(recipient).build();
	}

	/** Settings for one Google web client ID.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class GoogleBuilder {
		private final @NonNull String recipient;
		private @Nullable JwksSource primary;
		private @NonNull Clock clock = Clock.systemUTC();
		private @Nullable JwksSource legacy;
		private @Nullable String domain;

		private GoogleBuilder(@NonNull String recipient) { this.recipient = recipient; }

		/** Delegates trust for both Google issuers to distinct, issuer-specific sources. Two nulls restore defaults.
		 * @param primary source for the HTTPS issuer
		 * @param legacy source for the bare issuer
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull GoogleBuilder googleJwksSources(@Nullable JwksSource primary, @Nullable JwksSource legacy) {
			if ((primary == null) != (legacy == null) || (primary != null && primary == legacy))
				throw new IllegalArgumentException("Supply two distinct trusted Google key sources or reset both.");
			this.primary = primary;
			this.legacy = legacy;
			return this;
		}

		/** Requires an exact signed hosted-domain claim.
		 * @param value the expected domain, or null to remove this restriction
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull GoogleBuilder hostedDomain(@Nullable String value) {
			this.domain = value == null ? null : configured(value);
			return this;
		}

		/** Configures the validator and default key sources.
		 * @param value trusted clock, or null for system UTC
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull GoogleBuilder clock(@Nullable Clock value) {
			this.clock = value == null ? Clock.systemUTC() : value;
			return this;
		}

		/** Builds the provider profile.
		 * @return a reusable validator
		 * @since 1.3.0
		 */
		public @NonNull BackendIdTokenValidator build() {
			return new BackendIdTokenValidator(BackendIdentity.Provider.GOOGLE, this.recipient, this.primary, this.legacy, this.domain, this.clock);
		}

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "GoogleBuilder{<redacted>}"; }
	}

	/** Starts verification configuration for one Apple native bundle ID.
	 * @param recipient the trusted Apple native bundle ID
	 * @return a new builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull AppleBuilder withAppleBundleId(@NonNull String recipient) {
		return new AppleBuilder(configured(recipient));
	}

	/** Uses the default provider key sources and UTC clock.
	 * @param recipient the trusted Apple native bundle ID
	 * @return a reusable validator
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull BackendIdTokenValidator fromAppleBundleId(@NonNull String recipient) {
		return withAppleBundleId(recipient).build();
	}

	/** Settings for one Apple native bundle ID.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class AppleBuilder {
		private final @NonNull String recipient;
		private @Nullable JwksSource primary;
		private @NonNull Clock clock = Clock.systemUTC();

		private AppleBuilder(@NonNull String recipient) { this.recipient = recipient; }

		/** Delegates trust for the configured Apple issuer to this key source.
		 * @param value trusted source, or null to restore the Apple endpoint
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull AppleBuilder jwksSource(@Nullable JwksSource value) {
			this.primary = value;
			return this;
		}

		/** Configures the validator and default key sources.
		 * @param value trusted clock, or null for system UTC
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull AppleBuilder clock(@Nullable Clock value) {
			this.clock = value == null ? Clock.systemUTC() : value;
			return this;
		}

		/** Builds the provider profile.
		 * @return a reusable validator
		 * @since 1.3.0
		 */
		public @NonNull BackendIdTokenValidator build() {
			return new BackendIdTokenValidator(BackendIdentity.Provider.APPLE, this.recipient, this.primary, null, null, this.clock);
		}

		/** Returns a fixed description without input values.
		 * @return redacted description
		 * @since 1.3.0
		 */
		@Override public final @NonNull String toString() { return "AppleBuilder{<redacted>}"; }
	}

	/**
	 * Checks one token using the remaining budget across all key operations.
	 * Use exactly the nonce expected in the signed claim, including any SDK transformation.
	 * @param compact untrusted compact ID token, at most 8192 ASCII characters
	 * @param expectedNonce the trusted nonempty nonce of at most 1024 characters
	 * @param remaining positive remaining time, at most 120 seconds
	 * @return a verified identity or a fixed rejection
	 * @throws IllegalArgumentException for an invalid trusted nonce or budget
	 * @throws JwksUnavailableException if key retrieval fails
	 * @throws OAuthException for interruption, deadline exhaustion or clock failure
	 * @since 1.3.0
	 */
	@CheckReturnValue
	public @NonNull BackendIdTokenResult validateResult(@NonNull String compact, @NonNull String expectedNonce,
			@NonNull Duration remaining) {
		requireNonNull(compact);
		if (requireNonNull(remaining).isNegative() || remaining.isZero() || remaining.compareTo(Limits.TOTAL_DEADLINE.getCapDuration()) > 0)
			throw new IllegalArgumentException("Invalid remaining validation budget.");
		Deadline deadline = Deadline.fromNow(remaining);
		if (!validNonce(requireNonNull(expectedNonce))) throw new IllegalArgumentException("Invalid expected nonce.");
		check(deadline);
		if (compact.length() > 8192 || !compact.chars().allMatch(c -> c <= 127)) return reject(Reason.MALFORMED);
		try {
			JwtClaims claims;
			try {
				claims = validate(this.primary, compact, deadline);
			} catch (JoseException failure) {
				if (failure.getReason() != JoseException.Reason.ISSUER_MISMATCH || this.legacy == null) throw failure;
				check(deadline);
				claims = validate(this.legacy, compact, deadline);
			}
			check(deadline);
			return accept(claims, expectedNonce, deadline);
		} catch (JoseException failure) {
			check(deadline);
			return BackendIdTokenResult.rejectJose(failure.getReason());
		} catch (JwksUnavailableException unavailable) {
			if (unavailable.getReason() == JwksUnavailableException.Reason.INTERRUPTED) Thread.currentThread().interrupt();
			check(deadline);
			throw unavailable;
		}
	}

	private static @NonNull JwtClaims validate(@NonNull JwtValidator validator, @NonNull String compact, @NonNull Deadline deadline) {
		return JwtValidationAccess.get().validate(validator, compact, deadline::remainingNanos).getClaims();
	}

	private static void check(@NonNull Deadline deadline) {
		if (Thread.currentThread().isInterrupted())
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.INTERRUPTED);
		OidcIssuerPolicy.checkDeadline(deadline);
	}

	private @NonNull BackendIdTokenResult accept(@NonNull JwtClaims claims, @NonNull String expectedNonce, @NonNull Deadline deadline) {
		if (claims.getClaim("events").isPresent()) return reject(Reason.PROFILE);
		if (!claims.getAudiences().equals(List.of(this.recipient))) return reject(Reason.RECIPIENT);
		if (claims.getClaim("azp").isPresent() && !this.recipient.equals(text(claims, "azp"))) return reject(Reason.PRESENTER);
		String subject = claims.getSubject().orElse("");
		if (subject.isEmpty() || subject.length() > 255 || !subject.chars().allMatch(c -> c >= 33 && c <= 126))
			return reject(Reason.SUBJECT);
		String nonce = text(claims, "nonce");
		if (nonce == null || !validNonce(nonce) || !same(expectedNonce, nonce)) return reject(Reason.NONCE);
		if (this.domain != null && !this.domain.equals(text(claims, "hd"))) return reject(Reason.DOMAIN);
		JsonValue supported = claims.getClaim("nonce_supported").orElse(null);
		if (this.provider == BackendIdentity.Provider.APPLE && supported != null && (!(supported instanceof JsonBoolean value) || !value.getValue()))
			return reject(Reason.PROFILE);
		Instant issued = claims.getIssuedAt().orElseThrow();
		Instant expires = claims.getExpiresAt().orElseThrow();
		if (!issued.isBefore(expires) || !claims.getNotBefore().orElse(issued).isBefore(expires)) return reject(Reason.TIME);
		check(deadline);
		return BackendIdTokenResult.verified(new BackendIdentity(this.provider, claims.getIssuer().orElseThrow(),
				this.provider == BackendIdentity.Provider.GOOGLE ? GOOGLE : APPLE, subject, issued, expires));
	}

	private static @Nullable String text(@NonNull JwtClaims claims, @NonNull String name) {
		return claims.getClaim(name).orElse(null) instanceof JsonString text ? text.getValue() : null;
	}

	private static boolean validNonce(@NonNull String nonce) {
		return !nonce.isEmpty() && nonce.length() <= 1024 && StrictUtf8.isWellFormed(nonce);
	}

	private static boolean same(@NonNull String expected, @NonNull String supplied) {
		try {
			return MessageDigest.isEqual(StrictUtf8.encode(expected), StrictUtf8.encode(supplied));
		} catch (EncodingException invalid) {
			return false;
		}
	}

	@ThreadSafe
	private static final class CheckedClock extends Clock {
		private final @NonNull Clock source;
		CheckedClock(@NonNull Clock source) { this.source = source; }
		@Override public @NonNull ZoneId getZone() { return this.source.getZone(); }
		@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return new CheckedClock(this.source.withZone(zone)); }
		@Override public @NonNull Instant instant() { return OAuthClock.read(this.source); }
	}

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "BackendIdTokenValidator{<redacted>}"; }
}
