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

import com.revetsec.internal.ObserverDispatch;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.http.*;
import com.revetsec.internal.oauth.OAuthClock;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.oauth.*;
import com.revetsec.jose.*;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

/** One credentialed GET with a single optional nonce retry and subject-bound validation. */
@ThreadSafe
final class UserInfoEndpoint {
	private final HttpExchange exchange;
	private final Duration requestTimeout;
	private final Clock clock;
	private final OidcObserver observer;
	private final UserInfoAttemptGate attempts;
	UserInfoEndpoint(@NonNull HttpExchange exchange, @NonNull Duration requestTimeout, @NonNull Clock clock, @NonNull OidcObserver observer, @NonNull UserInfoAttemptGate attempts) {
		this(exchange, requestTimeout, clock, observer, attempts, false, false);
	}

	private final @Nullable DpopRequestSigner proofSigner;

	UserInfoEndpoint(@NonNull HttpExchange exchange, @NonNull Duration requestTimeout, @NonNull Clock clock,
			@NonNull OidcObserver observer, @NonNull UserInfoAttemptGate attempts, boolean dpop, boolean loopback) {
		this.proofSigner = dpop ? OidcTransactionAccess.get().userInfoSigner(clock, loopback) : null;
		InstantSource time = () -> OAuthClock.read(clock);
		this.clock = time.withZone(ZoneOffset.UTC);
		this.exchange = exchange; this.requestTimeout = requestTimeout; this.observer = observer; this.attempts = attempts;
	}
	private void requireFresh(@NonNull TokenResponse tokens) {
		if (OidcTransactionAccess.get().accessTokenExpired(tokens, this.clock))
			throw OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED);
	}
	@NonNull String authorization(@NonNull TokenResponse tokens) {
		requireFresh(tokens);
		try {
			if (this.proofSigner == null) return tokens.getAccessToken().getAuthorizationHeaderValue();
			OidcTransactionAccess.get().checkUserInfoToken(tokens);
			return "DPoP " + tokens.getAccessToken().getValue();
		} catch (IllegalStateException | IllegalArgumentException invalid) { throw OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_INVALID); }
	}
	@NonNull OidcUserInfo fetch(@NonNull OidcProviderMetadata metadata, @NonNull JwksSource keys, @NonNull TokenResponse tokens,
			@NonNull String issuer, @NonNull String subject,
			@NonNull String clientId, @Nullable JwsAlgorithm signedAlgorithm, @NonNull Duration skew, @NonNull Set<@NonNull String> trustedAudiences, @NonNull Deadline deadline) {
		return fetch(metadata, keys, tokens, issuer, subject, clientId, signedAlgorithm, skew, trustedAudiences, deadline, OidcIssuerPolicy.exactInstance());
	}
	@NonNull OidcUserInfo fetch(@NonNull OidcProviderMetadata metadata, @NonNull JwksSource keys, @NonNull TokenResponse tokens,
			@NonNull String issuer, @NonNull String subject,
			@NonNull String clientId, @Nullable JwsAlgorithm signedAlgorithm, @NonNull Duration skew, @NonNull Set<@NonNull String> trustedAudiences, @NonNull Deadline deadline, @NonNull OidcIssuerPolicy issuerPolicy) {
		URI uri = metadata.getUserInfoEndpoint().orElseThrow(() -> OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_ENDPOINT_UNAVAILABLE));
		UserInfoAttemptGate.requireActive(deadline);
		String header = authorization(tokens);
		UserInfoAttemptGate.Attempt attempt = this.attempts.acquire(deadline, this.requestTimeout);
		try {
			RawResponse response = request(uri, header, tokens, deadline, attempt);
			byte[] body = response.body();
			try {
				String essence = java.util.Objects.requireNonNull(response.mediaType()).getEssence();
				if (!essence.equals(signedAlgorithm == null ? "application/json" : "application/jwt"))
					throw OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_FORMAT_MISMATCH);
				JsonObject claims = signedAlgorithm == null ? UserInfoValidator.json(body, subject)
						: UserInfoValidator.signed(StrictUtf8.decode(body), issuer, clientId, subject,
							signedAlgorithm, keys, skew, this.clock, this.observer, trustedAudiences, deadline, issuerPolicy.isMicrosoftEntra());
				UserInfoAttemptGate.requireActive(deadline);
				return new OidcUserInfo(issuer, claims, signedAlgorithm != null);
			} catch (EncodingException invalid) { throw OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_MALFORMED); }
			finally { Arrays.fill(body, (byte) 0); }
		} finally {
			this.attempts.abandon(attempt);
		}
	}
	private @NonNull RawResponse request(@NonNull URI uri, @NonNull String header, @NonNull TokenResponse tokens,
			@NonNull Deadline deadline, UserInfoAttemptGate.@NonNull Attempt attempt) {
		URI safe = OidcProviderCache.reduced(uri);
		DpopSignedRequest signed = this.proofSigner == null ? null
				: OidcTransactionAccess.get().signUserInfo(this.proofSigner, tokens, uri, deadline);
		for (;;) {
			UserInfoAttemptGate.requireActive(deadline);
			Map<String, String> headers = signed == null ? Map.of("Authorization", header)
					: Map.of("Authorization", header, "DPoP", signed.getDpopHeaderValue());
			ObserverDispatch.dispatch(this.observer, observer -> observer.willRequestEndpoint(OAuthEndpoint.USERINFO, safe));
			long started = System.nanoTime();
			RawResponse response;
			try {
				response = this.exchange.executeAfterCheck(new HttpExchangeRequest(uri, ResponseProfile.USERINFO, null,
						headers, 256 * 1_024, 16 * 1_024, this.requestTimeout), deadline, () -> requireFresh(tokens));
			} catch (HttpExchangeException cause) {
				OAuthException mapped = OidcTransactionAccess.get().endpointExchangeFailure(cause);
				this.attempts.failed(attempt, mapped, cause.isCallerDeadlineTimeout());
				Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
				ObserverDispatch.dispatch(this.observer, observer -> observer.didFailEndpoint(OAuthEndpoint.USERINFO, safe, mapped, elapsed));
				throw mapped;
			}
			Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
			ObserverDispatch.dispatch(this.observer, observer -> observer.didRequestEndpoint(OAuthEndpoint.USERINFO, safe, response.status(), elapsed));
			DpopResponseResult processed = signed == null ? null : signed.processResponseResult(response.status(), response.headers().map());
			if (processed instanceof DpopResponseResult.RetryPrepared retry) {
				requireFresh(tokens);
				signed = retry.getRequest();
				continue;
			}
			if (processed instanceof DpopResponseResult.Rejected failure && failure.getReason() == DpopResponseResult.Reason.TOKEN_EXPIRED)
				throw OidcValidationException.fromReason(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED);
			OAuthException statusFailure = response.status() == 200 ? null
					: OidcTransactionAccess.get().userInfoStatusFailure(response.status(),
							RetryAfter.parseWithClock(response.headers(), this.clock::instant).orElse(null), processed);
			if (statusFailure != null && statusFailure.isTemporaryCondition()) this.attempts.failed(attempt, statusFailure);
			else this.attempts.healthy(attempt);
			if (statusFailure != null) throw statusFailure;
			return response;
		}
	}
}
