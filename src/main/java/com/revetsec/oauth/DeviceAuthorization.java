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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.http.UriChecks;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * An in-memory RFC 8628 device authorization bound to its originating client and token endpoint.
 * Show the user code and verification URI to the user. The secret device code stays inside this object.
 * The application controls scheduling and can cancel locally at any time. Polling starts no background thread.
 * @since 1.1.0
 */
@ThreadSafe
public final class DeviceAuthorization {
	private static final Duration MAXIMUM_LIFETIME = Duration.ofDays(1);
	private static final int MAXIMUM_DEVICE_CODE_LENGTH = 16_384;
	private static final int MAXIMUM_USER_CODE_LENGTH = 256;
	static final int MAXIMUM_URI_LENGTH = 8_192;
	private final @NonNull OAuthClient client;
	private final @NonNull AuthorizationServerMetadata metadata;
	private final @NonNull Set<@NonNull String> scopes;
	private final @NonNull String userCode;
	private final @NonNull URI verificationUri;
	private final @Nullable URI verificationUriComplete;
	private final @NonNull ReentrantLock lock = new ReentrantLock();
	private final @NonNull LongSupplier ticker;
	private final long start;
	private final long lifetime;
	private @Nullable String deviceCode;
	private long providerInterval;
	private long interval;
	private long nextDelay;
	private long lastPoll;
	private boolean inFlight;
	private boolean submitted;
	private final @Nullable DpopKey grantKey;
	private @Nullable String deferredNonce;
	private boolean nonceSubmitted;

	@Nullable DpopKey grantKey() { return this.grantKey; }

	@Nullable String nextNonce() {
		this.lock.lock();
		try { return this.deferredNonce; }
		finally { this.lock.unlock(); }
	}

	void deferNonce(@NonNull String value) {
		this.lock.lock();
		try {
			if (this.closed == null && !this.nonceSubmitted) this.deferredNonce = value;
		} finally { this.lock.unlock(); }
	}
	private DeviceTokenPollResult.@Nullable Closed closed;

	DeviceAuthorization(@NonNull OAuthClient client, @NonNull AuthorizationServerMetadata metadata,
			@NonNull Set<@NonNull String> scopes, @NonNull String deviceCode, @NonNull String userCode,
			@NonNull URI verificationUri, @Nullable URI verificationUriComplete, @NonNull Duration lifetime,
			@NonNull Duration interval, long start, @NonNull LongSupplier ticker) {
		this.client = client;
		this.grantKey = client.newProofKey();
		this.metadata = metadata;
		this.scopes = Set.copyOf(scopes);
		this.deviceCode = deviceCode;
		this.userCode = userCode;
		this.verificationUri = verificationUri;
		this.verificationUriComplete = verificationUriComplete;
		this.lifetime = lifetime.toNanos();
		this.providerInterval = interval.toNanos();
		this.interval = this.providerInterval;
		this.nextDelay = this.interval;
		this.start = start;
		this.ticker = ticker;
		this.lastPoll = ticker.getAsLong();
	}

	static @NonNull DeviceAuthorization parse(@NonNull OAuthClient client, @NonNull AuthorizationServerMetadata metadata,
			@NonNull Set<@NonNull String> scopes, @NonNull RawResponse response, long start,
			@NonNull Supplier<@NonNull Instant> dateReference) {
		byte[] body = response.body();
		try {
			JsonValue parsed = JsonCodec.parse(body, JsonLimits.protocolDocument(Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue()));
			if (!(parsed instanceof JsonObject object)) throw malformed();
			Map<String, JsonValue> members = object.getMembers();
			if (members.containsKey("error")) {
				OAuthErrorResponseException error = TokenResponseParser.errorSentWithSuccess(members, response, dateReference);
				throw error != null ? error : malformed();
			}
			String device = text(members, "device_code");
			String user = text(members, "user_code");
			if (device.length() > MAXIMUM_DEVICE_CODE_LENGTH || user.length() > MAXIMUM_USER_CODE_LENGTH
					|| !user.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)) throw malformed();
			String uriText;
			if (client.usesGoogleDeviceAuthorizationCompatibility() && members.containsKey("verification_url")) {
				uriText = text(members, "verification_url");
				if (members.containsKey("verification_uri") && !uriText.equals(text(members, "verification_uri"))) throw malformed();
			} else {
				uriText = text(members, "verification_uri");
			}
			URI uri = verificationUri(client, uriText);
			URI complete = members.containsKey("verification_uri_complete")
					? verificationUri(client, text(members, "verification_uri_complete")) : null;
			Duration lifetime = seconds(members.get("expires_in"));
			if (lifetime.compareTo(MAXIMUM_LIFETIME) > 0) lifetime = MAXIMUM_LIFETIME;
			Duration interval = members.containsKey("interval") ? seconds(members.get("interval")) : Duration.ofSeconds(5);
			return new DeviceAuthorization(client, metadata, scopes, device, user, uri, complete,
					lifetime, interval, start, System::nanoTime);
		} catch (JsonParseException | ArithmeticException | IllegalArgumentException invalid) {
			throw malformed();
		} finally {
			Arrays.fill(body, (byte) 0);
		}
	}

	private static @NonNull OAuthResponseException malformed() {
		return OAuthResponseException.fromReason(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED);
	}
	private static @NonNull String text(@NonNull Map<@NonNull String, @NonNull JsonValue> members, @NonNull String key) {
		if (!(members.get(key) instanceof JsonString value) || value.getValue().isEmpty()) throw malformed();
		return value.getValue();
	}
	private static @NonNull Duration seconds(@Nullable JsonValue value) {
		if (!(value instanceof JsonNumber number)) throw malformed();
		int seconds = number.getValue().intValueExact();
		if (seconds < 1) throw malformed();
		return Duration.ofSeconds(seconds);
	}
	private static @NonNull URI verificationUri(@NonNull OAuthClient client, @NonNull String text) {
		if (text.length() > MAXIMUM_URI_LENGTH) throw malformed();
		URI uri = URI.create(text);
		var settings = client.resourceSettings();
		// A fragment may carry client-side UI state. A browser never sends it to the server.
		int fragment = text.indexOf('#');
		URI destination = fragment < 0 ? uri : URI.create(text.substring(0, fragment));
		if (!UriChecks.isPermitted(destination, settings.policy(), settings.allowLoopback())) throw malformed();
		return uri;
	}

	/** Returns the user-facing code to display alongside the verification URI.
	 * @return user code
	 * @since 1.1.0
	 */
	public @NonNull String getUserCode() { return this.userCode; }
	/** Returns the page where the user enters the displayed code.
	 * @return verification URI
	 * @since 1.1.0
	 */
	public @NonNull URI getVerificationUri() { return this.verificationUri; }
	/** Returns the optional URI with the code embedded, suitable for a QR code. Display the user code too.
	 * @return complete verification URI when advertised
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getVerificationUriComplete() {
		return Optional.ofNullable(this.verificationUriComplete);
	}

	/** Cancels locally. An already submitted request may complete at the provider; a cancelled handle
	 * releases no credentials from that request. Repeated calls have no effect.
	 * @since 1.1.0
	 */
	public void cancel() {
		this.lock.lock();
		try { if (this.closed == null) close(DeviceTokenPollResult.Reason.CANCELLED); }
		finally { this.lock.unlock(); }
	}

	/**
	 * Makes at most one token request. When polling can continue, the retryable result carries
	 * the reason and a delay bounded by the remaining grant lifetime. Early and concurrent calls
	 * send no additional token request. A pending, slow-down, denied or expired answer is recognized on HTTP 200
	 * and on every 4xx status, because providers differ in the status they send. Any other error at those statuses
	 * rejects the grant, except one that reports a temporary condition. A response with an error member
	 * never releases credentials; on HTTP 200, an error beside a token is malformed and finishes the grant.
	 * Each slow-down response adds five seconds to the provider's minimum interval. A network failure after
	 * submission doubles the polling interval until the next pending or slow-down response. Interruption throws an
	 * exception and preserves the thread's interrupt status. An interruption after submission closes the grant.
	 * @return the poll outcome
	 * @since 1.1.0
	 */
	@CheckReturnValue
	public @NonNull DeviceTokenPollResult pollResult() {
		return pollWithProfile(null, Set.of());
	}

	@NonNull DeviceTokenPollResult pollWithProfile(OidcTransactionAccess.@Nullable DevicePoll oidc, @NonNull Set<@NonNull JwsAlgorithm> hmac) {
		String code;
		Duration remaining;
		this.lock.lock();
		try {
			long now = this.ticker.getAsLong();
			remaining = Duration.ofNanos(this.lifetime - (now - this.start));
			DeviceTokenPollResult.Closed terminal = terminal(now);
			if (terminal != null) return terminal;
			long delay = this.nextDelay - (now - this.lastPoll);
			if (this.inFlight) return retryable(DeviceTokenPollResult.RetryReason.POLL_IN_PROGRESS, this.interval, now);
			if (delay > 0) return retryable(DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, delay, now);
			code = java.util.Objects.requireNonNull(this.deviceCode);
			this.inFlight = true;
			this.submitted = false;
		} finally { this.lock.unlock(); }

		try {
			Deadline deadline = this.client.devicePollDeadline(remaining);
			TokenEndpointPayload payload;
			try {
				payload = this.client.pollDevicePayload(this.metadata, code, this.scopes, deadline, this::submitIfActive, this, oidc, hmac);
			} catch (RuntimeException failure) {
				return handlePollFailure(failure);
			}
			// A successful exchange consumes the device code, even if validation later fails.
			TokenResponse tokens;
			try {
				ClientAssertionPreparation.checkActive(deadline);
				tokens = oidc == null ? payload.toTokenResponse() : oidc.validate(payload.oidcCompletion(), deadline);
				ClientAssertionPreparation.checkActive(deadline);
			} catch (RuntimeException failure) {
				DeviceTokenPollResult.Closed terminal = finishPoll();
				if (terminal != null) return terminal;
				throw failure;
			}
			DeviceTokenPollResult.Closed terminal = finishPoll();
			return terminal == null ? new DeviceTokenPollResult.Succeeded(tokens) : terminal;
		} finally {
			this.lock.lock();
			try { this.inFlight = false; }
			finally { this.lock.unlock(); }
		}
	}

	/** Atomically closes the grant and reports whether cancellation or expiration won. */
	private DeviceTokenPollResult.@Nullable Closed finishPoll() {
		this.lock.lock();
		try {
			DeviceTokenPollResult.Closed terminal = terminal(this.ticker.getAsLong());
			if (terminal == null) close(DeviceTokenPollResult.Reason.FINISHED);
			return terminal;
		} finally { this.lock.unlock(); }
	}

	private @NonNull DeviceTokenPollResult handlePollFailure(@NonNull RuntimeException failure) {
		this.lock.lock();
		try {
			long now = this.ticker.getAsLong();
			DeviceTokenPollResult.Closed terminal = terminal(now);
			if (terminal != null) return terminal;

			if (!this.submitted && failure instanceof OAuthTransportException interrupted
					&& interrupted.getReason() == OAuthException.Reason.INTERRUPTED) throw interrupted;
			if (!this.submitted && failure instanceof OAuthConfigurationException configuration) {
				if (configuration.getReason() == OAuthException.Reason.CLOCK_UNAVAILABLE)
					return scheduleRetry(DeviceTokenPollResult.RetryReason.CLOCK_UNAVAILABLE, this.interval, now);
				if (configuration.getReason() == OAuthException.Reason.CLIENT_ASSERTION_KEY_UNAVAILABLE
						|| configuration.getReason() == OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE
						|| configuration.getReason() == OAuthException.Reason.CLIENT_ASSERTION_EXPIRED)
					return scheduleRetry(DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE, this.interval, now);
			}

			// An ID token's signing keys are loaded before submission, so the device code is still unused.
			if (!this.submitted && failure instanceof JwksUnavailableException keys) {
				if (keys.getReason() == JwksUnavailableException.Reason.INTERRUPTED) throw keys;
				if (keys.isTemporaryCondition())
					return scheduleRetry(DeviceTokenPollResult.RetryReason.SIGNING_KEYS_UNAVAILABLE, this.interval, now);
			}

			// Discovery applies its own shared cooldown before allowing another metadata fetch.
			if (failure instanceof OAuthErrorResponseException metadata && metadata.isTemporaryMetadataFailure())
				return scheduleRetry(DeviceTokenPollResult.RetryReason.DISCOVERY_UNAVAILABLE, this.interval, now);
			if (failure instanceof OAuthTransportException transport && transport.getReason() == OAuthException.Reason.ATTEMPT_LIMIT)
				return scheduleRetry(DeviceTokenPollResult.RetryReason.DISCOVERY_ATTEMPT_LIMIT, this.interval, now);
			if (failure instanceof OAuthErrorResponseException response) {
				String code = response.getErrorCode().orElse("");
				// Microsoft Entra uses authorization_declined when the user denies the device request.
				OAuthEndpointError error = "authorization_declined".equals(code)
						? OAuthEndpointError.ACCESS_DENIED : OAuthEndpointError.fromWireValue(code);
				boolean deviceOutcome = isDeviceOutcomeStatus(response.getStatus());
				if (this.submitted && this.deferredNonce != null && error == OAuthEndpointError.USE_DPOP_NONCE) {
					Duration retry = response.getRetryAfter().orElse(Duration.ZERO);
					long delay = retry.compareTo(Duration.ofNanos(this.lifetime)) >= 0 ? this.lifetime : retry.toNanos();
					return scheduleRetry(DeviceTokenPollResult.RetryReason.USE_DPOP_NONCE, Math.max(this.interval, delay), now);
				}
				if (deviceOutcome && (error == OAuthEndpointError.AUTHORIZATION_PENDING || error == OAuthEndpointError.SLOW_DOWN)) {
					DeviceTokenPollResult.RetryReason reason = DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING;
					if (error == OAuthEndpointError.SLOW_DOWN) {
						reason = DeviceTokenPollResult.RetryReason.SLOW_DOWN;
						this.providerInterval = Math.min(this.lifetime, this.providerInterval + Duration.ofSeconds(5).toNanos());
					}
					// A valid poll response ends transport backoff, preserving every provider slow_down.
					this.interval = this.providerInterval;
					Duration retryAfter = response.getRetryAfter().orElse(Duration.ZERO);
					long delay = retryAfter.compareTo(Duration.ofNanos(this.lifetime)) >= 0 ? this.lifetime : retryAfter.toNanos();
					return scheduleRetry(reason, Math.max(this.interval, delay), now);
				}
				if (deviceOutcome && error == OAuthEndpointError.EXPIRED_TOKEN)
					return close(DeviceTokenPollResult.Reason.EXPIRED);
				close(DeviceTokenPollResult.Reason.FINISHED);
				if (response.isEndpointRejection() || (deviceOutcome && error == OAuthEndpointError.ACCESS_DENIED))
					return new DeviceTokenPollResult.Rejected(error);
				throw response;
			}
			if (failure instanceof OAuthTransportException transport && transport.getReason() == OAuthException.Reason.NETWORK_FAILURE) {
				if (this.submitted) this.interval = Math.min(this.lifetime, this.interval * 2);
				return scheduleRetry(DeviceTokenPollResult.RetryReason.NETWORK_FAILURE, this.interval, now);
			}
			close(DeviceTokenPollResult.Reason.FINISHED);
			throw failure;
		} finally { this.lock.unlock(); }
	}

	/**
	 * Whether a recognized device-grant error code decides the poll at this status. RFC 8628 section 3.5 uses HTTP 400,
	 * but GitHub answers 200, and Auth0 and Google use 403, 428 and 429. A server error never carries a grant outcome.
	 */
	private static boolean isDeviceOutcomeStatus(int status) {
		return status == 200 || (status >= 400 && status < 500);
	}

	private <T> @Nullable T submitIfActive(@NonNull Supplier<@NonNull T> send) {
		this.lock.lock();
		try {
			if (terminal(this.ticker.getAsLong()) != null || Thread.currentThread().isInterrupted()) return null;
			// Order cancellation against submission itself. The response wait runs outside this lock.
			this.submitted = true;
			this.nonceSubmitted = this.deferredNonce != null;
			this.deferredNonce = null;
			return send.get();
		} finally { this.lock.unlock(); }
	}

	/** Called before the grant is published. The first interval begins when the instructions are parsed. */
	boolean canStartPolling() {
		return !expiredAt(this.ticker.getAsLong()) && this.interval < this.lifetime - (this.lastPoll - this.start);
	}

	private boolean expiredAt(long now) { return now - this.start >= this.lifetime; }

	private DeviceTokenPollResult.@Nullable Closed terminal(long now) {
		if (this.closed == null && expiredAt(now))
			return close(DeviceTokenPollResult.Reason.EXPIRED);
		return this.closed;
	}
	private DeviceTokenPollResult.@NonNull Closed close(DeviceTokenPollResult.@NonNull Reason reason) {
		this.deviceCode = null;
		this.deferredNonce = null;
		this.closed = new DeviceTokenPollResult.Closed(reason);
		return this.closed;
	}
	private DeviceTokenPollResult.@NonNull Retryable scheduleRetry(DeviceTokenPollResult.@NonNull RetryReason reason,
			long delay, long now) {
		this.lastPoll = now;
		this.nextDelay = delay;
		return retryable(reason, delay, now);
	}

	private DeviceTokenPollResult.@NonNull Retryable retryable(DeviceTokenPollResult.@NonNull RetryReason reason,
			long delay, long now) {
		return new DeviceTokenPollResult.Retryable(reason, Duration.ofNanos(Math.min(delay, this.lifetime - (now - this.start))));
	}

	/** Returns a redacted description.
	 * @return redacted description
	 * @since 1.1.0
	 */
	@Override public @NonNull String toString() { return "DeviceAuthorization{data=<redacted>}"; }
}
