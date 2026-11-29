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

import com.revetsec.internal.Limits;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;

/** Reads an RFC 9126 section 2.2 response. The request URI is an opaque reference for the browser redirect. */
record PushedAuthorizationResponse(@NonNull String requestUri, @NonNull Duration lifetime, long submitted) {

	static @NonNull PushedAuthorizationResponse parse(@NonNull RawResponse response, long submitted) {
		if (response.status() != 201) throw malformed();
		byte[] body = response.body();
		try {
			JsonValue json = JsonCodec.parse(body, JsonLimits.protocolDocument(Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue()));
			if (!(json instanceof JsonObject object)) throw malformed();
			Map<String, JsonValue> members = object.getMembers();
			if (members.containsKey("error") || !(members.get("request_uri") instanceof JsonString reference)
					|| !(members.get("expires_in") instanceof JsonNumber lifetime))
				throw malformed();
			long seconds = lifetime.getValue().longValueExact();
			if (seconds <= 0) throw malformed();
			String value = reference.getValue();
			if (value.length() > 8192 || !value.chars().allMatch(c -> c <= 0x7f) || !URI.create(value).isAbsolute())
				throw malformed();
			return new PushedAuthorizationResponse(value, Duration.ofSeconds(seconds), submitted);
		} catch (JsonParseException | IllegalArgumentException | ArithmeticException invalid) {
			throw malformed();
		} finally {
			Arrays.fill(body, (byte) 0);
		}
	}

	@NonNull Duration remainingLifetime() {
		Duration elapsed = Duration.ofNanos(System.nanoTime() - this.submitted);
		return elapsed.compareTo(this.lifetime) >= 0 ? Duration.ZERO : this.lifetime.minus(elapsed);
	}

	void requireFresh() {
		if (remainingLifetime().isZero())
			throw OAuthValidationException.fromReason(OAuthException.Reason.PUSHED_AUTHORIZATION_REQUEST_EXPIRED);
	}

	@Override public @NonNull String toString() { return "PushedAuthorizationResponse{uri=<redacted>}"; }

	private static @NonNull OAuthResponseException malformed() {
		return OAuthResponseException.fromReason(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED);
	}
}
