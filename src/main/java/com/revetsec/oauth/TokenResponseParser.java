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
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.internal.oauth.OAuthClock;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/** Strict token JSON interpretation. Response bytes are cleared after parsing. */
@ThreadSafe
final class TokenResponseParser {
	private static final Set<String> SENSITIVE = Set.of("access_token", "token_type", "expires_in",
			"refresh_token", "scope", "id_token", "error", "error_description", "error_uri");
	private static final int MAXIMUM_CLAIMS_CHALLENGE_LENGTH = 8_192;
	private static final Set<String> CREDENTIALS = Set.of("access_token", "refresh_token", "id_token", "device_code");
	private static final Set<String> SUCCESS_FIELDS = Set.of("token_type", "expires_in", "scope", "request_uri", "issued_token_type");

	private TokenResponseParser() {
	}

	static @NonNull TokenResponse parse(@NonNull RawResponse response, @NonNull Instant requestStartedAt, @Nullable Set<@NonNull String> requestedScopes) {
		return parsePayload(response, requestStartedAt, System.nanoTime(), requestedScopes, () -> requestStartedAt).toTokenResponse();
	}

	static @NonNull TokenEndpointPayload parsePayload(@NonNull RawResponse response, @NonNull Instant requestStartedAt, long requestStartNanos,
			@Nullable Set<@NonNull String> requestedScopes, @NonNull Supplier<@NonNull Instant> dateReference) {
		int status = response.status();
		if (status != 200) throw error(response, dateReference);
		byte[] body = response.body();
		try {
			JsonObject object = null;
			if (body.length > 0) {
				try {
					JsonValue parsed = JsonCodec.parse(body, JsonLimits.protocolDocument(
							Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue()));
					if (parsed instanceof JsonObject parsedObject)
						object = parsedObject;
				} catch (JsonParseException ignored) {
					// An unsuccessful endpoint may send arbitrary error text; its status remains available.
				}
			}
			if (object == null)
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			Map<String, JsonValue> members = object.getMembers();
			if (members.containsKey("error")) {
				OAuthErrorResponseException error = errorSentWithSuccess(members, response, dateReference);
				throw error != null ? error : OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			}
			String value = requiredString(members, "access_token");
			if (!isVisibleAscii(value))
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			String tokenType = requiredString(members, "token_type");
			Instant expiresAt = members.containsKey("expires_in")
					? expiry(requestStartedAt, members.get("expires_in")) : null;
			String refreshToken = members.containsKey("refresh_token")
					? requiredString(members, "refresh_token") : null;
			String idToken = members.get("id_token") instanceof JsonString idTokenValue
					? idTokenValue.getValue() : null;
			List<String> granted = members.containsKey("scope") ? scopeTokens(members.get("scope")) : null;
			String scope = granted == null ? null : String.join(" ", granted);
			Set<String> scopes = granted == null ? requestedScopes : Set.copyOf(granted);
			Map<String, JsonValue> safe = new LinkedHashMap<>();
			members.forEach((name, member) -> {
				if (!SENSITIVE.contains(name)) safe.put(name, member);
			});
			return new TokenEndpointPayload(value, tokenType, expiresAt, refreshToken, idToken, members.containsKey("id_token"),
					scope, scopes, requestStartedAt, requestStartNanos, JsonObject.fromMembers(safe));
		} finally {
			Arrays.fill(body, (byte) 0);
		}
	}

	/** A retry needs a complete error object with no conflicting credentials or success parameters. */
	static boolean explicitNonceRefusal(@NonNull RawResponse response) {
		if (response.status() != 400 || response.errorBodyDropped()) return false;
		byte[] body = response.body();
		try {
			if (!(JsonCodec.parse(body, JsonLimits.protocolDocument(Limits.HTTP_ERROR_BODY_SIZE.getDefaultIntValue()))
					instanceof JsonObject object)) return false;
			Map<String, JsonValue> members = object.getMembers();
			if (!(members.get("error") instanceof JsonString code) || !"use_dpop_nonce".equals(code.getValue())) return false;
			// RFC 9449 section 8 permits extensions. Even a null credential or success
			// field makes the refusal ambiguous, so never repeat such a request.
			for (var member : members.entrySet()) {
				String name = member.getKey();
				if (CREDENTIALS.contains(name) || SUCCESS_FIELDS.contains(name)) return false;
				if ((name.equals("error_description") || name.equals("error_uri")) && !(member.getValue() instanceof JsonString))
					return false;
			}
			return true;
		} catch (JsonParseException malformed) {
			return false;
		} finally {
			Arrays.fill(body, (byte) 0);
		}
	}

	static @NonNull OAuthErrorResponseException error(@NonNull RawResponse response, @NonNull Supplier<@NonNull Instant> dateReference) {
		return error(response, dateReference, false);
	}

	static @NonNull OAuthErrorResponseException error(@NonNull RawResponse response, @NonNull Supplier<@NonNull Instant> dateReference,
			boolean googleDeviceAuthorization) {
		if (response.status() == 200)
			throw new IllegalArgumentException("An endpoint error requires a non-200 status.");
		byte[] body = response.body();
		try {
			String code = "";
			String claims = null;
			if (body.length > 0) {
				try {
					JsonValue parsed = JsonCodec.parse(body,
							JsonLimits.protocolDocument(Limits.HTTP_ERROR_BODY_SIZE.getDefaultIntValue()));
					if (parsed instanceof JsonObject object) {
						if (googleDeviceAuthorization && response.status() == 403 && !object.getMembers().containsKey("error")
								&& object.getMembers().get("error_code") instanceof JsonString quota
								&& "rate_limit_exceeded".equals(quota.getValue()))
							return OAuthErrorResponseException.fromGoogleDeviceQuota(OAuthClock.retryAfter(response, dateReference));
						code = safeErrorString(object);
						claims = claimsChallenge(object.getMembers(), code);
					}
				} catch (JsonParseException ignored) {
					// A failed endpoint may return arbitrary error text.
				}
			}
			return OAuthErrorResponseException.fromResponse(response.status(), code,
					OAuthClock.retryAfter(response, dateReference), claims);
		} finally {
			Arrays.fill(body, (byte) 0);
		}
	}

	/**
	 * Interprets an OAuth error sent with HTTP 200, as GitHub and Slack send theirs. Returns {@code null} when the body
	 * contradicts itself: the error is not a nonempty string, or a credential stands beside it.
	 */
	static @Nullable OAuthErrorResponseException errorSentWithSuccess(@NonNull Map<@NonNull String, @NonNull JsonValue> members,
			@NonNull RawResponse response, @NonNull Supplier<@NonNull Instant> dateReference) {
		if (!(members.get("error") instanceof JsonString error) || error.getValue().isEmpty()) return null;
		for (String credential : CREDENTIALS)
			if (!isAbsentOrEmpty(members.get(credential))) return null;
		return OAuthErrorResponseException.fromResponse(response.status(), error.getValue(),
				OAuthClock.retryAfter(response, dateReference), claimsChallenge(members, error.getValue()));
	}

	/**
	 * Keeps the claims that Microsoft Entra asks for beside {@code interaction_required}. Anything but one bounded JSON
	 * object in printable ASCII is dropped, which leaves the rejection itself unchanged.
	 */
	private static @Nullable String claimsChallenge(@NonNull Map<@NonNull String, @NonNull JsonValue> members, @NonNull String code) {
		if (!"interaction_required".equals(code) || !(members.get("claims") instanceof JsonString text)) return null;
		String claims = text.getValue();
		if (claims.length() > MAXIMUM_CLAIMS_CHALLENGE_LENGTH || !isVisibleAscii(claims)) return null;
		try {
			JsonValue parsed = JsonCodec.parse(claims.getBytes(StandardCharsets.US_ASCII),
					JsonLimits.protocolDocument(MAXIMUM_CLAIMS_CHALLENGE_LENGTH));
			return parsed instanceof JsonObject ? claims : null;
		} catch (JsonParseException malformed) {
			return null;
		}
	}

	/** Whether a member carries nothing: some providers send {@code null} or an empty string for a token they withhold. */
	private static boolean isAbsentOrEmpty(@Nullable JsonValue value) {
		return value == null || value instanceof JsonNull || (value instanceof JsonString text && text.getValue().isEmpty());
	}

	private static @NonNull String safeErrorString(@NonNull JsonObject object) {
		JsonValue error = object.getMembers().get("error");
		return error instanceof JsonString text ? text.getValue() : "";
	}

	private static @NonNull String requiredString(@NonNull Map<@NonNull String, @NonNull JsonValue> members, @NonNull String name) {
		JsonValue value = members.get(name);
		if (!(value instanceof JsonString text) || text.getValue().isEmpty())
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		return text.getValue();
	}

	private static boolean isVisibleAscii(@NonNull String value) {
		for (int index = 0; index < value.length(); index++) {
			char character = value.charAt(index);
			if (character < 0x20 || character > 0x7E) return false;
		}
		return true;
	}

	private static @NonNull Instant expiry(@NonNull Instant requestStartedAt, @NonNull JsonValue value) {
		String digits;
		if (value instanceof JsonString text) {
			digits = text.getValue();
		} else if (value instanceof JsonNumber number) {
			if (number.getValue().scale() != 0)
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			digits = number.toJson();
		} else {
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
		if (digits.isEmpty() || digits.length() > 19)
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		for (int i = 0; i < digits.length(); i++)
			if (digits.charAt(i) < '0' || digits.charAt(i) > '9')
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		try {
			return requestStartedAt.plusSeconds(Long.parseLong(digits));
		} catch (NumberFormatException | ArithmeticException | DateTimeException exception) {
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
	}

	/**
	 * Reads the scope member's tokens in the order the server sent them. RFC 6749 section 5.1 defines one
	 * space-separated string. GitHub Apps send an empty string, and Twitch sends an array with one token per element.
	 * An empty string or array grants nothing. It never falls back to the requested scopes.
	 */
	private static @NonNull List<@NonNull String> scopeTokens(@Nullable JsonValue value) {
		List<String> tokens = new ArrayList<>();
		if (value instanceof JsonString text) {
			if (!text.getValue().isEmpty()) tokens.addAll(List.of(text.getValue().split(" ", -1)));
		} else if (value instanceof JsonArray array) {
			for (JsonValue element : array.getElements()) {
				if (!(element instanceof JsonString token))
					throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
				tokens.add(token.getValue());
			}
		} else {
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
		Set<String> distinct = new HashSet<>();
		for (String token : tokens) {
			if (token.isEmpty() || token.chars().anyMatch(c -> c <= 0x20 || c == 0x22 || c == 0x5C || c >= 0x7F)
					|| !distinct.add(token))
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
		return tokens;
	}
}
