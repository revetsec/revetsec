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

package com.revetsec.testkit;

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import java.util.Map;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Collections;
import com.revetsec.scim.ScimResponse;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.NotThreadSafe;
import java.util.Optional;

/** An in-process response, preserving raw evidence even when a check of its ETag fails.
 * @since 1.3.0
 */
@Immutable
public final class ScimTestResponse {
	private final int status;
	private final @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers;
	private final byte @NonNull [] body;

	private ScimTestResponse(@NonNull Builder builder) {
		this.status = builder.status;
		this.headers = builder.headers;
		this.body = builder.body.clone();
	}

	/** Preserves a complete SCIM response.
	 * @param response application output
	 * @return a raw reply
	 * @since 1.3.0
	 */
	public static @NonNull ScimTestResponse fromResponse(@NonNull ScimResponse response) {
		return withStatusCode(response.getStatusCode()).headers(response.getHeaders()).body(response.toHttpBodyWithPersonalData()).build();
	}

	/** Starts an application adapter response.
	 * @param statusCode HTTP status between 100 and 599
	 * @return a new builder
	 * @since 1.3.0
	 */
	public static @NonNull Builder withStatusCode(@NonNull Integer statusCode) {
		if (statusCode < 100 || statusCode > 599) throw new IllegalArgumentException("Invalid HTTP status.");
		return new Builder(statusCode);
	}

	/** Returns the HTTP status code.
	 * @return the HTTP status code
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Integer getStatusCode() { return this.status; }

	/** Returns all header occurrences.
	 * @return all header occurrences
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> getHeaders() { return this.headers; }

	/** Copies the body. It can contain personal information.
	 * @return a defensive copy
	 * @since 1.3.0
	 */
	@CheckReturnValue public byte @NonNull [] toHttpBodyWithPersonalData() { return this.body.clone(); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "ScimTestResponse{<redacted>}"; }

	static @NonNull String tag(@NonNull String tag) {
		int start = tag.startsWith("W/") ? 2 : 0;
		if (tag.length() > 8192 || tag.length() < start + 2 || tag.charAt(start) != '"' || !tag.endsWith("\""))
			throw new IllegalArgumentException("Invalid entity tag.");
		for (int i = start + 1; i < tag.length() - 1; i++) {
			char c = tag.charAt(i);
			if (c < 33 || c == '"' || c == 127 || c > 255) throw new IllegalArgumentException("Invalid entity tag.");
		}
		return tag;
	}

	/** Reads one unambiguous entity tag without stripping its weak prefix or quotes.
	 * @return the complete spelling, empty only for an absent header
	 * @throws IllegalStateException for a malformed or repeated field
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull String> getEntityTag() {
		String found = null;
		for (var header : this.headers.entrySet()) {
			if (!header.getKey().equalsIgnoreCase("ETag")) continue;
			if (found != null || header.getValue().size() != 1) throw new IllegalStateException("Expected a single entity tag.");
			try { found = tag(header.getValue().get(0)); }
			catch (IllegalArgumentException invalid) { throw new IllegalStateException("Malformed entity tag."); }
		}
		return Optional.ofNullable(found);
	}

	/** Copies an application adapter's raw reply.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final int status;
		private @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers = Map.of();
		private byte @NonNull [] body = new byte[0];

		private Builder(int status) { this.status = status; }

		/** Replaces all headers including repeated occurrences.
		 * @param value raw field values up to 16 KiB or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder headers(@Nullable Map<@NonNull String, @NonNull List<@NonNull String>> value) {
			Map<String, List<String>> copy = new LinkedHashMap<>();
			long bytes = 0;
			if (value != null) for (var header : value.entrySet()) {
				String name = header.getKey();
				bytes += name.length() + 2L;
				if (bytes > 16_384) throw new IllegalArgumentException("Oversized headers.");
				for (String item : header.getValue()) {
					bytes += item.length() + 2L;
					if (bytes > 16_384) throw new IllegalArgumentException("Oversized headers.");
				}
				copy.put(name, List.copyOf(header.getValue()));
			}
			this.headers = Collections.unmodifiableMap(copy);
			return this;
		}

		/** Copies the response bytes.
		 * @param value raw data up to 8 MiB or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder body(byte @Nullable [] value) {
			if (value != null && value.length > 8_388_608) throw new IllegalArgumentException("Oversized response body.");
			this.body = value == null ? new byte[0] : value.clone();
			return this;
		}

		/** Builds a raw reply.
		 * @return the immutable response
		 * @since 1.3.0
		 */
		public @NonNull ScimTestResponse build() { return new ScimTestResponse(this); }
	}
}
