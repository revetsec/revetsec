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
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Small provisioning fixture. Dispatches once to the supplied in-process application route.
 * Supply tenant and authorization in the exchange. No network access, credentials or redirects.
 * @since 1.3.0
 */
@ThreadSafe
public final class ScimTestClient {
	private static final String MEDIA = "application/scim+json";
	private final @NonNull String users;
	private final @NonNull ScimTestExchange exchange;

	private ScimTestClient(@NonNull Builder builder) {
		this.users = builder.users;
		if (builder.exchange == null) throw new IllegalStateException("An in-process exchange is required.");
		this.exchange = builder.exchange;
	}

	/** Chooses an absolute HTTPS base with no user info, query or fragment.
	 * @param baseUri service base including the route prefix
	 * @return a fresh builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder withBaseUri(@NonNull URI baseUri) {
		if (!"https".equalsIgnoreCase(baseUri.getScheme()) || baseUri.getHost() == null
				|| baseUri.getRawUserInfo() != null || baseUri.getRawQuery() != null || baseUri.getRawFragment() != null
				|| baseUri.getPort() == 0 || baseUri.getPort() > 65535 || baseUri.getRawAuthority().endsWith(":")
				|| !baseUri.normalize().equals(baseUri) || baseUri.toString().length() > 2048 || baseUri.toASCIIString().length() > 2048)
			throw new IllegalArgumentException("Invalid SCIM service base.");
		for (String segment : baseUri.getPath().split("/")) {
			if (segment.equals(".") || segment.equals("..") || segment.indexOf('\\') >= 0)
				throw new IllegalArgumentException("Invalid service path.");
		}
		return new Builder(baseUri.toASCIIString() + (baseUri.getRawPath().endsWith("/") ? "" : "/") + "Users");
	}

	private static @NonNull String string(@NonNull String value) {
		if (value.isEmpty() || value.length() > 2048 || value.codePoints().anyMatch(Character::isISOControl)
				|| !StandardCharsets.UTF_8.newEncoder().canEncode(value)) throw new IllegalArgumentException("Invalid SCIM value.");
		return JsonString.fromValue(value).toJson();
	}

	private static @NonNull String encoded(@NonNull String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
	}

	private static @NonNull String segment(@NonNull String id) {
		string(id);
		if (id.length() > 1024 || id.equals(".") || id.equals("..") || id.isBlank() || id.chars().anyMatch(c -> "/\\%?#;".indexOf(c) >= 0))
			throw new IllegalArgumentException("Invalid SCIM identifier.");
		return "/" + encoded(id);
	}

	private @NonNull ScimTestResponse send(@NonNull String method, @NonNull String suffix, @Nullable String version,
			@Nullable String payload) {
		Map<String, List<String>> fields = new LinkedHashMap<>();
		fields.put("Accept", List.of(MEDIA));
		if (version != null) fields.put("If-Match", List.of(ScimTestResponse.tag(version)));
		if (payload != null) fields.put("Content-Type", List.of(MEDIA));
		byte[] body = payload == null ? new byte[0] : payload.getBytes(StandardCharsets.UTF_8);
		if (body.length > 1_048_576) throw new IllegalArgumentException("Oversized SCIM body.");
		return Objects.requireNonNull(this.exchange.exchange(new ScimTestRequest(method, URI.create(this.users + suffix), fields, body)));
	}

	/** Creates a core User with explicit active status.
	 * @param userName login name
	 * @param externalId identifier in the provisioning system
	 * @return the complete reply
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull ScimTestResponse postUser(@NonNull String userName, @NonNull String externalId) {
		return send("POST", "", null, "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":"
				+ string(userName) + ",\"externalId\":" + string(externalId) + ",\"active\":true}");
	}

	/** Retrieves one server-assigned ID without interpreting the reply.
	 * @param id resource identifier
	 * @return the complete reply
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull ScimTestResponse getUser(@NonNull String id) {
		return send("GET", segment(id), null, null);
	}

	/** Searches one page using an exact userName filter.
	 * @param userName exact name
	 * @param startIndex one-based index
	 * @param count maximum results from zero to 1000
	 * @return the complete reply
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull ScimTestResponse findUsersByUserName(@NonNull String userName,
			@NonNull Integer startIndex, @NonNull Integer count) {
		if (startIndex < 1 || count < 0 || count > 1000) throw new IllegalArgumentException("Invalid page bounds.");
		String filter = "userName eq " + string(userName);
		if (filter.length() > 4096) throw new IllegalArgumentException("Oversized filter.");
		String query = "?filter=" + encoded(filter) + "&startIndex=" + startIndex + "&count=" + count;
		if (query.length() > 32768) throw new IllegalArgumentException("Oversized query.");
		return send("GET", query, null, null);
	}

	/** Replaces only active using a caller-selected version. Never repeats on a precondition failure.
	 * @param id server-assigned identifier
	 * @param active new status
	 * @param expectedVersion one entity tag with its exact quotes and optional weak prefix
	 * @return the complete reply
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull ScimTestResponse setUserActive(@NonNull String id, @NonNull Boolean active, @NonNull String expectedVersion) {
		return send("PATCH", segment(id), Objects.requireNonNull(expectedVersion),
				"{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":"
						+ Objects.requireNonNull(active) + "}]}");
	}

	/** Redacts service configuration.
	 * @return a fixed description
	 * @since 1.3.0
	 */
	@Override public @NonNull String toString() { return "ScimTestClient{<redacted>}"; }

	/** Supplies the test's application exchange.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @NonNull String users;
		private @Nullable ScimTestExchange exchange;
		private Builder(@NonNull String users) { this.users = users; }

		/** Sets the application route.
		 * @param value exchange or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder exchange(@Nullable ScimTestExchange value) { this.exchange = value; return this; }

		/** Creates the client without dispatching.
		 * @return the test client
		 * @since 1.3.0
		 */
		public @NonNull ScimTestClient build() { return new ScimTestClient(this); }
	}
}
