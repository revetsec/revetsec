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
import java.net.URI;

/** One in-process provisioning request. Avoid logging the URI, headers and body.
 * @since 1.3.0
 */
@Immutable
public final class ScimTestRequest {
	private final @NonNull String method;
	private final @NonNull URI uri;
	private final @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers;
	private final byte @NonNull [] body;

	ScimTestRequest(@NonNull String method, @NonNull URI uri, @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers,
			byte @NonNull [] body) {
		this.method = method;
		this.uri = uri;
		this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
		this.body = body.clone();
	}

	/** Returns the HTTP method.
	 * @return the HTTP method
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getMethod() { return this.method; }

	/** Returns the complete request URI.
	 * @return the complete request URI
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull URI getUri() { return this.uri; }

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
	@Override public final @NonNull String toString() { return "ScimTestRequest{<redacted>}"; }
}
