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

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * The parameters of a query or an {@code application/x-www-form-urlencoded} body. Failure messages name a parameter
 * and never show a value.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Immutable
final class RequestParameters {
	private final @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> values;

	private RequestParameters(@NonNull Map<@NonNull String, @NonNull List<@NonNull String>> values) {
		this.values = values;
	}

	/**
	 * Parses form-encoded text.
	 *
	 * @throws IllegalArgumentException if a percent escape is malformed
	 */
	static @NonNull RequestParameters fromEncodedForm(@NonNull String encoded) {
		Map<String, List<String>> values = new LinkedHashMap<>();
		for (String pair : encoded.split("&")) {
			if (pair.isEmpty())
				continue;
			int equals = pair.indexOf('=');
			String name = decode(equals < 0 ? pair : pair.substring(0, equals));
			String value = equals < 0 ? "" : decode(pair.substring(equals + 1));
			values.computeIfAbsent(name, ignored -> new ArrayList<>()).add(value);
		}
		return new RequestParameters(values);
	}

	static @NonNull String toEncodedForm(@NonNull Map<@NonNull String, @NonNull String> parameters) {
		List<String> pairs = new ArrayList<>();
		parameters.forEach((name, value) -> pairs.add(encode(name) + "=" + encode(value)));
		return String.join("&", pairs);
	}

	static @NonNull String decode(@NonNull String encoded) {
		try {
			return URLDecoder.decode(encoded, StandardCharsets.UTF_8);
		} catch (IllegalArgumentException malformed) {
			// The JDK's message repeats the input.
			throw new IllegalArgumentException("A request parameter is not valid form encoding.");
		}
	}

	private static @NonNull String encode(@NonNull String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	/**
	 * The parameter's only value, or empty if it is absent or empty (RFC 6749 section 3.1).
	 *
	 * @throws IllegalArgumentException if the parameter is repeated
	 */
	@NonNull Optional<@NonNull String> find(@NonNull String name) {
		List<String> found = findAll(name);
		if (found.size() > 1)
			throw new IllegalArgumentException("The request repeats the " + name + " parameter.");
		return found.stream().filter(value -> !value.isEmpty()).findFirst();
	}

	/**
	 * The parameter's only value.
	 *
	 * @throws IllegalArgumentException if the parameter is absent, empty or repeated
	 */
	@NonNull String require(@NonNull String name) {
		return find(name).orElseThrow(() ->
				new IllegalArgumentException("The request has no " + name + " parameter."));
	}

	/**
	 * Every value of a parameter that may be repeated, such as {@code resource} (RFC 8707).
	 */
	@NonNull List<@NonNull String> findAll(@NonNull String name) {
		return List.copyOf(this.values.getOrDefault(requireNonNull(name), List.of()));
	}

	@NonNull RequestParameters withParameter(@NonNull String name, @NonNull String value) {
		Map<String, List<String>> changed = new LinkedHashMap<>(this.values);
		changed.put(name, List.of(value));
		return new RequestParameters(changed);
	}

	@Override
	public @NonNull String toString() {
		return "RequestParameters{<redacted>}";
	}
}
