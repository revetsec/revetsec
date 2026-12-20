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
package com.revetsec.testing;

import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * One JSON object of a provider sample. It remembers which members a test has read, so {@link #getUnreadMembers()}
 * exposes a misspelled setting or an expectation that nothing checks.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @see ProviderSamples
 */
@NotThreadSafe
public final class SampleObject {
	private final String path;
	private final JsonObject json;
	private final Set<String> read = new LinkedHashSet<>();
	private final List<SampleObject> children = new ArrayList<>();

	SampleObject(@NonNull String path, @NonNull JsonObject json) {
		this.path = requireNonNull(path);
		this.json = requireNonNull(json);
	}

	/**
	 * A member's value, when the member is present.
	 *
	 * @param name the member name
	 * @return the value as it stands in the file
	 */
	public @NonNull Optional<@NonNull JsonValue> find(@NonNull String name) {
		this.read.add(requireNonNull(name));
		return this.json.find(name);
	}

	/**
	 * Whether a member is present.
	 *
	 * @param name the member name
	 * @return {@code true} if it is, whatever its value
	 */
	public @NonNull Boolean has(@NonNull String name) {
		return find(name).isPresent();
	}

	/**
	 * A required string member.
	 *
	 * @param name the member name
	 * @return its value
	 */
	public @NonNull String getText(@NonNull String name) {
		return ((JsonString) get(name)).getValue();
	}

	/**
	 * An array of strings.
	 *
	 * @param name the member name
	 * @return its elements, or an empty list when the member is absent
	 */
	public @NonNull List<@NonNull String> getTexts(@NonNull String name) {
		return find(name).map(value -> ((JsonArray) value).getElements().stream()
				.map(element -> ((JsonString) element).getValue()).toList()).orElse(List.of());
	}

	/**
	 * An object whose values are strings.
	 *
	 * @param name the member name
	 * @return its members in order, or an empty map when the member is absent
	 */
	public @NonNull Map<@NonNull String, @NonNull String> getTextMap(@NonNull String name) {
		Map<String, String> result = new LinkedHashMap<>();
		find(name).ifPresent(value -> ((JsonObject) value).getMembers()
				.forEach((key, text) -> result.put(key, ((JsonString) text).getValue())));
		return result;
	}

	/**
	 * A boolean setting.
	 *
	 * @param name the member name
	 * @return its value, or {@code false} when the member is absent
	 */
	public @NonNull Boolean isSet(@NonNull String name) {
		return find(name).map(value -> ((JsonBoolean) value).getValue()).orElse(false);
	}

	/**
	 * A required object, returned as JSON for use in a message.
	 *
	 * @param name the member name
	 * @return the object
	 */
	public @NonNull JsonObject getJson(@NonNull String name) {
		return (JsonObject) get(name);
	}

	/**
	 * A required object whose members the test reads one by one.
	 *
	 * @param name the member name
	 * @return the object
	 */
	public @NonNull SampleObject getObject(@NonNull String name) {
		SampleObject result = new SampleObject(this.path + "." + name, getJson(name));
		this.children.add(result);
		return result;
	}

	/**
	 * An array of objects whose members the test reads one by one.
	 *
	 * @param name the member name
	 * @return the objects, or an empty list when the member is absent
	 */
	public @NonNull List<@NonNull SampleObject> getObjects(@NonNull String name) {
		List<SampleObject> result = new ArrayList<>();
		find(name).ifPresent(value -> ((JsonArray) value).getElements().forEach(element -> result.add(
				new SampleObject(this.path + "." + name + "[" + result.size() + "]", (JsonObject) element))));
		this.children.addAll(result);
		return result;
	}

	/**
	 * Answers requests for {@code uri} with this object, which describes an HTTP response: {@code status}, and optional
	 * {@code contentType}, {@code headers} and {@code body}. A string body is sent as it is, any other value as JSON.
	 *
	 * @param http the client that answers
	 * @param uri  the request URI
	 */
	public void respond(@NonNull CannedHttpClient http, @NonNull URI uri) {
		Map<String, String> headers = new LinkedHashMap<>(getTextMap("headers"));
		if (has("contentType"))
			headers.put("Content-Type", getText("contentType"));
		String body = find("body").map(value -> value instanceof JsonString text ? text.getValue() : value.toJson())
				.orElse("");
		http.respond(uri, ((JsonNumber) get("status")).getValue().intValueExact(), headers, body);
	}

	/**
	 * The members that no method of this object has returned, here and in the objects read from it.
	 *
	 * @return their paths, in file order
	 */
	public @NonNull List<@NonNull String> getUnreadMembers() {
		List<String> unread = new ArrayList<>();
		for (String name : this.json.getMembers().keySet())
			if (!this.read.contains(name))
				unread.add(this.path + "." + name);
		this.children.forEach(child -> unread.addAll(child.getUnreadMembers()));
		return unread;
	}

	private @NonNull JsonValue get(@NonNull String name) {
		return find(name).orElseThrow(() -> new IllegalStateException(this.path + " has no member " + name));
	}

	@Override
	public @NonNull String toString() {
		return this.path;
	}
}
