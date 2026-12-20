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

import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.NotThreadSafe;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the JSON that an application sends to its own page script. Revetsec has no public JSON parser. Failure messages
 * name a position and never show the input.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@NotThreadSafe
final class JsonReader {
	static final int MAXIMUM_LENGTH = 65_536;
	static final int MAXIMUM_DEPTH = 32;

	private static final @NonNull Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?");

	private final @NonNull String input;
	private int position;

	private JsonReader(@NonNull String input) {
		this.input = input;
	}

	/**
	 * Reads one JSON object.
	 *
	 * @throws IllegalArgumentException if the input is not one JSON object within the limits, or repeats a member name
	 */
	static @NonNull JsonObject readObject(@NonNull String input) {
		if (input.length() > MAXIMUM_LENGTH)
			throw new IllegalArgumentException("The JSON text has more than " + MAXIMUM_LENGTH + " characters.");
		JsonReader reader = new JsonReader(input);
		JsonValue value = reader.value(1);
		reader.skipWhitespace();
		if (reader.position != input.length() || !(value instanceof JsonObject object))
			throw reader.malformed();
		return object;
	}

	private @NonNull JsonValue value(int depth) {
		if (depth > MAXIMUM_DEPTH)
			throw new IllegalArgumentException("The JSON text is nested more than " + MAXIMUM_DEPTH + " levels deep.");
		skipWhitespace();
		return switch (peek()) {
			case '{' -> object(depth);
			case '[' -> array(depth);
			case '"' -> JsonString.fromValue(string());
			case 't' -> literal("true", JsonBoolean.trueInstance());
			case 'f' -> literal("false", JsonBoolean.falseInstance());
			case 'n' -> literal("null", JsonNull.defaultInstance());
			default -> number();
		};
	}

	private @NonNull JsonObject object(int depth) {
		JsonObject.Builder members = JsonObject.builder();
		expect('{');
		if (skip('}'))
			return members.build();
		do {
			skipWhitespace();
			String name = string();
			skipWhitespace();
			expect(':');
			members.put(name, value(depth + 1));
		} while (skip(','));
		expect('}');
		return members.build();
	}

	private @NonNull JsonArray array(int depth) {
		List<JsonValue> elements = new ArrayList<>();
		expect('[');
		if (skip(']'))
			return JsonArray.emptyInstance();
		do
			elements.add(value(depth + 1));
		while (skip(','));
		expect(']');
		return JsonArray.fromElements(elements);
	}

	private @NonNull String string() {
		expect('"');
		StringBuilder text = new StringBuilder();
		while (peek() != '"') {
			char character = next();
			if (character < 0x20)
				throw malformed();
			text.append(character == '\\' ? escaped() : character);
		}
		expect('"');
		return text.toString();
	}

	private char escaped() {
		char character = next();
		return switch (character) {
			case '"', '\\', '/' -> character;
			case 'b' -> '\b';
			case 'f' -> '\f';
			case 'n' -> '\n';
			case 'r' -> '\r';
			case 't' -> '\t';
			case 'u' -> {
				int code = 0;
				for (int digit = 0; digit < 4; ++digit) {
					if (!HexFormat.isHexDigit(peek()))
						throw malformed();
					code = code * 16 + HexFormat.fromHexDigit(next());
				}
				yield (char) code;
			}
			default -> throw malformed();
		};
	}

	private @NonNull JsonNumber number() {
		Matcher matcher = NUMBER.matcher(this.input).region(this.position, this.input.length());
		if (!matcher.lookingAt())
			throw malformed();
		this.position = matcher.end();
		return JsonNumber.fromValue(new BigDecimal(matcher.group()));
	}

	private @NonNull JsonValue literal(@NonNull String text, @NonNull JsonValue value) {
		if (!this.input.startsWith(text, this.position))
			throw malformed();
		this.position += text.length();
		return value;
	}

	private void skipWhitespace() {
		while (this.position < this.input.length() && " \t\r\n".indexOf(this.input.charAt(this.position)) >= 0)
			++this.position;
	}

	/**
	 * Consumes the character after any whitespace if it is the given one, and otherwise only the whitespace.
	 */
	private boolean skip(char expected) {
		skipWhitespace();
		if (peek() != expected)
			return false;
		++this.position;
		return true;
	}

	private void expect(char expected) {
		if (next() != expected)
			throw malformed();
	}

	private char next() {
		char character = peek();
		++this.position;
		return character;
	}

	private char peek() {
		if (this.position >= this.input.length())
			throw malformed();
		return this.input.charAt(this.position);
	}

	private @NonNull IllegalArgumentException malformed() {
		return new IllegalArgumentException("The text is not one JSON object; reading stopped near character "
				+ this.position + ".");
	}
}
