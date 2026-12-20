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
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.math.BigDecimal;
import java.util.List;
import java.util.stream.Stream;

/**
 * Reads correct and broken JSON text.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class JsonReaderTests {
	@Test
	void everyKindOfValueIsRead() {
		JsonObject read = JsonReader.readObject(
				" { \"a\\u0041\\n\\\"\\\\\\/\\b\\f\\r\\t\" : [ 1 , -2.5e+1 , 0 ] ,\"b\":{\"\":null},\"c\":[true,false,[],{}]}\r\n");
		Assertions.assertEquals(JsonObject.builder()
				.put("aA\n\"\\/\b\f\r\t", JsonArray.fromElements(List.of(
						JsonNumber.fromValue(1L),
						JsonNumber.fromValue(new BigDecimal("-2.5e+1")),
						JsonNumber.fromValue(0L))))
				.put("b", JsonObject.builder().putNull("").build())
				.put("c", JsonArray.fromElements(List.of(JsonBoolean.trueInstance(),
						JsonBoolean.falseInstance(), JsonArray.emptyInstance(), JsonObject.emptyInstance())))
				.build(), read);
		Assertions.assertEquals(read, JsonReader.readObject(read.toJson()));
		Assertions.assertEquals(JsonString.fromValue("\uD83D\uDE00"),
				JsonReader.readObject("{\"x\":\"\\ud83d\\uDE00\"}").getMembers().get("x"));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> brokenTextIsRefusedWithoutShowingIt() {
		return Stream.of("", " ", "null", "[]", "\"secret\"", "{", "{}x", "{} {}", "{secret:1}", "{'secret':1}", "{\"secret\"}",
				"{\"secret\":}", "{\"secret\":1,}", "{\"secret\":[1,]}", "{\"secret\":[1 2]}", "{\"secret\":01}", "{\"secret\":+1}",
				"{\"secret\":1.}", "{\"secret\":.5}", "{\"secret\":-}", "{\"secret\":NaN}", "{\"secret\":tru}", "{\"secret\":\"a",
				"{\"secret\":\"\\x\"}", "{\"secret\":\"\\u12g4\"}", "{\"secret\":\"\\u12\"}", "{\"secret\":\"\n\"}",
				"{\"secret\":\"\\ud83d\"}", "{\"secret\":1,\"secret\":2}", "{\"secret\":1e99999999999}", "\uFEFF{}")
				.map(text -> DynamicTest.dynamicTest("text: " + text, () ->
						Assertions.assertFalse(Assertions.assertThrows(IllegalArgumentException.class,
								() -> JsonReader.readObject(text)).getMessage().contains("secret"))));
	}

	@Test
	void lengthAndDepthAreLimited() {
		String longest = "{\"x\":\"" + "a".repeat(JsonReader.MAXIMUM_LENGTH - 8) + "\"}";
		Assertions.assertEquals(JsonReader.MAXIMUM_LENGTH, longest.length());
		JsonReader.readObject(longest);
		Assertions.assertThrows(IllegalArgumentException.class, () -> JsonReader.readObject(longest + " "));

		JsonReader.readObject(nested(JsonReader.MAXIMUM_DEPTH - 1));
		Assertions.assertThrows(IllegalArgumentException.class, () -> JsonReader.readObject(nested(JsonReader.MAXIMUM_DEPTH)));
	}

	private static @NonNull String nested(int arrays) {
		return "{\"x\":" + "[".repeat(arrays) + "]".repeat(arrays) + "}";
	}
}
