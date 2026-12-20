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

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The one comparison of a proof's htu with the request: the configured base URI, the raw request path and the claim.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class DpopTargetUriTests {
	private record Row(@NonNull String base, @NonNull String rawPath, @NonNull String htu, boolean matches) { }

	@TestFactory @NonNull Stream<@NonNull DynamicTest> comparison() {
		String api = "https://api.example.com";
		return Stream.of(
				// Equivalent spellings (RFC 3986 section 6.2), and the query and fragment RFC 9449 section 4.3 ignores.
				new Row(api, "/a/b", api + "/a/b", true),
				new Row(api + "/", "/a/b", api + "/a/b", true),
				new Row(api, "/", api, true),
				new Row(api, "/", api + "/", true),
				new Row(api, "/", api + "?x=1", true),
				new Row(api, "/a", api + ":443/a", true),
				new Row(api + ":443", "/a", api + "/a", true),
				new Row(api + ":8443", "/a", api + ":8443/a", true),
				new Row(api, "/a", "HTTPS://API.example.COM/a", true),
				new Row("https://API.example.com", "/a", api + "/a", true),
				new Row(api, "/%7Ename", api + "/~name", true),
				new Row(api, "/~name", api + "/%7ename", true),
				new Row(api, "/%41%2d", api + "/A-", true),
				new Row(api, "/a%2fb", api + "/a%2Fb", true),
				new Row(api, "/caf%c3%a9", api + "/caf%C3%A9", true),
				new Row(api, "/a", api + "/a?x=1#y", true),
				new Row(api, "/a", api + "/a#/b", true),
				new Row(api + "/v1", "/a", api + "/v1/a", true),
				new Row(api + "/v1/", "/a", api + "/v1/a", true),
				// A proxy that maps the public /mcp to / leaves nothing that tells it from /mcp/, so the base takes the slash.
				new Row(api + "/mcp", "/", api + "/mcp/", true),
				// The application passes the public path instead.
				new Row(api, "/mcp", api + "/mcp", true),
				new Row(api, "/a;v=1@2:3", api + "/a;v=1@2:3", true),
				new Row(api, "//other.example/x", api + "//other.example/x", true),
				new Row("https://[2001:db8::1]:443", "/a", "https://[2001:DB8::1]/a", true),
				new Row("https://[2001:db8::443]", "/a", "https://[2001:db8::443]/a", true),
				new Row("http://localhost:8080", "/a", "http://localhost:8080/a", true),
				new Row("http://localhost", "/a", "http://localhost:80/a", true),

				// Anything else is another resource.
				new Row(api, "/a/b", api + "/a%2Fb", false),
				new Row(api, "/a%2Fb", api + "/a/b", false),
				new Row(api, "/a", api + "/a/", false),
				new Row(api, "/a/", api + "/a", false),
				new Row(api, "/a//b", api + "/a/b", false),
				new Row(api, "/a", api + "/A", false),
				new Row(api, "/a", api + "/a%3Fx=1", false),
				new Row(api, "/a", "http://api.example.com/a", false),
				new Row(api, "/a", "http://api.example.com:443/a", false),
				new Row(api, "/a", api + ":80/a", false),
				new Row(api, "/a", api + ":/a", false),
				new Row(api, "/a", api + ":0443/a", false),
				new Row(api + ":8443", "/a", api + "/a", false),
				new Row(api, "/a", "https://api.example.com./a", false),
				new Row(api, "/a", "https://evil.example/a", false),
				new Row(api, "/a", "https://user@api.example.com/a", false),
				new Row(api, "/a", "https://api.example.com@evil.example/a", false),
				new Row(api, "/a", "https://api.example.com%2F@evil.example/a", false),
				new Row(api, "/a", "https://api.example.com\\@evil.example/a", false),
				new Row(api, "//other.example/x", "https://other.example/x", false),
				new Row(api + "/v1", "/a", api + "/a", false),
				new Row(api, "/v1/a", api + "/a", false),
				new Row(api + "/mcp", "/", api + "/mcp", false),
				new Row(api + "/mcp", "", api + "/mcp", false),
				new Row(api + "/mcp", "", api + "/mcp/", false),
				new Row(api, "/a", "/a", false),
				new Row(api, "/a", "//api.example.com/a", false),
				new Row(api, "/a", "https:/api.example.com/a", false),
				new Row(api, "/a", "api.example.com/a", false),
				new Row(api, "/a", "", false),
				new Row(api, "/a", "https://", false),
				new Row(api, "/a", " " + api + "/a", false),
				new Row(api, "/a", api + "/a ", false),
				new Row(api, "/a", api + "/á", false),
				new Row(api, "/a", "https://аpi.example.com/a", false),

				// Text that may mean more than one path never matches, not even itself.
				new Row(api, "/a/../b", api + "/a/../b", false),
				new Row(api, "/a/../b", api + "/b", false),
				new Row(api, "/b", api + "/a/../b", false),
				new Row(api, "/a/%2e%2E/b", api + "/a/%2e%2e/b", false),
				new Row(api, "/a/.", api + "/a/.", false),
				new Row(api, "/a%", api + "/a%", false),
				new Row(api, "/a%4", api + "/a%4", false),
				new Row(api, "/a%zz", api + "/a%zz", false),
				new Row(api, "/a b", api + "/a b", false),
				new Row(api, "/é", api + "/é", false),
				new Row(api, "/a?x=1", api + "/a", false),
				new Row(api, "", api + "/", false),
				new Row(api, "*", api + "/*", false),
				new Row(api, "a", api + "a", false),
				new Row(api, ".evil.example/a", api + ".evil.example/a", false),
				new Row(api, api + "/a", api + "/a", false)
		).map(row -> DynamicTest.dynamicTest(row.base() + " + " + row.rawPath() + (row.matches() ? " = " : " != ") + row.htu(),
				() -> assertEquals(row.matches(), DpopTargetUri.fromPublicBaseUri(URI.create(row.base()), true).matches(row.rawPath(), row.htu()))));
	}

	@Test void configurationHasOneMeaning() {
		for (String base : List.of("", "/v1", "api.example.com", "ftp://api.example.com", "https://u@api.example.com", "https://api.example.com?",
				"https://api.example.com?x=1", "https://api.example.com/#", "https://api.example.com/a/../b", "https://api.example.com/%2e%2e",
				"https://api.example.com/./", "https://api.example.com/é"))
			assertThrows(IllegalArgumentException.class, () -> DpopTargetUri.fromPublicBaseUri(URI.create(base), true), base);
		for (String base : List.of("http://api.example.com", "http://localhost"))
			assertThrows(IllegalArgumentException.class, () -> DpopTargetUri.fromPublicBaseUri(URI.create(base), false), base);
		assertThrows(IllegalArgumentException.class, () -> DpopTargetUri.fromPublicBaseUri(URI.create("http://api.example.com"), true));
		assertFalse(DpopTargetUri.fromPublicBaseUri(URI.create("https://api.example.com"), false).toString().contains("example"));
	}
}
