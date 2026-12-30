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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class ScimTestClientTests {
	private final List<ScimTestRequest> calls = new ArrayList<>();
	private final ScimTestClient client = ScimTestClient.withBaseUri(URI.create("https://api.example/tenant/scim/v2")).exchange(request -> {
		this.calls.add(request);
		return ScimTestResponse.withStatusCode(request.getMethod().equals("PATCH") ? 412 : 404).body(new byte[]{1, 2}).build();
	}).build();

	@Test void wireShapesAndOneResponseEvenOnFailure() {
		assertEquals(404, this.client.postUser("Zoë", "hr42").getStatusCode());
		var first = this.calls.get(0);
		assertEquals("/tenant/scim/v2/Users", first.getUri().getRawPath());
		assertEquals(List.of("application/scim+json"), first.getHeaders().get("Content-Type"));
		assertEquals("{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"Zoë\",\"externalId\":\"hr42\",\"active\":true}",
				new String(first.toHttpBodyWithPersonalData(), StandardCharsets.UTF_8));
		assertEquals(404, this.client.getUser("a b+é").getStatusCode());
		assertEquals("/tenant/scim/v2/Users/a%20b%2B%C3%A9", this.calls.get(1).getUri().getRawPath());
		assertEquals(404, this.client.findUsersByUserName("a\"\\b", 2, 10).getStatusCode());
		assertEquals("filter=userName%20eq%20%22a%5C%22%5C%5Cb%22&startIndex=2&count=10", this.calls.get(2).getUri().getRawQuery());
		var failed = this.client.setUserActive("42", false, "W/\"one\"");
		assertEquals(412, failed.getStatusCode());
		assertEquals(4, this.calls.size());
		var patch = this.calls.get(3);
		assertEquals("PATCH", patch.getMethod());
		assertEquals(List.of("W/\"one\""), patch.getHeaders().get("If-Match"));
		assertEquals("{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}",
				new String(patch.toHttpBodyWithPersonalData(), StandardCharsets.UTF_8));
		byte[] copy = failed.toHttpBodyWithPersonalData();
		copy[0] = 0;
		assertEquals(1, failed.toHttpBodyWithPersonalData()[0]);
		assertTrue(failed.getEntityTag().isEmpty());
	}

	@Test void onlyMissingTagsAreEmpty() {
		var builder = ScimTestResponse.withStatusCode(204);
		assertEquals("W/\"one\"", builder.headers(Map.of("Etag", List.of("W/\"one\""))).build().getEntityTag().orElseThrow());
		for (var headers : List.of(Map.of("ETAG", List.of("x")), Map.of("eTag", List.of("\"one\"", "\"two\"")),
				Map.of("etag", List.of("\"one\""), "ETag", List.of("\"two\"")), Map.of("ETag", List.<String>of()))) {
			var reply = builder.headers(headers).build();
			assertThrows(IllegalStateException.class, reply::getEntityTag);
			assertEquals(headers, reply.getHeaders());
		}
	}

	@Test void invalidRequestsNeverReachAnAdapter() {
		for (String id : List.of("", "..", "a/b", "%2f", "a?x", "a\\b", "a#b", "x".repeat(1025)))
			assertThrows(IllegalArgumentException.class, () -> this.client.getUser(id));
		assertThrows(IllegalArgumentException.class, () -> this.client.findUsersByUserName("abc", 0, 1));
		assertThrows(IllegalArgumentException.class, () -> this.client.findUsersByUserName("abc", 1, 1001));
		assertThrows(IllegalArgumentException.class, () -> this.client.setUserActive("one", true, "*"));
		assertTrue(this.calls.isEmpty());
	}

	@Test void pathAndIdentifierBoundsAreSeparateFromUserText() {
		String root = "https://directory.example/";
		String base = root + "a".repeat(2048 - root.length());
		assertNotNull(ScimTestClient.withBaseUri(URI.create(base)));
		assertThrows(IllegalArgumentException.class, () -> ScimTestClient.withBaseUri(URI.create(base + "a")));
		assertThrows(IllegalArgumentException.class, () -> ScimTestClient.withBaseUri(URI.create(root + "ø".repeat(400))));
		this.client.getUser("a".repeat(1024));
		assertEquals(1, this.calls.size());
	}
}
