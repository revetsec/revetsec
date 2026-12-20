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

package com.revetsec.scim;

import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The group sizes in "Group sizes at the default limits" in docs/scim-server-primitives.md and on the website's SCIM
 * PATCH page. Each must keep working with the Okta preset and every default limit, for random and for time-ordered
 * member IDs. If a change lowers one, restore it or correct both tables. To measure a size, raise it here until it fails.
 */
class ScimGroupSizeTests {
	private static final int ADD_ONE = 55_000, ADD_ONE_FULL_MEMBERS = 21_000;
	private static final int REMOVE_FIFTY = 65_000, REMOVE_FIFTY_FULL_MEMBERS = 22_000;
	private static final int REMOVE_FIFTY_ADD_ONE = 50_000, REMOVE_FIFTY_ADD_ONE_FULL_MEMBERS = 20_500;
	private static final int ADD_FIFTY_SEPARATELY = 5_000, ADD_FIFTY_SEPARATELY_FULL_MEMBERS = 4_500;
	private static final int PUT_ALL = 12_500, PUT_ALL_FULL_MEMBERS = 6_500;
	private static final int PATCH_REPLACE_ALL = 10_000, PATCH_REPLACE_ALL_FULL_MEMBERS = 5_500;
	private static final int REDUCED_REPLACE_ALL = 14_000;

	private static final @NonNull ScimResourceType GROUP = ScimResourceType.groupInstance();
	private static final @NonNull ScimServiceProvider OKTA = ScimServiceProvider.builder()
			.baseUri(URI.create("https://example.invalid/scim/v2/")).resourceTypes(List.of(GROUP))
			.compatibility(ScimCompatibility.oktaInstance())
			.stringMatching((path, definition, operator, value, literal) -> ScimStringMatchResult.unsupportedInstance())
			.serviceProviderConfig(ScimServiceProviderConfig.builder().patchSupported(true).build()).build();
	private static final @NonNull String NEW_ID = "7f0c9f5e-52a1-4b7e-9d35-0c1f2e3d4c5b";

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> documentedGroupSizesWorkAtTheDefaultLimits() {
		List<DynamicTest> tests = new ArrayList<>();
		size(tests, "add one", ADD_ONE, ADD_ONE_FULL_MEMBERS, (current, ids) -> assertEquals(ids.size() + 1,
				applied(current, add(List.of(NEW_ID)))));
		size(tests, "remove 50", REMOVE_FIFTY, REMOVE_FIFTY_FULL_MEMBERS, (current, ids) -> assertEquals(ids.size() - 50,
				applied(current, removeFifty(ids))));
		size(tests, "remove 50 and add one", REMOVE_FIFTY_ADD_ONE, REMOVE_FIFTY_ADD_ONE_FULL_MEMBERS, (current, ids) ->
				assertEquals(ids.size() - 49, applied(current, removeFifty(ids) + "," + add(List.of(NEW_ID)))));
		size(tests, "add 50 separately", ADD_FIFTY_SEPARATELY, ADD_FIFTY_SEPARATELY_FULL_MEMBERS, (current, ids) -> {
			List<String> operations = new ArrayList<>();
			for (int index = 0; index < 50; index++) operations.add(add(List.of(NEW_ID + index)));
			assertEquals(ids.size() + 50, applied(current, String.join(",", operations)));
		});
		size(tests, "replace all with PUT", PUT_ALL, PUT_ALL_FULL_MEMBERS, (current, ids) -> {
			String body = "{\"schemas\":[\"" + GROUP.getSchema().getId() + "\"],\"displayName\":\"Team\",\"members\":"
					+ members(ids) + "}";
			assertEquals(ids.size(), memberCount(assertInstanceOf(ScimResourceParseResult.Succeeded.class,
					OKTA.parseReplacementResult(GROUP, current, body.getBytes(StandardCharsets.UTF_8))).getResource()));
		});
		size(tests, "replace all with PATCH", PATCH_REPLACE_ALL, PATCH_REPLACE_ALL_FULL_MEMBERS, (current, ids) ->
				assertEquals(ids.size(), applied(current, add(ids).replace("\"add\"", "\"replace\""))));
		return tests.stream();
	}

	/** Reduction takes no stored group, so only the request's own size counts. */
	@Test
	void reductionDependsOnlyOnTheRequest() {
		for (boolean timeOrdered : new boolean[]{false, true}) {
			List<String> ids = ids(REDUCED_REPLACE_ALL, timeOrdered);
			assertEquals(51, reduced(removeFifty(ids) + "," + add(List.of(NEW_ID))).getSteps().size());
			assertEquals(ids, reduced(add(ids)).getSteps().get(0).getValues());
			assertEquals(ids, reduced(add(ids).replace("\"add\"", "\"replace\"")).getSteps().get(0).getValues());
		}
	}

	private static void size(@NonNull List<@NonNull DynamicTest> tests, @NonNull String name, int idOnly, int fullMembers,
			@NonNull BiConsumer<@NonNull ScimResource, @NonNull List<@NonNull String>> operation) {
		for (boolean metadata : new boolean[]{false, true})
			for (boolean timeOrdered : new boolean[]{false, true}) {
				int size = metadata ? fullMembers : idOnly;
				tests.add(DynamicTest.dynamicTest(name + ", " + size + (metadata ? " full" : " ID-only") + " members, "
						+ (timeOrdered ? "time-ordered" : "random") + " IDs", () -> {
					List<String> ids = ids(size, timeOrdered);
					operation.accept(group(ids, metadata), ids);
				}));
			}
	}

	private static int applied(@NonNull ScimResource current, @NonNull String operations) {
		return memberCount(assertInstanceOf(ScimPatchApplicationResult.Succeeded.class,
				OKTA.applyPatchResult(current, request(operations))).getPatchResult().getResource());
	}

	private static @NonNull ScimMembershipPatch reduced(@NonNull String operations) {
		return assertInstanceOf(ScimMembershipPatchResult.Reduced.class,
				OKTA.reduceMembershipPatchResult(request(operations))).getMembershipPatch();
	}

	private static @NonNull ScimPatchRequest request(@NonNull String operations) {
		return assertInstanceOf(ScimPatchParseResult.Succeeded.class, OKTA.parsePatchRequestResult(GROUP,
				("{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[" + operations + "]}")
						.getBytes(StandardCharsets.UTF_8))).getPatchRequest();
	}

	private static int memberCount(@NonNull ScimResource resource) {
		return assertInstanceOf(JsonArray.class, resource.getDocument().getMembers().get("members")).getElements().size();
	}

	private static @NonNull String add(@NonNull List<@NonNull String> ids) {
		return "{\"op\":\"add\",\"path\":\"members\",\"value\":" + members(ids) + "}";
	}

	private static @NonNull String members(@NonNull List<@NonNull String> ids) {
		StringBuilder members = new StringBuilder("[");
		for (String id : ids) members.append(members.length() == 1 ? "" : ",").append("{\"value\":\"").append(id)
				.append("\",\"display\":\"Alex Example\"}");
		return members.append(']').toString();
	}

	private static @NonNull String removeFifty(@NonNull List<@NonNull String> ids) {
		List<String> operations = new ArrayList<>();
		for (int index = 0; index < 50; index++) operations.add("{\"op\":\"remove\",\"path\":\"members[value eq \\\""
				+ ids.get(index * (ids.size() / 50)) + "\\\"]\"}");
		return String.join(",", operations);
	}

	private static @NonNull ScimResource group(@NonNull List<@NonNull String> ids, boolean metadata) {
		List<JsonValue> members = new ArrayList<>();
		for (String id : ids) {
			JsonObject.Builder member = JsonObject.builder().put("value", id);
			if (metadata) member.put("$ref", "https://example.invalid/scim/v2/Users/" + id).put("type", "User")
					.put("display", "Alex Example");
			members.add(member.build());
		}
		return ScimResource.withResourceType(GROUP).document(JsonObject.builder()
				.put("schemas", JsonArray.fromElements(List.of(JsonString.fromValue(GROUP.getSchema().getId()))))
				.put("id", "group-1").put("displayName", "Team").put("members", JsonArray.fromElements(members)).build()).build();
	}

	/** Version 4 UUIDs, or version 7 UUIDs created one second apart, from a fixed seed. */
	private static @NonNull List<@NonNull String> ids(int count, boolean timeOrdered) {
		Random random = new Random(7);
		List<String> ids = new ArrayList<>();
		for (int index = 0; index < count; index++) {
			long high = timeOrdered
					? ((1_790_000_000_000L + index * 1_000L) << 16) | 0x7000L | random.nextInt(0x1000)
					: (random.nextLong() & ~0xf000L) | 0x4000L;
			ids.add(new UUID(high, (random.nextLong() & 0x3fffffffffffffffL) | 0x8000000000000000L).toString());
		}
		return ids;
	}
}
