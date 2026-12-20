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
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Runs of {@code remove members[value eq "id"]} operations, which take one pass over the group, against the same
 * removals applied one by one. The selector {@code value eq "id" and value eq "id"} means the same and is never
 * treated as part of a run, so it supplies the one-by-one result.
 */
class ScimMemberRemovalRunTests {
	private static final @NonNull ScimResourceType GROUP = ScimResourceType.groupInstance();
	private static final @NonNull ScimCompatibility COMPATIBILITY = ScimCompatibility.builder().features(Set.of(
			ScimCompatibilityFeature.PATCH_REMOVE_WITH_VALUE,
			ScimCompatibilityFeature.PATCH_GROUP_MEMBER_DISPLAY_IGNORED)).build();
	private static final @NonNull ScimStringMatching NOT_FOR_IDS = (path, definition, operator, value, literal) -> {
		if (path.toScimString().equals("members.value")) fail("Group member IDs must not use application matching");
		return ScimStringMatchResult.fromMatched(value.equals(literal));
	};
	// Case, Unicode normalization and prefix variants of one another, plus two IDs whose String hashes are equal.
	private static final @NonNull List<@NonNull String> IDS = List.of("a", "A", "é", "e\u0301", "Aa", "BB", "a ", "aa",
			"018f2c1e-7b1a-7000-8000-000000000001", "018f2c1e-7b1a-7000-8000-000000000002", "q\"\\]", "z");

	@Test
	void runsGiveTheSameOutcomeAsOneByOneRemovalForGeneratedPatches() {
		Map<String, Integer> seen = new LinkedHashMap<>();
		for (int seed = 0; seed < 6_000; seed++) {
			Random random = new Random(seed);
			boolean duplicates = random.nextInt(3) == 0;
			ScimResource current = group(random, duplicates);
			List<JsonObject> run = operations(random);
			List<JsonObject> single = run.stream().map(ScimMemberRemovalRunTests::oneByOne).toList();
			Outcome fast = apply(current, run), slow = apply(current, single);
			assertEquals(slow, fast, "seed " + seed + ": " + run);
			count(seen, fast.error == null ? "succeeded" : fast.error.getErrorType().map(Enum::name).orElse("other"));
			if (fast.error == null && hasDuplicateIds(current)) count(seen, "succeeded after removing every duplicate member ID");
			if (!run.equals(single)) count(seen, "has a run");
			if (fast.unchanged) count(seen, "unchanged");
			if (!fast.features.isEmpty()) count(seen, "feature observed");
		}
		for (String kind : List.of("succeeded", "MUTABILITY", "INVALID_VALUE", "has a run", "unchanged",
				"feature observed", "succeeded after removing every duplicate member ID"))
			assertTrue(seen.getOrDefault(kind, 0) >= 50, kind + " was generated too rarely: " + seen);
	}

	@Test
	void repeatedAbsentAndCaseVariantIdsFollowExactIdentityAndKeepTheRemainingOrder() {
		ScimResource current = group(List.of("d", "a", "A", "c", "b"));
		Outcome outcome = apply(current, List.of(remove("c"), remove("absent"), remove("c"), remove("a"), remove("D")));
		assertEquals(List.of("d", "A", "b"), ids(outcome));
		// An add between two runs is seen by the second run, and the re-added member is new and goes last.
		outcome = apply(current, List.of(remove("a"), remove("b"), add("b", "a"), remove("a"), remove("d")));
		assertEquals(List.of("A", "c", "b"), ids(outcome));
		// Removing the last member leaves an empty array; removing from an absent attribute leaves it absent.
		outcome = apply(group(List.of("a", "b")), List.of(remove("b"), remove("a"), remove("a")));
		assertEquals(List.of(), ids(outcome));
		ScimResource absent = resource(null);
		outcome = apply(absent, List.of(remove("a"), remove("b")));
		assertTrue(outcome.unchanged);
		assertFalse(outcome.document.getMembers().containsKey("members"));
	}

	@Test
	void aFailureAfterARunPublishesNothing() {
		ScimResource current = group(List.of("a", "b", "c"));
		String before = current.getDocument().toJson();
		Outcome outcome = apply(current, List.of(remove("a"), remove("b"),
				JsonObject.builder().put("op", "replace").put("path", "id").put("value", "other").build(), remove("c")));
		assertSame(ScimError.mutabilityInstance(), outcome.error);
		assertEquals(before, current.getDocument().toJson());
	}

	@Test
	void onlyTheExactSelectorOfTheStandardGroupJoinsARun() {
		ScimResource current = group(List.of("a", "b", "c"));
		for (String selector : List.of("value ne \"a\"", "value eq \"b\" or value eq \"c\"", "not (value eq \"a\")",
				"value sw \"b\" or value ew \"c\"")) {
			Outcome outcome = apply(current, List.of(selector(selector), remove("absent")));
			assertEquals(List.of("a"), ids(outcome), selector);
		}
		// Every member here has no type, so this removes them all.
		assertEquals(List.of(), ids(apply(current, List.of(selector("type eq null"), remove("a")))));

		// A custom schema with the same attribute name keeps the application's own matching.
		ScimResourceType custom = ScimResourceType.withName("Custom").endpoint("/Custom").schema(ScimSchema
				.withId("urn:example:custom-members").name("Custom").attributes(List.of(ScimAttributeDefinition
						.withName("members").type(ScimAttributeType.COMPLEX).multiValued(true)
						.subAttributes(List.of(ScimAttributeDefinition.withName("value").build())).build())).build()).build();
		ScimServiceProvider provider = provider(custom, (path, definition, operator, value, literal) ->
				ScimStringMatchResult.fromMatched(value.equalsIgnoreCase(literal)), ScimLimits.fromDefaults());
		ScimResource customCurrent = ScimResource.withResourceType(custom).document(JsonObject.builder()
				.put("schemas", strings(List.of("urn:example:custom-members")))
				.put("members", JsonArray.fromElements(List.of(member("a"), member("b")))).build()).build();
		JsonObject document = assertInstanceOf(ScimPatchApplicationResult.Succeeded.class, provider.applyPatchResult(
				customCurrent, request(provider, custom, List.of(remove("A"), remove("absent"))))).getPatchResult()
				.getResource().getDocument();
		assertEquals(JsonArray.fromElements(List.of(member("b"))), document.getMembers().get("members"));
	}

	@Test
	void workIsAboutTheMembersPlusTheRemovalsRatherThanTheirProduct() {
		List<String> ids = new ArrayList<>();
		for (int index = 0; index < 1_000; index++) ids.add("member-" + index);
		ScimResource current = group(ids);
		List<JsonObject> one = List.of(remove(ids.get(0))), hundred = new ArrayList<>();
		for (int index = 0; index < 100; index++) hundred.add(remove(ids.get(index * 10)));
		long cheapest = minimumWork(current, one), batch = minimumWork(current, hundred);
		assertTrue(batch < cheapest * 3 / 2, "one removal cost " + cheapest + ", one hundred cost " + batch);
		long oneByOne = minimumWork(current, hundred.stream().map(ScimMemberRemovalRunTests::oneByOne).toList());
		assertTrue(batch * 20 < oneByOne, "the comparison path must not use the batch: " + batch + " / " + oneByOne);
	}

	@Test
	void everyBudgetBelowTheCostIsRefusedWithoutACandidate() {
		ScimResource current = group(List.of("a", "b", "c"));
		List<JsonObject> operations = List.of(remove("a"), remove("a"), remove("absent"), add("d"), remove("c"), remove("d"));
		long minimum = minimumWork(current, operations);
		for (long budget = 0; budget < minimum; budget++)
			assertSame(ScimError.requestTooLargeInstance(), apply(current, operations, budget).error, "budget " + budget);
		assertEquals(List.of("b"), ids(apply(current, operations, minimum)));
	}

	/** Hash collisions are the client's choice: the result stays exact and the work stays below the product. */
	@Test
	void collidingIdsStayExactAndCharged() {
		List<String> ids = new ArrayList<>();
		for (int value = 0; value < 1_024; value++) {
			StringBuilder id = new StringBuilder();
			for (int bit = 0; bit < 10; bit++) id.append((value & 1 << bit) == 0 ? "Aa" : "BB");
			ids.add(id.toString());
		}
		assertEquals(1, ids.stream().map(String::hashCode).distinct().count());
		ScimResource current = group(ids);
		List<JsonObject> operations = new ArrayList<>();
		for (int index = 0; index < 512; index++) operations.add(remove(ids.get(index * 2)));
		List<String> expected = new ArrayList<>();
		for (int index = 1; index < 1_024; index += 2) expected.add(ids.get(index));
		assertEquals(expected, ids(apply(current, operations)));
		long batch = minimumWork(current, operations);
		assertTrue(batch > 1_024L * 20, "colliding lookups must be charged by character: " + batch);
		assertTrue(batch < 4_000_000, "colliding lookups must stay logarithmic: " + batch);
	}

	private static @NonNull ScimResource group(@NonNull Random random, boolean duplicates) {
		if (!duplicates && random.nextInt(12) == 0) return resource(null);
		List<JsonValue> members = new ArrayList<>();
		Set<String> used = new LinkedHashSet<>();
		int size = random.nextInt(9);
		for (int index = 0; index < size; index++) {
			String id = IDS.get(random.nextInt(duplicates ? 4 : IDS.size()));
			if (!used.add(id) && !duplicates) continue;
			JsonObject.Builder member = JsonObject.builder().put("value", id);
			if (random.nextBoolean()) member.put("type", "User");
			if (random.nextBoolean()) member.put("display", "Saved " + index);
			members.add(member.build());
		}
		if (random.nextInt(4) == 0) members.add(random.nextInt(members.size() + 1),
				JsonObject.builder().put("$ref", "Users/unassigned").build());
		return resource(JsonArray.fromElements(members));
	}

	private static @NonNull List<@NonNull JsonObject> operations(@NonNull Random random) {
		List<JsonObject> operations = new ArrayList<>();
		for (int blocks = 1 + random.nextInt(4); blocks > 0; blocks--) {
			for (int removals = random.nextInt(7); removals > 0; removals--)
				operations.add(remove(random.nextInt(8) == 0 ? "absent" : IDS.get(random.nextInt(IDS.size()))));
			operations.add(switch (random.nextInt(12)) {
				case 0, 1, 2 -> membership(random, "add");
				case 3, 4 -> membership(random, "replace");
				case 5 -> JsonObject.builder().put("op", "remove").put("path", "members")
						.put("value", JsonArray.fromElements(List.of(member(IDS.get(random.nextInt(IDS.size())))))).build();
				case 6 -> JsonObject.builder().put("op", "remove").put("path", "members").build();
				case 7 -> JsonObject.builder().put("op", "replace").put("path", "displayName").put("value", "Renamed").build();
				case 8 -> selector("value pr and type eq \"User\"");
				case 9 -> JsonObject.builder().put("op", "replace").put("path", "displayName")
						.put("value", JsonNull.defaultInstance()).build();
				case 10 -> JsonObject.builder().put("op", "replace").put("path", "members.display").put("value", "Forged").build();
				default -> remove(IDS.get(random.nextInt(IDS.size())));
			});
		}
		return operations;
	}

	private static @NonNull JsonObject membership(@NonNull Random random, @NonNull String name) {
		Map<String, JsonValue> members = new LinkedHashMap<>();
		for (int count = 1 + random.nextInt(4); count > 0; count--) {
			String id = IDS.get(random.nextInt(IDS.size()));
			JsonObject.Builder member = JsonObject.builder().put("value", id);
			if (random.nextInt(4) == 0) member.put("display", "Supplied");
			if (random.nextInt(8) == 0) member.put("type", "Group");
			members.put(id, member.build());
		}
		return JsonObject.builder().put("op", name).put("path", "members")
				.put("value", JsonArray.fromElements(new ArrayList<>(members.values()))).build();
	}

	private static @NonNull JsonObject remove(@NonNull String id) {
		return selector("value eq " + JsonString.fromValue(id).toJson());
	}

	private static @NonNull JsonObject selector(@NonNull String filter) {
		return JsonObject.builder().put("op", "remove").put("path", "members[" + filter + "]").build();
	}

	private static @NonNull JsonObject add(@NonNull String @NonNull ... ids) {
		List<JsonValue> members = new ArrayList<>();
		for (String id : ids) members.add(member(id));
		return JsonObject.builder().put("op", "add").put("path", "members").put("value", JsonArray.fromElements(members)).build();
	}

	/** Restates an exact ID selector so that it means the same but cannot join a run; other operations are unchanged. */
	private static @NonNull JsonObject oneByOne(@NonNull JsonObject operation) {
		String path = assertInstanceOf(JsonString.class, operation.getMembers().get("path")).getValue();
		if (!path.startsWith("members[value eq ")) return operation;
		String comparison = path.substring("members[".length(), path.length() - 1);
		return selector(comparison + " and " + comparison);
	}

	private static @NonNull JsonObject member(@NonNull String id) {
		return JsonObject.builder().put("value", id).build();
	}

	private static @NonNull ScimResource group(@NonNull List<@NonNull String> ids) {
		return resource(JsonArray.fromElements(ids.stream().<JsonValue>map(ScimMemberRemovalRunTests::member).toList()));
	}

	/** Skips resource validation, which refuses duplicate member IDs, so that a run can meet them. */
	private static @NonNull ScimResource resource(@Nullable JsonArray members) {
		JsonObject.Builder document = JsonObject.builder().put("schemas", strings(List.of(GROUP.getSchema().getId())))
				.put("id", "group-1").put("displayName", "Team");
		if (members != null) document.put("members", members);
		return ScimResource.parsed(GROUP, document.build(), new Object());
	}

	private static @NonNull JsonArray strings(@NonNull List<@NonNull String> values) {
		return JsonArray.fromElements(values.stream().<JsonValue>map(JsonString::fromValue).toList());
	}

	private static @NonNull ScimServiceProvider provider(@NonNull ScimResourceType type,
			@NonNull ScimStringMatching matching, @NonNull ScimLimits limits) {
		return ScimServiceProvider.builder().baseUri(URI.create("https://example.invalid/scim/")).resourceTypes(List.of(type))
				.compatibility(COMPATIBILITY).stringMatching(matching).limits(limits)
				.serviceProviderConfig(ScimServiceProviderConfig.builder().patchSupported(true).build()).build();
	}

	private static @NonNull ScimPatchRequest request(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type,
			@NonNull List<@NonNull JsonObject> operations) {
		JsonObject body = JsonObject.builder().put("schemas", strings(List.of("urn:ietf:params:scim:api:messages:2.0:PatchOp")))
				.put("Operations", JsonArray.fromElements(new ArrayList<JsonValue>(operations))).build();
		return assertInstanceOf(ScimPatchParseResult.Succeeded.class, provider.parsePatchRequestResult(type,
				body.toJson().getBytes(StandardCharsets.UTF_8)), body.toJson()).getPatchRequest();
	}

	private static @NonNull Outcome apply(@NonNull ScimResource current, @NonNull List<@NonNull JsonObject> operations) {
		return apply(current, operations, 100_000_000);
	}

	private static @NonNull Outcome apply(@NonNull ScimResource current, @NonNull List<@NonNull JsonObject> operations,
			long budget) {
		return apply(current, request(provider(GROUP, NOT_FOR_IDS, ScimLimits.fromDefaults()), GROUP, operations), budget);
	}

	private static @NonNull Outcome apply(@NonNull ScimResource current, @NonNull ScimPatchRequest request, long budget) {
		Set<ScimCompatibilityFeature> features = EnumSet.noneOf(ScimCompatibilityFeature.class);
		ScimPatchApplicationResult result = ScimPatchEngine.apply(current, request, COMPATIBILITY, NOT_FOR_IDS,
				new ScimWork(budget), new Object(), features);
		if (result instanceof ScimPatchApplicationResult.Rejected rejected)
			return new Outcome(rejected.getError(), JsonObject.emptyInstance(), false, Set.of(), Set.of(), Set.of(), features);
		ScimPatchResult applied = ((ScimPatchApplicationResult.Succeeded) result).getPatchResult();
		assertEquals(applied.isModified(), applied.getResource() != current);
		return new Outcome(null, applied.getResource().getDocument(), applied.getResource() == current,
				applied.getModifiedAttributePaths(), applied.getRequestedAttributePaths(),
				applied.getSuppliedAttributePaths(), features);
	}

	private static long minimumWork(@NonNull ScimResource current, @NonNull List<@NonNull JsonObject> operations) {
		ScimPatchRequest request = request(provider(GROUP, NOT_FOR_IDS, ScimLimits.fromDefaults()), GROUP, operations);
		long low = 0, high = 100_000_000;
		while (low < high) {
			long middle = (low + high) >>> 1;
			if (apply(current, request, middle).error == null) high = middle; else low = middle + 1;
		}
		return low;
	}

	private static @NonNull List<@NonNull String> ids(@NonNull Outcome outcome) {
		assertEquals(null, outcome.error);
		return assertInstanceOf(JsonArray.class, outcome.document.getMembers().get("members")).getElements().stream()
				.map(value -> assertInstanceOf(JsonString.class, ((JsonObject) value).getMembers().get("value")).getValue())
				.toList();
	}

	private static boolean hasDuplicateIds(@NonNull ScimResource resource) {
		Set<JsonValue> seen = new LinkedHashSet<>();
		if (resource.getDocument().getMembers().get("members") instanceof JsonArray members)
			for (JsonValue member : members.getElements()) {
				JsonValue id = ((JsonObject) member).getMembers().get("value");
				if (id != null && !seen.add(id)) return true;
			}
		return false;
	}

	private static void count(@NonNull Map<@NonNull String, @NonNull Integer> seen, @NonNull String kind) {
		seen.merge(kind, 1, Integer::sum);
	}

	/** Everything a caller or an observer can see of one application. */
	private record Outcome(@Nullable ScimError error, @NonNull JsonObject document, boolean unchanged,
			@NonNull Set<@NonNull ScimAttributePath> modified, @NonNull Set<@NonNull ScimAttributePath> requested,
			@NonNull Set<@NonNull ScimAttributePath> supplied, @NonNull Set<@NonNull ScimCompatibilityFeature> features) {}
}
