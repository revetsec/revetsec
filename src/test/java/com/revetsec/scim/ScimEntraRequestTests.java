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
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Microsoft Entra ID request shapes through the public API with the Entra preset: Boolean strings and values created
 * for a {@code type eq} path, with the neighbouring input that stays refused.
 */
class ScimEntraRequestTests {
	private static final @NonNull String PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
	private static final @NonNull String USER = ScimSchema.userInstance().getId();
	private static final @NonNull ScimCompatibility ENTRA = ScimCompatibility.microsoftEntraIdInstance();
	private static final @NonNull ScimResourceType TYPE = ScimTestResourceTypes.userWithEnterpriseInstance();
	// None may be read as a Boolean. U+0131, U+017F and U+FF34 are letters that a Unicode or locale case mapping can
	// equate with an ASCII one.
	private static final @NonNull List<@NonNull String> NOT_BOOLEANS = List.of("yes", "no", "1", "0", "", " true", "true ",
			"False\\t", "T", "truee", "fals", "null", "ı", "trıe", "FALSı", "falſe", "FALſE",
			"Ｔrue");

	@Test
	void theDefaultDisableRequestDeactivatesTheUser() {
		for (String operation : List.of("{\"op\":\"Replace\",\"path\":\"active\",\"value\":\"False\"}",
				"{\"op\":\"Replace\",\"value\":{\"active\":\"False\"}}",
				"{\"op\":\"Add\",\"path\":\"active\",\"value\":\"False\"}")) {
			List<ScimCompatibilityFeature> used = new ArrayList<>();
			ScimServiceProvider provider = provider(ENTRA, new ScimObserver() {
				@Override
				public void didUseCompatibilityFeature(@NonNull ScimCompatibilityFeature feature) {
					used.add(feature);
				}
			}, TYPE);
			ScimResource current = user(provider, ",\"active\":true");
			ScimPatchRequest request = parsed(provider, TYPE, operation);
			assertEquals(EnumSet.of(ScimCompatibilityFeature.PATCH_OPERATION_NAME_CASE_INSENSITIVE,
					ScimCompatibilityFeature.BOOLEAN_STRINGS), EnumSet.copyOf(used), operation);
			ScimPatchResult result = succeeded(provider.applyPatchResult(current, request));
			assertFalse(ScimUser.fromResource(result.getResource()).isActive().orElseThrow(), operation);
			assertTrue(result.isModified());
			assertEquals(Set.of("active"), expressions(result.getModifiedAttributePaths()));
			assertEquals(Set.of("active"), expressions(result.getRequestedAttributePaths()));
			ScimAttributeSelection selection = assertInstanceOf(ScimAttributeSelectionResult.Succeeded.class,
					provider.parseAttributeSelectionResult(TYPE, "")).getAttributeSelection();
			ScimResponse response = assertInstanceOf(ScimResponseResult.Prepared.class,
					provider.patchResponseResult(result.getResource(), Set.of(), selection)).getResponse();
			assertTrue(new String(response.toHttpBodyWithPersonalData(), StandardCharsets.UTF_8).contains("\"active\":false"));
		}
	}

	@Test
	void everyAsciiLetterCaseOfTrueAndFalseIsABooleanInValuesSelectorsAndFilters() {
		assertEveryCaseIsAccepted();
	}

	@Test
	void booleanStringsDoNotDependOnTheDefaultLocale() {
		Locale previous = Locale.getDefault();
		try {
			Locale.setDefault(Locale.forLanguageTag("tr-TR"));
			assertEveryCaseIsAccepted();
			assertNonBooleansAreRefused();
		} finally {
			Locale.setDefault(previous);
		}
	}

	@Test
	void otherStringsAreStillNotBooleans() {
		assertNonBooleansAreRefused();
	}

	@Test
	void booleanStringsNeedTheFeature() {
		EnumSet<ScimCompatibilityFeature> features = EnumSet.allOf(ScimCompatibilityFeature.class);
		features.remove(ScimCompatibilityFeature.BOOLEAN_STRINGS);
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.oktaInstance(),
				ScimCompatibility.builder().features(features).build())) {
			ScimServiceProvider provider = provider(compatibility, null, TYPE);
			for (String value : List.of("true", "True", "TRUE", "false", "False", "FALSE"))
				assertNotABoolean(provider, value);
		}
	}

	@Test
	void booleanStringsAreReadOnlyWhereTheSchemaTypeIsBoolean() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimPatchResult result = succeeded(patch(provider, user(provider, ""), "{\"op\":\"Replace\",\"path\":\"displayName\",\"value\":\"False\"}"));
		assertEquals(JsonString.fromValue("False"), result.getResource().getDocument().getMembers().get("displayName"));
		assertEquals("userName eq \"True\"", assertInstanceOf(ScimFilterParseResult.Succeeded.class,
				provider.parseFilterResult(TYPE, "userName eq \"True\"")).getFilter().toScimString());
		assertEquals("type eq \"False\"", parsed(provider, TYPE, "{\"op\":\"Remove\",\"path\":\"emails[type eq \\\"False\\\"]\"}")
				.getOperations().get(0).getValueFilter().orElseThrow().toScimString());
	}

	@Test
	void oneUpdateCanDisableTheUserAndFillInMissingPhoneAndAddressValues() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		for (String kind : List.of("Add", "Replace", "add", "replace")) {
			ScimPatchResult result = succeeded(patch(provider, user(provider, ",\"active\":true"),
					operation(kind, "phoneNumbers[type eq \"mobile\"].value", "+1 201 555 0123"),
					operation(kind, "addresses[type eq \"work\"].streetAddress", "1 Main Street"),
					operation(kind, "addresses[type eq \"work\"].locality", "Springfield"),
					operation(kind, "addresses[type eq \"work\"].postalCode", "01101"),
					operation("Replace", "active", "False")));
			ScimResource updated = result.getResource();
			assertFalse(ScimUser.fromResource(updated).isActive().orElseThrow(), kind);
			assertEquals(List.of(Map.of("type", "mobile", "value", "+1 201 555 0123")), values(updated, "phoneNumbers"), kind);
			assertEquals(List.of(Map.of("type", "work", "streetAddress", "1 Main Street", "locality", "Springfield",
					"postalCode", "01101")), values(updated, "addresses"), kind);
			assertEquals(Set.of("active", "phoneNumbers", "phoneNumbers.value", "phoneNumbers.type", "addresses",
							"addresses.streetAddress", "addresses.locality", "addresses.postalCode", "addresses.type"),
					expressions(result.getRequestedAttributePaths()), kind);
			assertTrue(expressions(result.getModifiedAttributePaths()).containsAll(Set.of("active", "phoneNumbers", "addresses")), kind);
			// The candidate is an ordinary resource: a second identical update finds both values and changes nothing.
			assertFalse(succeeded(patch(provider, updated,
					operation(kind, "phoneNumbers[type eq \"mobile\"].value", "+1 201 555 0123"),
					operation(kind, "addresses[type eq \"work\"].locality", "Springfield"))).isModified(), kind);
		}
	}

	@Test
	void everyAddressFieldLandsInOneAddressValue() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		List<String> fields = List.of("formatted", "streetAddress", "locality", "region", "postalCode", "country");
		List<String> operations = new ArrayList<>();
		for (String field : fields)
			operations.add(operation("Add", "addresses[type eq \"work\"]." + field, "new " + field));
		ScimResource updated = succeeded(patch(provider, user(provider, ""), operations.toArray(String[]::new))).getResource();
		assertEquals(List.of(Map.of("type", "work", "formatted", "new formatted", "streetAddress", "new streetAddress",
				"locality", "new locality", "region", "new region", "postalCode", "new postalCode", "country", "new country")),
				values(updated, "addresses"));
		for (String field : fields) {
			ScimResource one = succeeded(patch(provider, user(provider, ""),
					operation("Add", "addresses[type eq \"work\"]." + field, "only"))).getResource();
			assertEquals(List.of(Map.of("type", "work", field, "only")), values(one, "addresses"), field);
		}
		// Attribute names in a path ignore ASCII letter case, and a core schema prefix names the same attribute.
		assertEquals(List.of(Map.of("type", "other", "formatted", "Room 5", "region", "MA")), values(succeeded(patch(provider,
				user(provider, ""), operation("Add", "addresses[type eq \"other\"].Formatted", "Room 5"),
				operation("Add", USER + ":Addresses[Type eq \"other\"].region", "MA"))).getResource(), "addresses"));
	}

	@Test
	void createdValuesLeaveOtherValuesAndThePrimaryAlone() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimResource current = user(provider, ",\"phoneNumbers\":[{\"type\":\"work\",\"value\":\"1\",\"primary\":true}],"
				+ "\"addresses\":[{\"type\":\"home\",\"locality\":\"Salem\",\"primary\":true}]");
		ScimResource updated = succeeded(patch(provider, current,
				operation("Add", "phoneNumbers[type eq \"mobile\"].value", "2"),
				operation("Add", "addresses[type eq \"work\"].locality", "Boston"))).getResource();
		assertEquals(List.of(Map.of("type", "work", "value", "1", "primary", "true"), Map.of("type", "mobile", "value", "2")),
				values(updated, "phoneNumbers"));
		assertEquals(List.of(Map.of("type", "home", "locality", "Salem", "primary", "true"),
				Map.of("type", "work", "locality", "Boston")), values(updated, "addresses"));
		// Once the value exists, a later operation may make it the only primary one.
		ScimResource promoted = succeeded(patch(provider, current,
				operation("Add", "addresses[type eq \"work\"].locality", "Boston"),
				operation("Add", "addresses[type eq \"work\"].primary", "True"))).getResource();
		assertEquals(List.of(Map.of("type", "home", "locality", "Salem", "primary", "false"),
				Map.of("type", "work", "locality", "Boston", "primary", "true")), values(promoted, "addresses"));
	}

	@Test
	void accessRelatedAndOtherAttributesAreNeverCreatedFromAPath() {
		// Every other feature stays on, so only the creation rule can refuse.
		ScimServiceProvider provider = provider(ScimCompatibility.builder()
				.features(EnumSet.allOf(ScimCompatibilityFeature.class)).build(), null, TYPE, ScimResourceType.groupInstance());
		ScimResource current = user(provider, "");
		for (String attribute : List.of("roles", "entitlements", "ims", "photos", "x509Certificates"))
			for (String kind : List.of("Add", "Replace"))
				noTarget(patch(provider, current, operation(kind, attribute + "[type eq \"work\"].value", "YQ==")), attribute);
		assertEquals(ScimErrorType.MUTABILITY, rejected(patch(provider, current,
				operation("Add", "groups[type eq \"direct\"].value", "g1"))).getErrorType().orElseThrow());
		ScimResource group = ScimResource.withResourceType(ScimResourceType.groupInstance()).document(JsonObject.builder()
				.put("schemas", JsonArray.fromElements(List.of(JsonString.fromValue(ScimSchema.groupInstance().getId()))))
				.put("displayName", "Team").build()).build();
		noTarget(patch(provider, group, operation("Add", "members[type eq \"User\"].value", "u1")), "members");
	}

	@Test
	void onlyASingleTypeSelectorWithAListedFieldAndTextCreatesAValue() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimResource current = user(provider, "");
		for (String path : List.of("phoneNumbers[type eq \"mobile\"].type", "phoneNumbers[type eq \"mobile\"].display",
				"addresses[type eq \"work\"].type", "emails[type eq \"work\"].display",
				"phoneNumbers[value eq \"1\"].value", "phoneNumbers[display eq \"mobile\"].value",
				"phoneNumbers[type co \"mobile\"].value", "phoneNumbers[type pr].value", "phoneNumbers[not (type eq \"home\" or type pr)].value",
				"phoneNumbers[type eq \"mobile\" and primary eq true].value", "phoneNumbers[type eq \"mobile\" or type eq \"work\"].value",
				"addresses[locality eq \"Boston\"].locality", "addresses[country eq \"US\"].streetAddress"))
			noTarget(patch(provider, current, operation("Add", path, "x")), path);
		for (String path : List.of("phoneNumbers[type eq \"mobile\"].primary", "addresses[type eq \"work\"].primary"))
			noTarget(patch(provider, current, operation("Add", path, "true")), path);
		for (String path : List.of("phoneNumbers[type eq \"mobile\"].value", "addresses[type eq \"work\"].locality")) {
			noTarget(patch(provider, current, operation("Add", path, "")), path);
			noTarget(patch(provider, current, "{\"op\":\"Replace\",\"path\":" + text(path) + ",\"value\":null}"), path);
		}
		noTarget(patch(provider, current, "{\"op\":\"Add\",\"path\":" + text("addresses[type eq \"work\"]")
				+ ",\"value\":{\"locality\":\"Boston\"}}"), "whole value");
		// addresses has no value sub-attribute, so this path does not exist at all.
		assertEquals(ScimErrorType.INVALID_PATH, assertInstanceOf(ScimPatchParseResult.Rejected.class,
				parse(provider, TYPE, operation("Add", "addresses[type eq \"work\"].value", "x"))).getError().getErrorType().orElseThrow());
	}

	@Test
	void removingAnAbsentValueCreatesNothing() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimResource current = user(provider, "");
		for (String path : List.of("phoneNumbers[type eq \"mobile\"].value", "phoneNumbers[type eq \"mobile\"]",
				"addresses[type eq \"work\"].locality", "addresses[type eq \"work\"]")) {
			ScimPatchResult result = succeeded(patch(provider, current, "{\"op\":\"Remove\",\"path\":" + text(path) + "}"));
			assertFalse(result.isModified(), path);
			assertSame(current, result.getResource(), path);
		}
	}

	@Test
	void creatingAPhoneOrAddressNeedsTheFeatureAndTheBuiltInUserSchema() {
		EnumSet<ScimCompatibilityFeature> features = EnumSet.allOf(ScimCompatibilityFeature.class);
		features.remove(ScimCompatibilityFeature.PATCH_VALUE_PATH_UPSERT);
		ScimServiceProvider without = provider(ScimCompatibility.builder().features(features).build(), null, TYPE);
		ScimAttributeDefinition phones = ScimSchemas.attribute(ScimSchema.userInstance().getAttributes(), "phoneNumbers").orElseThrow();
		ScimAttributeDefinition addresses = ScimSchemas.attribute(ScimSchema.userInstance().getAttributes(), "addresses").orElseThrow();
		ScimSchema extension = ScimSchema.withId("urn:example:contact").name("Contact").attributes(List.of(phones, addresses)).build();
		ScimResourceType extended = ScimResourceType.withName("User").endpoint("/Users").schema(ScimSchema.userInstance())
				.schemaExtensions(List.of(ScimSchemaExtension.fromSchema(extension, false))).build();
		ScimResourceType custom = ScimResourceType.withName("Contact").endpoint("/Contacts").schema(extension).build();
		ScimServiceProvider provider = provider(ENTRA, null, extended, custom);
		ScimResource contact = ScimResource.withResourceType(custom).document(JsonObject.builder()
				.put("schemas", JsonArray.fromElements(List.of(JsonString.fromValue("urn:example:contact")))).build()).build();
		for (String path : List.of("phoneNumbers[type eq \"mobile\"].value", "addresses[type eq \"work\"].locality")) {
			noTarget(patch(without, user(without, ""), operation("Add", path, "x")), path);
			noTarget(patch(provider, user(provider, ""), operation("Add", "urn:example:contact:" + path, "x")), path);
			noTarget(patch(provider, contact, operation("Add", path, "x")), path);
			assertTrue(succeeded(patch(provider, user(provider, ""), operation("Add", path, "x"))).isModified(), path);
		}
	}

	private static void assertEveryCaseIsAccepted() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimResource current = user(provider, "");
		for (String word : List.of("true", "false")) {
			boolean expected = word.equals("true");
			for (String value : letterCases(word)) {
				for (String operation : List.of("{\"op\":\"Replace\",\"path\":\"active\",\"value\":\"" + value + "\"}",
						"{\"op\":\"Replace\",\"value\":{\"active\":\"" + value + "\"}}"))
					assertEquals(expected, ScimUser.fromResource(succeeded(patch(provider, current, operation)).getResource())
							.isActive().orElseThrow(), value);
				ScimResource created = assertInstanceOf(ScimResourceParseResult.Succeeded.class,
						provider.parseResourceResult(TYPE, body(",\"active\":\"" + value + "\""))).getResource();
				assertEquals(expected, ScimUser.fromResource(created).isActive().orElseThrow(), value);
				assertEquals("primary eq " + word, parsed(provider, TYPE, operation("Replace", "roles[primary eq \"" + value
						+ "\"].value", "B")).getOperations().get(0).getValueFilter().orElseThrow().toScimString(), value);
				assertEquals("active eq " + word, assertInstanceOf(ScimFilterParseResult.Succeeded.class,
						provider.parseFilterResult(TYPE, "active eq \"" + value + "\"")).getFilter().toScimString(), value);
			}
		}
	}

	private static void assertNonBooleansAreRefused() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		for (String value : NOT_BOOLEANS)
			assertNotABoolean(provider, value);
		// A JSON number, array or object is not a Boolean string either.
		for (String value : List.of("1", "0", "[\"False\"]", "{\"value\":\"False\"}"))
			assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, TYPE,
					"{\"op\":\"Replace\",\"path\":\"active\",\"value\":" + value + "}"), value);
	}

	private static void assertNotABoolean(@NonNull ScimServiceProvider provider, @NonNull String value) {
		for (String operation : List.of("{\"op\":\"replace\",\"path\":\"active\",\"value\":\"" + value + "\"}",
				"{\"op\":\"replace\",\"value\":{\"active\":\"" + value + "\"}}"))
			assertEquals(ScimErrorType.INVALID_VALUE, assertInstanceOf(ScimPatchParseResult.Rejected.class,
					parse(provider, TYPE, operation), value).getError().getErrorType().orElseThrow(), value);
		assertEquals(ScimErrorType.INVALID_VALUE, assertInstanceOf(ScimResourceParseResult.Rejected.class,
				provider.parseResourceResult(TYPE, body(",\"active\":\"" + value + "\"")), value).getError().getErrorType().orElseThrow(), value);
		assertEquals(ScimErrorType.INVALID_PATH, assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, TYPE,
				"{\"op\":\"remove\",\"path\":" + text("roles[primary eq \"" + value + "\"]") + "}"), value).getError().getErrorType().orElseThrow(), value);
		assertEquals(ScimErrorType.INVALID_FILTER, assertInstanceOf(ScimFilterParseResult.Rejected.class,
				provider.parseFilterResult(TYPE, "active eq \"" + value + "\""), value).getError().getErrorType().orElseThrow(), value);
	}

	/** Every mix of upper- and lowercase ASCII letters, by arithmetic rather than by a case mapping. */
	private static @NonNull List<@NonNull String> letterCases(@NonNull String word) {
		List<String> cases = new ArrayList<>();
		for (int mask = 0; mask < 1 << word.length(); ++mask) {
			char[] letters = word.toCharArray();
			for (int index = 0; index < letters.length; ++index)
				if ((mask & 1 << index) != 0)
					letters[index] = (char) (letters[index] - ('a' - 'A'));
			cases.add(new String(letters));
		}
		return cases;
	}

	private static @NonNull ScimServiceProvider provider(@NonNull ScimCompatibility compatibility, @Nullable ScimObserver observer,
			@NonNull ScimResourceType @NonNull ... types) {
		ScimFilterPolicy policy = ScimFilterPolicy.builder().allowedComparisons(Map.of("active", Set.of(ScimComparisonOperator.EQ),
				"userName", Set.of(ScimComparisonOperator.EQ))).build();
		Map<ScimResourceType, ScimFilterPolicy> policies = new HashMap<>();
		for (ScimResourceType type : types)
			policies.put(type, type.getSchema().getId().equals(USER) ? policy : ScimFilterPolicy.builder().build());
		return ScimServiceProvider.builder().baseUri(URI.create("https://example.invalid/scim/")).resourceTypes(List.of(types))
				.compatibility(compatibility).observer(observer)
				.serviceProviderConfig(ScimServiceProviderConfig.builder().patchSupported(true).filterSupported(true).build())
				.filterPolicies(policies)
				.stringMatching((path, definition, operator, value, literal) -> operator == ScimComparisonOperator.EQ
						? ScimStringMatchResult.fromMatched(value.equals(literal))
						: ScimStringMatchResult.fromMatched(operator == ScimComparisonOperator.CO && value.contains(literal)))
				.build();
	}

	private static byte @NonNull [] body(@NonNull String fields) {
		return ("{\"schemas\":[\"" + USER + "\"],\"userName\":\"ada\"" + fields + "}").getBytes(StandardCharsets.UTF_8);
	}

	private static @NonNull ScimResource user(@NonNull ScimServiceProvider provider, @NonNull String fields) {
		ScimResource parsed = assertInstanceOf(ScimResourceParseResult.Succeeded.class,
				provider.parseResourceResult(provider.getResourceTypes().get(0), body(fields))).getResource();
		JsonObject.Builder stored = JsonObject.builder().put("id", "user-1");
		parsed.getDocument().getMembers().forEach(stored::put);
		return parsed.copy().document(stored.build()).finish();
	}

	private static @NonNull String text(@NonNull String value) {
		return "\"" + value.replace("\"", "\\\"") + "\"";
	}

	private static @NonNull String operation(@NonNull String kind, @NonNull String path, @NonNull String value) {
		return "{\"op\":\"" + kind + "\",\"path\":" + text(path) + ",\"value\":" + text(value) + "}";
	}

	private static @NonNull ScimPatchParseResult parse(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type,
			@NonNull String @NonNull ... operations) {
		return provider.parsePatchRequestResult(type, List.of("application/scim+json"), ("{\"schemas\":[\"" + PATCH
				+ "\"],\"Operations\":[" + String.join(",", operations) + "]}").getBytes(StandardCharsets.UTF_8));
	}

	private static @NonNull ScimPatchRequest parsed(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type,
			@NonNull String @NonNull ... operations) {
		return assertInstanceOf(ScimPatchParseResult.Succeeded.class, parse(provider, type, operations),
				() -> String.join(",", operations)).getPatchRequest();
	}

	private static @NonNull ScimPatchApplicationResult patch(@NonNull ScimServiceProvider provider, @NonNull ScimResource current,
			@NonNull String @NonNull ... operations) {
		return provider.applyPatchResult(current, parsed(provider, current.getResourceType(), operations));
	}

	private static @NonNull ScimPatchResult succeeded(@NonNull ScimPatchApplicationResult result) {
		return assertInstanceOf(ScimPatchApplicationResult.Succeeded.class, result).getPatchResult();
	}

	private static @NonNull ScimError rejected(@NonNull ScimPatchApplicationResult result) {
		return assertInstanceOf(ScimPatchApplicationResult.Rejected.class, result).getError();
	}

	private static void noTarget(@NonNull ScimPatchApplicationResult result, @NonNull String message) {
		assertSame(ScimError.noTargetInstance(), assertInstanceOf(ScimPatchApplicationResult.Rejected.class, result, message).getError(), message);
	}

	private static @NonNull Set<@NonNull String> expressions(@NonNull Set<@NonNull ScimAttributePath> paths) {
		Set<String> expressions = new HashSet<>();
		for (ScimAttributePath path : paths)
			expressions.add(path.toScimString());
		return expressions;
	}

	/** Each stored value as its exact members: strings as their text, everything else as JSON. */
	private static @NonNull List<@NonNull Map<@NonNull String, @NonNull String>> values(@NonNull ScimResource resource, @NonNull String attribute) {
		List<Map<String, String>> values = new ArrayList<>();
		for (JsonValue value : assertInstanceOf(JsonArray.class, resource.getDocument().getMembers().get(attribute)).getElements()) {
			Map<String, String> members = new HashMap<>();
			for (Map.Entry<String, JsonValue> member : assertInstanceOf(JsonObject.class, value).getMembers().entrySet())
				members.put(member.getKey(), member.getValue() instanceof JsonString string ? string.getValue() : member.getValue().toJson());
			values.add(members);
		}
		return values;
	}
}
