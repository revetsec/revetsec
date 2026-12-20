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

import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonDocument;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseResult;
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
 * Microsoft Entra ID request shapes through the public API with the Entra preset: Boolean strings, values created for
 * a {@code type eq} path, manager shapes, role display names and nulls for extension attributes outside their
 * extension object, with the neighbouring input that stays refused.
 */
class ScimEntraRequestTests {
	private static final @NonNull String PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
	private static final @NonNull String USER = ScimSchema.userInstance().getId();
	private static final @NonNull String ENTERPRISE = ScimSchema.enterpriseUserInstance().getId();
	private static final @NonNull String MANAGER = ENTERPRISE + ":manager";
	private static final @NonNull String STORED_MANAGER = ",\"" + ENTERPRISE
			+ "\":{\"department\":\"Sales\",\"manager\":{\"value\":\"boss-1\",\"$ref\":\"../Users/boss-1\",\"displayName\":\"Boss One\"}}";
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

	@Test
	void everyManagerShapeSetsTheManager() {
		Map<String, Map<String, String>> shapes = Map.of(
				"\"boss-2\"", Map.of("value", "boss-2"),
				"{\"value\":\"boss-2\"}", Map.of("value", "boss-2"),
				"[{\"value\":\"boss-2\"}]", Map.of("value", "boss-2"),
				"[{\"$ref\":\"../Users/boss-2\",\"value\":\"boss-2\"}]", Map.of("value", "boss-2", "$ref", "../Users/boss-2"));
		for (Map.Entry<String, Map<String, String>> shape : shapes.entrySet())
			for (String operation : managerOperations(shape.getKey()))
				for (String stored : List.of("", STORED_MANAGER)) {
					ScimServiceProvider provider = provider(ENTRA, null, TYPE);
					ScimPatchResult result = succeeded(patch(provider, user(provider, stored), operation));
					// The old manager's reference and display name never stay with the new manager.
					assertEquals(shape.getValue(), manager(result.getResource()), operation);
					assertTrue(result.isModified(), operation);
					// Authorization sees the qualified attribute whatever the request called it.
					assertTrue(expressions(result.getRequestedAttributePaths()).contains(MANAGER), operation);
					assertTrue(expressions(result.getSuppliedAttributePaths()).contains(MANAGER + ".value"), operation);
					assertTrue(expressions(result.getModifiedAttributePaths()).containsAll(Set.of(MANAGER, MANAGER + ".value")), operation);
				}
	}

	@Test
	void anEmptyManagerRemovesTheManagerAndNothingElse() {
		for (String shape : List.of("\"\"", "{\"value\":\"\"}", "{\"Value\":\"\"}", "[{\"value\":\"\"}]", "{\"value\":\"\",\"$ref\":\"\"}",
				"{\"value\":\"\",\"$ref\":null,\"displayName\":\"\"}"))
			for (String operation : managerOperations(shape)) {
				ScimServiceProvider provider = provider(ENTRA, null, TYPE);
				ScimPatchResult result = succeeded(patch(provider, user(provider, STORED_MANAGER), operation));
				assertEquals(Map.of("department", "\"Sales\""), enterprise(result.getResource()), operation);
				assertTrue(expressions(result.getRequestedAttributePaths()).contains(MANAGER), operation);
				assertTrue(expressions(result.getModifiedAttributePaths()).contains(MANAGER), operation);
				ScimResource without = user(provider, ",\"" + ENTERPRISE + "\":{\"department\":\"Sales\"}");
				assertFalse(succeeded(patch(provider, without, operation)).isModified(), operation);
			}
	}

	@Test
	void managerShapesAreReadTheSameWayInResourceBodies() {
		for (boolean replacement : List.of(false, true))
			for (Map.Entry<String, Map<String, String>> shape : Map.of("\"boss-2\"", Map.of("value", "boss-2"),
					"[{\"value\":\"boss-2\"}]", Map.of("value", "boss-2"), "\"\"", Map.<String, String>of(),
					"{\"value\":\"\"}", Map.<String, String>of()).entrySet()) {
				List<ScimCompatibilityFeature> used = new ArrayList<>();
				ScimServiceProvider provider = provider(ENTRA, recording(used), TYPE);
				ScimResource current = user(provider, STORED_MANAGER);
				used.clear();
				byte[] body = body(",\"" + ENTERPRISE + "\":{\"department\":\"Sales\",\"manager\":" + shape.getKey() + "}");
				ScimResource resource = assertInstanceOf(ScimResourceParseResult.Succeeded.class, replacement
						? provider.parseReplacementResult(TYPE, current, body) : provider.parseResourceResult(TYPE, body), shape.getKey()).getResource();
				assertEquals(shape.getValue().isEmpty() ? Set.of("department") : Set.of("department", "manager"), enterprise(resource).keySet());
				if (!shape.getValue().isEmpty() && !replacement)
					assertEquals(shape.getValue(), manager(resource));
				assertTrue(used.contains(ScimCompatibilityFeature.ENTERPRISE_MANAGER_SHAPES), shape.getKey());
			}
	}

	@Test
	void otherManagerValuesAreStillRefused() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		for (String value : List.of("[]", "[\"boss-2\"]", "[\"\"]", "[null]", "[[{\"value\":\"boss-2\"}]]",
				"[{\"value\":\"boss-2\"},{\"value\":\"boss-3\"}]", "[{\"value\":\"boss-2\"},{\"value\":\"boss-2\"}]", "7", "true",
				"\"bulkId:1\"", "{\"value\":[\"boss-2\"]}", "{\"value\":\"\",\"$ref\":\"../Users/boss-2\"}",
				"{\"value\":\"\",\"displayName\":\"Boss Two\"}", "{\"value\":\"\",\"mail\":\"\"}", "{\"value\":\"boss-2\",\"mail\":\"boss@example.invalid\"}")) {
			for (String operation : managerOperations(value))
				assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, TYPE, operation), operation);
			byte[] body = body(",\"" + ENTERPRISE + "\":{\"manager\":" + value + "}");
			assertInstanceOf(ScimResourceParseResult.Rejected.class, provider.parseResourceResult(TYPE, body), value);
			assertInstanceOf(ScimResourceParseResult.Rejected.class,
					provider.parseReplacementResult(TYPE, user(provider, STORED_MANAGER), body), value);
		}
		for (String value : List.of("{\"value\":\"\",\"VALUE\":\"\"}", "{\"value\":\"\",\"VALUE\":\"boss-2\"}"))
			for (String operation : managerOperations(value))
				assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, TYPE, operation), operation);
		// Only the manager attribute itself can be empty; its value sub-attribute cannot.
		assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, TYPE, operation("Replace", MANAGER + ".value", "")));
	}

	@Test
	void managerShapesNeedTheFeature() {
		EnumSet<ScimCompatibilityFeature> features = EnumSet.allOf(ScimCompatibilityFeature.class);
		features.remove(ScimCompatibilityFeature.ENTERPRISE_MANAGER_SHAPES);
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.oktaInstance(),
				ScimCompatibility.builder().features(features).build())) {
			ScimServiceProvider provider = provider(compatibility, null, TYPE);
			for (String value : List.of("\"boss-2\"", "[{\"value\":\"boss-2\"}]", "\"\"", "{\"value\":\"\"}"))
				assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, TYPE,
						"{\"op\":\"replace\",\"path\":\"" + MANAGER + "\",\"value\":" + value + "}"), value);
			assertEquals(ScimErrorType.INVALID_PATH, unparsed(provider, TYPE,
					"{\"op\":\"replace\",\"path\":\"manager\",\"value\":{\"value\":\"boss-2\"}}"));
		}
		ScimServiceProvider only = provider(ScimCompatibility.builder()
				.features(Set.of(ScimCompatibilityFeature.ENTERPRISE_MANAGER_SHAPES)).build(), null, TYPE);
		assertEquals(Map.of("value", "boss-2"), manager(succeeded(patch(only, user(only, ""),
				"{\"op\":\"replace\",\"path\":\"manager\",\"value\":\"boss-2\"}")).getResource()));
	}

	@Test
	void noOtherAttributeAcceptsTheManagerShapes() {
		ScimAttributeDefinition lookalike = ScimSchemas.attribute(ScimSchema.enterpriseUserInstance().getAttributes(), "manager").orElseThrow();
		ScimSchema other = ScimSchema.withId("urn:example:hr").name("HR").attributes(List.of(lookalike)).build();
		ScimResourceType type = extended(ScimSchema.userInstance(), ScimSchema.enterpriseUserInstance(), other);
		ScimServiceProvider provider = provider(ENTRA, null, type, ScimResourceType.groupInstance());
		for (String value : List.of("\"x\"", "\"\"", "[{\"value\":\"x\"}]"))
			assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, type,
					"{\"op\":\"Replace\",\"path\":\"urn:example:hr:manager\",\"value\":" + value + "}"), value);
		for (String attribute : List.of("roles", "entitlements", "emails", "addresses", "name"))
			for (String value : List.of("\"x\"", "\"\"", "[\"x\"]", "[\"\"]"))
				assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, type,
						"{\"op\":\"Add\",\"path\":\"" + attribute + "\",\"value\":" + value + "}"), attribute + value);
		assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, type, "{\"op\":\"Replace\",\"path\":\"name\",\"value\":[{\"givenName\":\"x\"}]}"));
		for (String value : List.of("\"u1\"", "\"\"", "[\"u1\"]", "{\"value\":\"\"}", "[{\"value\":\"\"}]"))
			assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, ScimResourceType.groupInstance(),
					"{\"op\":\"Add\",\"path\":\"members\",\"value\":" + value + "}"), value);
	}

	@Test
	void theBarePathNamesTheManagerOnlyWhenNothingElseDefinesIt() {
		ScimAttributeDefinition lookalike = ScimSchemas.attribute(ScimSchema.enterpriseUserInstance().getAttributes(), "manager").orElseThrow();
		ScimSchema other = ScimSchema.withId("urn:example:hr").name("HR").attributes(List.of(lookalike)).build();
		ScimSchema unrelated = ScimSchema.withId("urn:example:badge").name("Badge")
				.attributes(List.of(ScimAttributeDefinition.withName("badge").build())).build();
		String operation = "{\"op\":\"Add\",\"path\":\"manager\",\"value\":{\"value\":\"boss-2\"}}";
		for (List<ScimSchema> extensions : List.of(List.<ScimSchema>of(), List.of(unrelated), List.of(other),
				List.of(ScimSchema.enterpriseUserInstance(), other), List.of(other, ScimSchema.enterpriseUserInstance()))) {
			ScimResourceType type = extended(ScimSchema.userInstance(), extensions.toArray(ScimSchema[]::new));
			assertEquals(ScimErrorType.INVALID_PATH, unparsed(provider(ENTRA, null, type), type, operation));
		}
		ScimResourceType beside = extended(ScimSchema.userInstance(), unrelated, ScimSchema.enterpriseUserInstance());
		assertEquals(MANAGER, parsed(provider(ENTRA, null, beside), beside, operation).getOperations().get(0)
				.getAttributePath().orElseThrow().toScimString());
		// An attribute of the core schema always wins, with its own rules.
		ScimSchema core = ScimSchema.withId("urn:example:staff").name("Staff")
				.attributes(List.of(ScimAttributeDefinition.withName("manager").build())).build();
		ScimResourceType staff = extended(core, ScimSchema.enterpriseUserInstance());
		ScimServiceProvider provider = provider(ENTRA, null, staff);
		assertEquals("manager", parsed(provider, staff, operation("Add", "manager", "boss-2")).getOperations().get(0)
				.getAttributePath().orElseThrow().toScimString());
		assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, staff, operation));
		// Nothing else becomes reachable without its schema.
		ScimServiceProvider standard = provider(ENTRA, null, TYPE);
		for (String path : List.of("manager.value", "manager.$ref", "manager[value eq \"boss-1\"]", "department", "managers", USER + ":manager"))
			assertEquals(ScimErrorType.INVALID_PATH, unparsed(standard, TYPE, operation("Replace", path, "boss-2")), path);
		assertEquals(ScimErrorType.INVALID_PATH, unparsed(standard, TYPE, "{\"op\":\"Add\",\"value\":{\"manager\":\"boss-2\"}}"));
		assertInstanceOf(ScimFilterParseResult.Rejected.class, standard.parseFilterResult(TYPE, "manager.value eq \"boss-1\""));
		// Remove takes the same path.
		assertEquals(Set.of("department"), enterprise(succeeded(patch(standard, user(standard, STORED_MANAGER),
				"{\"op\":\"Remove\",\"path\":\"Manager\"}")).getResource()).keySet());
	}

	@Test
	void aRoleDisplayNameIsIgnoredAndTheRoleIsTheOneItsValueNames() {
		String sent = "[{\"primary\":false,\"type\":\"AppRole\",\"displayName\":\"Administrator\",\"value\":\"reader\"},"
				+ "{\"value\":\"writer\",\"display\":\"Writer\",\"DisplayName\":null}]";
		List<Map<String, String>> expected = List.of(Map.of("primary", "false", "type", "AppRole", "value", "reader"),
				Map.of("value", "writer", "display", "Writer"));
		List<ScimCompatibilityFeature> used = new ArrayList<>();
		ScimServiceProvider provider = provider(ENTRA, recording(used), TYPE);
		assertEquals(expected, values(user(provider, ",\"roles\":" + sent), "roles"));
		assertEquals(List.of(ScimCompatibilityFeature.ROLE_DISPLAY_NAME_IGNORED), used);
		ScimResource current = user(provider, "");
		assertEquals(expected, values(assertInstanceOf(ScimResourceParseResult.Succeeded.class,
				provider.parseReplacementResult(TYPE, current, body(",\"roles\":" + sent))).getResource(), "roles"));
		for (String operation : List.of("{\"op\":\"Add\",\"path\":\"roles\",\"value\":" + sent + "}",
				"{\"op\":\"Replace\",\"value\":{\"roles\":" + sent + "}}")) {
			ScimPatchResult result = succeeded(patch(provider, current, operation));
			assertEquals(expected, values(result.getResource(), "roles"), operation);
			for (Set<ScimAttributePath> paths : List.of(result.getRequestedAttributePaths(), result.getSuppliedAttributePaths()))
				assertFalse(expressions(paths).contains("roles.displayName"), operation);
		}
		assertEquals(List.of(Map.of("value", "writer")), values(succeeded(patch(provider, user(provider, ",\"roles\":[{\"value\":\"reader\"}]"),
				"{\"op\":\"Replace\",\"path\":" + text("roles[value eq \"reader\"]")
						+ ",\"value\":{\"value\":\"writer\",\"displayName\":\"Writer\"}}")).getResource(), "roles"));
	}

	@Test
	void aRoleDisplayNameNeverStandsInForTheRoleValue() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		for (String role : List.of("{\"displayName\":\"Administrator\"}", "{\"type\":\"AppRole\",\"displayName\":\"Administrator\"}",
				"{\"value\":\"\",\"displayName\":\"Administrator\"}", "{\"value\":null,\"displayName\":\"Administrator\"}",
				"{\"display\":\"Administrator\",\"displayName\":\"Administrator\"}", "{\"value\":\"reader\",\"displayName\":7}",
				"{\"value\":\"reader\",\"displayName\":{\"value\":\"admin\"}}", "{\"value\":\"reader\",\"displayName\":[\"admin\"]}",
				"{\"value\":\"reader\",\"name\":\"Administrator\"}",
				"{\"value\":\"reader\",\"displayName\":\"Administrator\",\"id\":\"admin\"}")) {
			assertRoleRefused(provider, "roles", role);
			assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, TYPE, "{\"op\":\"Replace\",\"path\":"
					+ text("roles[value eq \"reader\"]") + ",\"value\":" + role + "}"), role);
		}
		for (String attribute : List.of("entitlements", "emails", "phoneNumbers", "ims"))
			assertRoleRefused(provider, attribute, "{\"value\":\"reader\",\"displayName\":\"Administrator\"}");
		for (String path : List.of("roles.displayName", "roles[displayName eq \"Administrator\"]", "roles[value eq \"reader\"].displayName"))
			assertEquals(ScimErrorType.INVALID_PATH, unparsed(provider, TYPE, operation("Replace", path, "x")), path);
	}

	@Test
	void ignoringARoleDisplayNameNeedsTheFeatureAndTheStandardUserSchema() {
		String role = "{\"value\":\"reader\",\"displayName\":\"Reader\"}";
		EnumSet<ScimCompatibilityFeature> features = EnumSet.allOf(ScimCompatibilityFeature.class);
		features.remove(ScimCompatibilityFeature.ROLE_DISPLAY_NAME_IGNORED);
		features.remove(ScimCompatibilityFeature.IGNORE_UNKNOWN_ATTRIBUTES);
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.oktaInstance(),
				ScimCompatibility.builder().features(features).build()))
			assertRoleRefused(provider(compatibility, null, TYPE), "roles", role);
		ScimAttributeDefinition roles = ScimSchemas.attribute(ScimSchema.userInstance().getAttributes(), "roles").orElseThrow();
		ScimSchema schema = ScimSchema.withId("urn:example:staff").name("Staff").attributes(List.of(roles)).build();
		ScimResourceType staff = extended(schema);
		ScimResourceType user = extended(ScimSchema.userInstance(), schema);
		ScimServiceProvider provider = provider(ENTRA, null, user, staff);
		assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, staff, "{\"op\":\"Add\",\"path\":\"roles\",\"value\":[" + role + "]}"));
		assertEquals(ScimErrorType.INVALID_VALUE, unparsed(provider, user, "{\"op\":\"Add\",\"path\":\"urn:example:staff:roles\",\"value\":[" + role + "]}"));
	}

	@Test
	void aTopLevelNullForAnExtensionAttributeChangesNothing() {
		for (boolean replacement : List.of(false, true))
			for (Map.Entry<String, Map<String, String>> sent : Map.of(
					",\"department\":null,\"manager\":null", Map.<String, String>of(),
					",\"Department\":null,\"EMPLOYEENUMBER\":null", Map.<String, String>of(),
					",\"department\":null,\"" + ENTERPRISE + "\":{\"department\":\"Support\"}", Map.of("department", "\"Support\"")).entrySet()) {
				List<ScimCompatibilityFeature> used = new ArrayList<>();
				ScimServiceProvider provider = provider(ENTRA, recording(used), TYPE);
				ScimResource current = user(provider, ",\"" + ENTERPRISE + "\":{\"department\":\"Sales\"}");
				used.clear();
				ScimResourceParseResult.Succeeded result = assertInstanceOf(ScimResourceParseResult.Succeeded.class, replacement
						? provider.parseReplacementResult(TYPE, current, body(sent.getKey())) : provider.parseResourceResult(TYPE, body(sent.getKey())),
						sent.getKey());
				// Outside its extension object the null is no instruction: PUT clears an omitted department either way.
				assertEquals(sent.getValue(), result.getResource().getExtension(ENTERPRISE).isEmpty() ? Map.of() : enterprise(result.getResource()), sent.getKey());
				for (String name : result.getResource().getDocument().getMembers().keySet())
					assertTrue(Set.of("schemas", "id", "userName", ENTERPRISE).contains(name), name);
				assertTrue(used.contains(ScimCompatibilityFeature.TOP_LEVEL_EXTENSION_NULLS_IGNORED), sent.getKey());
				assertEquals(sent.getValue().isEmpty() ? Set.of("userName") : Set.of("userName", ENTERPRISE + ":department"),
						expressions(result.getSuppliedAttributePaths()), sent.getKey());
			}
	}

	@Test
	void everyWorkBudgetEitherReadsTheWholeBodyOrRefusesItAsTooLarge() {
		JsonDocument document = assertInstanceOf(JsonParseResult.Succeeded.class, JsonCodec.parseResult(
				body(",\"department\":null,\"manager\":null"), JsonLimits.scim(2_048, 1_000))).getDocument();
		long budget = 1;
		for (; ; budget++) {
			ScimResourceParseResult result = ScimResources.create(TYPE, document, ENTRA, new ScimWork(budget), new Object());
			if (result instanceof ScimResourceParseResult.Succeeded)
				break;
			assertSame(ScimError.requestTooLargeInstance(), assertInstanceOf(ScimResourceParseResult.Rejected.class, result).getError(), "Budget " + budget);
		}
		assertTrue(budget > ScimSchema.enterpriseUserInstance().getAttributes().size());
	}

	@Test
	void onlyANullForARegisteredExtensionAttributeIsIgnoredAtTheTopLevel() {
		ScimServiceProvider provider = provider(ENTRA, null, TYPE);
		ScimResource current = user(provider, "");
		for (String sent : List.of("\"department\":\"Sales\"", "\"department\":\"\"", "\"department\":false", "\"department\":[]",
				"\"department\":{}", "\"manager\":\"boss-1\"", "\"manager\":{\"value\":\"boss-1\"}", "\"manager\":{\"value\":null}", "\"manager\":\"\"",
				"\"unknown\":null", "\"manager.value\":null", "\"" + MANAGER + "\":null", "\"urn:example:staff\":null",
				"\"department\":null,\"unknown\":null", "\"department\":null,\"manager\":\"boss-1\"", "\"name\":{\"department\":null}",
				"\"emails\":[{\"value\":\"a@example.com\",\"department\":null}]")) {
			assertEquals(ScimErrorType.INVALID_VALUE, refused(provider, TYPE, sent), sent);
			assertEquals(ScimErrorType.INVALID_VALUE, assertInstanceOf(ScimResourceParseResult.Rejected.class,
					provider.parseReplacementResult(TYPE, current, body("," + sent)), sent).getError().getErrorType().orElseThrow(), sent);
		}
		assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, TYPE, "{\"op\":\"Replace\",\"value\":{\"department\":null}}"));
		// The name counts only while the resource type registers the extension that declares it.
		ScimResourceType plain = extended(ScimSchema.userInstance());
		ScimResourceType staff = extended(ScimSchema.userInstance(), ScimSchema.withId("urn:example:staff").name("Staff").attributes(List.of(
				ScimAttributeDefinition.withName("badge").build())).build());
		for (String name : List.of("department", "manager")) {
			assertEquals(ScimErrorType.INVALID_VALUE, refused(provider(ENTRA, null, plain), plain, "\"" + name + "\":null"), name);
			assertEquals(ScimErrorType.INVALID_VALUE, refused(provider(ENTRA, null, staff), staff, "\"" + name + "\":null"), name);
		}
		assertInstanceOf(ScimResourceParseResult.Succeeded.class, provider(ENTRA, null, staff).parseResourceResult(staff, body(",\"badge\":null")));
		assertEquals(ScimErrorType.INVALID_VALUE, refused(provider(ENTRA, null, staff), staff, "\"badge\":\"7\""));
	}

	@Test
	void ignoringATopLevelExtensionNullNeedsTheFeature() {
		EnumSet<ScimCompatibilityFeature> features = EnumSet.allOf(ScimCompatibilityFeature.class);
		features.remove(ScimCompatibilityFeature.TOP_LEVEL_EXTENSION_NULLS_IGNORED);
		features.remove(ScimCompatibilityFeature.IGNORE_UNKNOWN_ATTRIBUTES);
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.oktaInstance(),
				ScimCompatibility.builder().features(features).build()))
			assertEquals(ScimErrorType.INVALID_VALUE, refused(provider(compatibility, null, TYPE), TYPE, "\"department\":null,\"manager\":null"));
	}

	private static @NonNull ScimErrorType refused(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type, @NonNull String fields) {
		return assertInstanceOf(ScimResourceParseResult.Rejected.class, provider.parseResourceResult(type, body("," + fields)), fields)
				.getError().getErrorType().orElseThrow();
	}

	private static void assertRoleRefused(@NonNull ScimServiceProvider provider, @NonNull String attribute, @NonNull String value) {
		String field = "\"" + attribute + "\":[" + value + "]";
		for (String operation : List.of("{\"op\":\"add\",\"path\":\"" + attribute + "\",\"value\":[" + value + "]}",
				"{\"op\":\"replace\",\"value\":{" + field + "}}"))
			assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, TYPE, operation), operation);
		assertEquals(ScimErrorType.INVALID_VALUE, assertInstanceOf(ScimResourceParseResult.Rejected.class,
				provider.parseResourceResult(TYPE, body("," + field)), value).getError().getErrorType().orElseThrow(), value);
	}

	/** One value for the manager in every place where a PATCH can carry it. */
	private static @NonNull List<@NonNull String> managerOperations(@NonNull String value) {
		List<String> operations = new ArrayList<>();
		for (String kind : List.of("Add", "Replace")) {
			for (String path : List.of("manager", "Manager", MANAGER, MANAGER.toUpperCase(Locale.ROOT)))
				operations.add("{\"op\":\"" + kind + "\",\"path\":\"" + path + "\",\"value\":" + value + "}");
			operations.add("{\"op\":\"" + kind + "\",\"value\":{\"" + ENTERPRISE + "\":{\"manager\":" + value + "}}}");
			operations.add("{\"op\":\"" + kind + "\",\"value\":{\"" + MANAGER + "\":" + value + "}}");
		}
		return operations;
	}

	private static @NonNull ScimResourceType extended(@NonNull ScimSchema core, @NonNull ScimSchema @NonNull ... extensions) {
		List<ScimSchemaExtension> registered = new ArrayList<>();
		for (ScimSchema extension : extensions)
			registered.add(ScimSchemaExtension.fromSchema(extension, false));
		return ScimResourceType.withName(core.getName()).endpoint("/" + core.getName()).schema(core).schemaExtensions(registered).build();
	}

	private static @NonNull ScimObserver recording(@NonNull List<@NonNull ScimCompatibilityFeature> used) {
		return new ScimObserver() {
			@Override
			public void didUseCompatibilityFeature(@NonNull ScimCompatibilityFeature feature) {
				used.add(feature);
			}
		};
	}

	private static @NonNull ScimErrorType unparsed(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type, @NonNull String operation) {
		return assertInstanceOf(ScimPatchParseResult.Rejected.class, parse(provider, type, operation), operation)
				.getError().getErrorType().orElseThrow();
	}

	/** The stored Enterprise User members as JSON text. */
	private static @NonNull Map<@NonNull String, @NonNull String> enterprise(@NonNull ScimResource resource) {
		Map<String, String> members = new HashMap<>();
		resource.getExtension(ENTERPRISE).orElseThrow().getMembers().forEach((name, value) -> members.put(name, value.toJson()));
		return members;
	}

	private static @NonNull Map<@NonNull String, @NonNull String> manager(@NonNull ScimResource resource) {
		Map<String, String> members = new HashMap<>();
		ScimEnterpriseUser.fromResource(resource).getManager().orElseThrow().getMembers()
				.forEach((name, value) -> members.put(name, assertInstanceOf(JsonString.class, value).getValue()));
		return members;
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
