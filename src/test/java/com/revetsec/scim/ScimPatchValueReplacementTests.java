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
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PATCH replace of the values that a filter selects, as in {@code addresses[type eq "work"]}: the supplied value takes
 * the place of each matching one (RFC 7644 section 3.5.2.3). Other PATCH targets keep the fields a value omits.
 */
class ScimPatchValueReplacementTests {
	private static final @NonNull String PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
	private static final @NonNull ScimResourceType USER = ScimResourceType.userInstance();
	private static final @NonNull String ADDRESSES = "\"addresses\":[{\"type\":\"work\",\"formatted\":\"old formatted\",\"streetAddress\":\"100 Universal City Plaza\","
			+ "\"locality\":\"Hollywood\",\"region\":\"CA\",\"postalCode\":\"91608\",\"country\":\"US\",\"primary\":true},"
			+ "{\"type\":\"home\",\"locality\":\"Salem\",\"region\":\"MA\"}]";
	private static final @NonNull String HOME = "{\"type\":\"home\",\"locality\":\"Salem\",\"region\":\"MA\"}";

	@Test
	void theNewAddressKeepsNothingOfTheOldOne() {
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.microsoftEntraIdInstance(),
				ScimCompatibility.oktaInstance())) {
			ScimServiceProvider provider = provider(compatibility, USER);
			ScimPatchResult result = succeeded(patch(provider, resource(USER, "\"userName\":\"ada\"," + ADDRESSES), operation("replace", "addresses[type eq \"work\"]",
					"{\"type\":\"work\",\"streetAddress\":\"1 Rue de Rivoli\",\"locality\":\"Paris\",\"country\":\"FR\"}")));
			assertValues("[{\"type\":\"work\",\"streetAddress\":\"1 Rue de Rivoli\",\"locality\":\"Paris\",\"country\":\"FR\"}," + HOME + "]", result, "addresses");
			assertTrue(result.isModified());
			// The request names the attribute, its selector and what it supplies. The cleared fields are modified ones.
			assertEquals(Set.of("addresses", "addresses.type", "addresses.streetAddress", "addresses.locality", "addresses.country"),
					expressions(result.getRequestedAttributePaths()));
			assertEquals(Set.of("addresses.type", "addresses.streetAddress", "addresses.locality", "addresses.country"),
					expressions(result.getSuppliedAttributePaths()));
			assertTrue(expressions(result.getModifiedAttributePaths()).containsAll(Set.of("addresses", "addresses.formatted",
					"addresses.region", "addresses.postalCode", "addresses.primary")));
		}
	}

	@Test
	void anOmittedFieldThatTheSelectorFixesByEqualityIsKept() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\"," + ADDRESSES);
		for (String path : List.of("addresses[type eq \"work\"]", "addresses[type eq \"work\" and locality co \"wood\"]",
				"addresses[region pr and (country sw \"U\" and type eq \"work\")]", "addresses[not (type eq \"home\") and type eq \"work\"]"))
			assertValues("[{\"type\":\"work\",\"locality\":\"Paris\"}," + HOME + "]",
					succeeded(patch(provider, current, operation("replace", path, "{\"locality\":\"Paris\"}"))), "addresses");
		assertValues("[{\"type\":\"work\",\"country\":\"US\",\"locality\":\"Paris\"}," + HOME + "]", succeeded(patch(provider, current,
				operation("replace", "addresses[type eq \"work\" and country eq \"US\"]", "{\"locality\":\"Paris\"}"))), "addresses");
		// An empty object keeps the selected field alone.
		assertValues("[{\"type\":\"work\"}," + HOME + "]", succeeded(patch(provider, current,
				operation("replace", "addresses[type eq \"work\"]", "{}"))), "addresses");
		// The same request can select the value again.
		assertValues("[{\"type\":\"work\",\"locality\":\"Lyon\",\"country\":\"FR\"}," + HOME + "]", succeeded(patch(provider, current,
				operation("replace", "addresses[type eq \"work\"]", "{\"locality\":\"Paris\"}"),
				operation("replace", "addresses[type eq \"work\"]", "{\"locality\":\"Lyon\"}"),
				operation("add", "addresses[type eq \"work\"].country", "\"FR\""))), "addresses");
	}

	@Test
	void noOtherSelectorKeepsAnOmittedField() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\"," + ADDRESSES);
		for (String path : List.of("addresses[type ne \"home\"]", "addresses[type sw \"w\"]", "addresses[type co \"work\"]",
				"addresses[not (type eq \"home\")]", "addresses[type eq \"work\" or type eq \"other\"]", "addresses[type pr and primary pr]",
				"addresses[country ne null]"))
			assertValues("[{\"locality\":\"Paris\"}," + HOME + "]",
					succeeded(patch(provider, current, operation("replace", path, "{\"locality\":\"Paris\"}"))), "addresses");
		// A field that the selector requires to be absent stays absent.
		assertValues("[{\"type\":\"work\",\"locality\":\"Boston\"}]", succeeded(patch(provider, resource(USER, "\"userName\":\"ada\",\"addresses\":[{\"type\":\"work\",\"region\":\"MA\"}]"),
				operation("replace", "addresses[type eq \"work\" and country eq null]", "{\"locality\":\"Boston\"}"))), "addresses");
	}

	@Test
	void theSuppliedValueDecidesAFieldThatTheSelectorFixes() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\"," + ADDRESSES);
		assertValues("[{\"type\":\"other\",\"locality\":\"Paris\"}," + HOME + "]", succeeded(patch(provider, current,
				operation("replace", "addresses[type eq \"work\"]", "{\"type\":\"other\",\"locality\":\"Paris\"}"))), "addresses");
		assertValues("[{\"locality\":\"Paris\"}," + HOME + "]", succeeded(patch(provider, current,
				operation("replace", "addresses[type eq \"work\"]", "{\"type\":null,\"locality\":\"Paris\"}"))), "addresses");
		// Matching can ignore letter case. The stored spelling stays, not the selector's.
		assertValues("[{\"type\":\"Work\",\"locality\":\"Paris\"}]", succeeded(patch(provider,
				resource(USER, "\"userName\":\"ada\",\"addresses\":[{\"type\":\"Work\",\"locality\":\"Salem\",\"region\":\"MA\"}]"),
				operation("replace", "addresses[type eq \"WORK\"]", "{\"locality\":\"Paris\"}"))), "addresses");
	}

	@Test
	void primaryFollowsTheSuppliedValue() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\",\"emails\":[{\"value\":\"a\",\"type\":\"work\",\"display\":\"A\",\"primary\":true},"
				+ "{\"value\":\"b\",\"type\":\"home\",\"display\":\"B\"}]");
		// An omitted flag is dropped with the rest of the old value.
		assertValues("[{\"value\":\"new\",\"type\":\"work\"},{\"value\":\"b\",\"type\":\"home\",\"display\":\"B\"}]", succeeded(patch(provider, current,
				operation("replace", "emails[type eq \"work\"]", "{\"value\":\"new\"}"))), "emails");
		// A supplied flag moves from the other value, which otherwise stays as it was.
		assertValues("[{\"value\":\"a\",\"type\":\"work\",\"display\":\"A\",\"primary\":false},{\"value\":\"new\",\"type\":\"home\",\"primary\":true}]",
				succeeded(patch(provider, current, operation("replace", "emails[type eq \"home\"]", "{\"value\":\"new\",\"primary\":true}"))), "emails");
		// Selecting the primary value keeps it primary unless the request says otherwise.
		assertValues("[{\"value\":\"new\",\"primary\":true},{\"value\":\"b\",\"type\":\"home\",\"display\":\"B\"}]", succeeded(patch(provider, current,
				operation("replace", "emails[primary eq true]", "{\"value\":\"new\"}"))), "emails");
		assertValues("[{\"value\":\"new\",\"primary\":false},{\"value\":\"b\",\"type\":\"home\",\"display\":\"B\"}]", succeeded(patch(provider, current,
				operation("replace", "emails[primary eq true]", "{\"value\":\"new\",\"primary\":false}"))), "emails");
	}

	@Test
	void everyMatchingValueIsReplaced() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\",\"emails\":[{\"value\":\"a\",\"type\":\"work\",\"display\":\"A\",\"primary\":true},"
				+ "{\"value\":\"b\",\"type\":\"home\"},{\"value\":\"c\",\"type\":\"work\",\"display\":\"C\"}]");
		assertValues("[{\"value\":\"new\",\"type\":\"work\"},{\"value\":\"b\",\"type\":\"home\"},{\"value\":\"new\",\"type\":\"work\"}]", succeeded(patch(provider, current,
				operation("replace", "emails[type eq \"work\"]", "{\"value\":\"new\"}"))), "emails");
		assertValues("[{\"value\":\"a\",\"type\":\"x\"},{\"value\":\"b\",\"type\":\"home\"},{\"value\":\"c\",\"type\":\"work\",\"display\":\"C\"}]",
				succeeded(patch(provider, current, operation("replace", "emails[value eq \"a\"]", "{\"type\":\"x\"}"))), "emails");
		// Only one value can be primary: the last match takes the flag.
		assertValues("[{\"value\":\"new\",\"type\":\"work\",\"primary\":false},{\"value\":\"b\",\"type\":\"home\"},{\"value\":\"new\",\"type\":\"work\",\"primary\":true}]",
				succeeded(patch(provider, current, operation("replace", "emails[type eq \"work\"]", "{\"value\":\"new\",\"primary\":true}"))), "emails");
	}

	@Test
	void readOnlyAndImmutableFieldsSurviveAndStillCannotBeChanged() {
		ScimResourceType type = widgets(false);
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), type);
		ScimResource current = resource(type, "\"rows\":[{\"code\":\"c1\",\"server\":\"kept\",\"secret\":\"old secret\",\"note\":\"old\",\"tags\":[\"a\",\"b\"],\"label\":\"x\"}]");
		// A secret that the new value does not set goes with the old value, like every other writable field.
		assertValues("[{\"code\":\"c1\",\"server\":\"kept\",\"note\":\"new\"}]", succeeded(patch(provider, current,
				operation("replace", "rows[note eq \"old\"]", "{\"note\":\"new\"}"))), "rows");
		assertValues("[{\"code\":\"c1\",\"server\":\"kept\",\"secret\":\"new secret\",\"label\":\"y\"}]", succeeded(patch(provider, current,
				operation("replace", "rows[label sw \"x\"]", "{\"code\":\"c1\",\"secret\":\"new secret\",\"label\":\"y\"}"))), "rows");
		// Equality with one member of a list does not fix the list.
		assertValues("[{\"code\":\"c1\",\"server\":\"kept\",\"note\":\"new\"}]", succeeded(patch(provider, current,
				operation("replace", "rows[tags eq \"a\"]", "{\"note\":\"new\"}"))), "rows");
		for (String value : List.of("{\"code\":\"c2\"}", "{\"code\":null}", "{\"server\":\"forged\"}", "{\"server\":\"kept\"}", "{\"server\":null}", "{\"note\":\"new\",\"code\":\"C1\"}"))
			assertSame(ScimError.mutabilityInstance(), rejected(patch(provider, current, operation("replace", "rows[note eq \"old\"]", value))), value);
		// An immutable field that has no value yet can still be set once.
		assertValues("[{\"code\":\"c9\",\"note\":\"new\"}]", succeeded(patch(provider, resource(type, "\"rows\":[{\"note\":\"old\"}]"),
				operation("replace", "rows[note eq \"old\"]", "{\"code\":\"c9\",\"note\":\"new\"}"))), "rows");
	}

	@Test
	void anImmutableAttributeAcceptsOnlyTheValueItHas() {
		ScimResourceType type = widgets(true);
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), type);
		ScimResource current = resource(type, "\"rows\":[{\"note\":\"old\",\"label\":\"x\"}]");
		ScimPatchResult same = succeeded(patch(provider, current, operation("replace", "rows[note eq \"old\"]", "{\"label\":\"x\",\"note\":\"old\"}")));
		assertFalse(same.isModified());
		assertSame(current, same.getResource());
		for (String value : List.of("{\"label\":\"y\",\"note\":\"old\"}", "{\"note\":\"old\"}", "{}"))
			assertSame(ScimError.mutabilityInstance(), rejected(patch(provider, current, operation("replace", "rows[note eq \"old\"]", value))), value);
	}

	@Test
	void aReplacementWithoutARequiredFieldIsRefused() {
		ScimAttributeDefinition rows = ScimAttributeDefinition.withName("rows").type(ScimAttributeType.COMPLEX).multiValued(true)
				.subAttributes(List.of(ScimAttributeDefinition.withName("code").required(true).build(), ScimAttributeDefinition.withName("note").build())).build();
		ScimResourceType type = ScimResourceType.withName("Required").endpoint("/Required")
				.schema(ScimSchema.withId("urn:example:required").name("Required").attributes(List.of(rows)).build()).build();
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), type);
		ScimResource current = resource(type, "\"rows\":[{\"code\":\"c1\",\"note\":\"old\"}]");
		assertSame(ScimError.invalidValueInstance(), rejected(patch(provider, current, operation("replace", "rows[note eq \"old\"]", "{\"note\":\"new\"}"))));
		assertValues("[{\"code\":\"c1\",\"note\":\"new\"}]", succeeded(patch(provider, current,
				operation("replace", "rows[code eq \"c1\"]", "{\"note\":\"new\"}"))), "rows");
	}

	@Test
	void otherTargetsStillKeepOmittedFields() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\",\"name\":{\"givenName\":\"Ada\",\"familyName\":\"King\"}," + ADDRESSES);
		String rest = "\"formatted\":\"old formatted\",\"streetAddress\":\"100 Universal City Plaza\",\"region\":\"CA\",\"postalCode\":\"91608\",\"country\":\"US\",\"primary\":true}," + HOME + "]";
		assertValues("[{\"type\":\"work\",\"locality\":\"Burbank\"," + rest, succeeded(patch(provider, current,
				operation("add", "addresses[type eq \"work\"]", "{\"locality\":\"Burbank\"}"))), "addresses");
		for (String kind : List.of("add", "replace")) {
			assertValues("[{\"type\":\"work\",\"locality\":\"Burbank\"," + rest, succeeded(patch(provider, current,
					operation(kind, "addresses[type eq \"work\"].locality", "\"Burbank\""))), "addresses");
			assertEquals(json("{\"givenName\":\"Augusta\",\"familyName\":\"King\"}"), succeeded(patch(provider, current,
					operation(kind, "name", "{\"givenName\":\"Augusta\"}"))).getResource().getDocument().getMembers().get("name"));
		}
	}

	@Test
	void anUnmatchedSelectorNeverCreatesAWholeValue() {
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.microsoftEntraIdInstance(),
				ScimCompatibility.oktaInstance())) {
			ScimServiceProvider provider = provider(compatibility, USER);
			assertSame(ScimError.noTargetInstance(), rejected(patch(provider, resource(USER, "\"userName\":\"ada\"," + ADDRESSES),
					operation("replace", "addresses[type eq \"other\"]", "{\"type\":\"other\",\"locality\":\"Paris\"}"))));
		}
		// A value that the Entra preset created earlier in the request is replaced like a stored one.
		assertValues("[{\"type\":\"work\",\"locality\":\"Paris\"}]", succeeded(patch(provider(ScimCompatibility.microsoftEntraIdInstance(), USER),
				resource(USER, "\"userName\":\"ada\""), operation("Add", "addresses[type eq \"work\"].region", "\"CA\""),
				operation("Replace", "addresses[type eq \"work\"]", "{\"locality\":\"Paris\"}"))), "addresses");
	}

	@Test
	void replacingAValueWithItselfChangesNothing() {
		ScimServiceProvider provider = provider(ScimCompatibility.strictInstance(), USER);
		ScimResource current = resource(USER, "\"userName\":\"ada\"," + ADDRESSES);
		ScimPatchResult same = succeeded(patch(provider, current, operation("replace", "addresses[type eq \"home\"]", "{\"region\":\"MA\",\"locality\":\"Salem\"}")));
		assertFalse(same.isModified());
		assertSame(current, same.getResource());
		assertEquals(Set.of(), same.getModifiedAttributePaths());
		assertEquals(Set.of("addresses", "addresses.type", "addresses.region", "addresses.locality"), expressions(same.getRequestedAttributePaths()));
		// Leaving out one stored field is a change, even though the request names nothing that is new.
		assertTrue(succeeded(patch(provider, current, operation("replace", "addresses[type eq \"home\"]", "{\"locality\":\"Salem\"}"))).isModified());
	}

	@Test
	void groupMembersKeepTheirIdentityAndServerFields() {
		ScimResourceType group = ScimResourceType.groupInstance();
		ScimResource current = resource(group, "\"displayName\":\"Team\",\"members\":[{\"value\":\"u1\",\"type\":\"User\",\"display\":\"Ada\"},{\"value\":\"u2\",\"display\":\"Bob\"}]");
		for (ScimCompatibility compatibility : List.of(ScimCompatibility.strictInstance(), ScimCompatibility.microsoftEntraIdInstance(),
				ScimCompatibility.oktaInstance())) {
			ScimServiceProvider provider = provider(compatibility, group);
			for (String value : List.of("{\"value\":\"u1\"}", "{}", "{\"type\":\"User\"}", "{\"value\":\"u1\",\"$ref\":null}"))
				assertFalse(succeeded(patch(provider, current, operation("replace", "members[value eq \"u1\"]", value))).isModified(), value);
			for (String value : List.of("{\"value\":\"u3\"}", "{\"value\":\"u1\",\"type\":\"Group\"}", "{\"value\":null}"))
				assertSame(ScimError.mutabilityInstance(), rejected(patch(provider, current, operation("replace", "members[value eq \"u1\"]", value))), value);
			ScimPatchApplicationResult display = patch(provider, current, operation("replace", "members[value eq \"u1\"]", "{\"value\":\"u1\",\"display\":\"Eve\"}"));
			if (ScimCompatibility.oktaInstance().equals(compatibility))
				assertFalse(succeeded(display).isModified());
			else
				assertSame(ScimError.mutabilityInstance(), rejected(display));
		}
	}

	private static @NonNull ScimResourceType widgets(boolean immutableRows) {
		List<ScimAttributeDefinition> fields = new ArrayList<>(List.of(ScimAttributeDefinition.withName("note").build(), ScimAttributeDefinition.withName("label").build()));
		if (!immutableRows)
			fields.addAll(List.of(ScimAttributeDefinition.withName("code").mutability(ScimMutability.IMMUTABLE).build(),
					ScimAttributeDefinition.withName("server").mutability(ScimMutability.READ_ONLY).build(),
					ScimAttributeDefinition.withName("secret").mutability(ScimMutability.WRITE_ONLY).returned(ScimReturned.NEVER).build(),
					ScimAttributeDefinition.withName("tags").multiValued(true).build()));
		ScimAttributeDefinition rows = ScimAttributeDefinition.withName("rows").type(ScimAttributeType.COMPLEX).multiValued(true).subAttributes(fields)
				.mutability(immutableRows ? ScimMutability.IMMUTABLE : ScimMutability.READ_WRITE).build();
		return ScimResourceType.withName("Widget").endpoint("/Widgets")
				.schema(ScimSchema.withId("urn:example:widget").name("Widget").attributes(List.of(rows)).build()).build();
	}

	private static @NonNull ScimServiceProvider provider(@NonNull ScimCompatibility compatibility, @NonNull ScimResourceType type) {
		return ScimServiceProvider.builder().baseUri(URI.create("https://example.invalid/scim/")).resourceTypes(List.of(type)).compatibility(compatibility)
				.serviceProviderConfig(ScimServiceProviderConfig.builder().patchSupported(true).build())
				.stringMatching((path, definition, operator, value, literal) -> {
					String left = value.toLowerCase(Locale.ROOT);
					String right = literal.toLowerCase(Locale.ROOT);
					return switch (operator) {
						case EQ -> ScimStringMatchResult.fromMatched(left.equals(right));
						case NE -> ScimStringMatchResult.fromMatched(!left.equals(right));
						case CO -> ScimStringMatchResult.fromMatched(left.contains(right));
						case SW -> ScimStringMatchResult.fromMatched(left.startsWith(right));
						default -> ScimStringMatchResult.unsupportedInstance();
					};
				}).build();
	}

	private static @NonNull ScimResource resource(@NonNull ScimResourceType type, @NonNull String fields) {
		return ScimResource.withResourceType(type).document(assertInstanceOf(JsonObject.class,
				json("{\"schemas\":[\"" + type.getSchema().getId() + "\"]," + fields + "}"))).build();
	}

	private static @NonNull JsonValue json(@NonNull String text) {
		return assertInstanceOf(com.revetsec.internal.json.JsonParseResult.Succeeded.class, com.revetsec.internal.json.JsonCodec.parseResult(
				text.getBytes(StandardCharsets.UTF_8), com.revetsec.internal.json.JsonLimits.scim(100_000, 10_000))).getDocument().getValue();
	}

	private static @NonNull String operation(@NonNull String kind, @NonNull String path, @NonNull String value) {
		return "{\"op\":\"" + kind + "\",\"path\":" + JsonString.fromValue(path).toJson() + ",\"value\":" + value + "}";
	}

	private static @NonNull ScimPatchApplicationResult patch(@NonNull ScimServiceProvider provider, @NonNull ScimResource current,
			@NonNull String @NonNull ... operations) {
		String body = "{\"schemas\":[\"" + PATCH + "\"],\"Operations\":[" + String.join(",", operations) + "]}";
		return provider.applyPatchResult(current, assertInstanceOf(ScimPatchParseResult.Succeeded.class,
				provider.parsePatchRequestResult(current.getResourceType(), body.getBytes(StandardCharsets.UTF_8)), body).getPatchRequest());
	}

	private static @NonNull ScimPatchResult succeeded(@NonNull ScimPatchApplicationResult result) {
		return assertInstanceOf(ScimPatchApplicationResult.Succeeded.class, result).getPatchResult();
	}

	private static @NonNull ScimError rejected(@NonNull ScimPatchApplicationResult result) {
		return assertInstanceOf(ScimPatchApplicationResult.Rejected.class, result).getError();
	}

	private static void assertValues(@NonNull String expected, @NonNull ScimPatchResult result, @NonNull String attribute) {
		assertEquals(json(expected), assertInstanceOf(JsonArray.class, result.getResource().getDocument().getMembers().get(attribute)));
	}

	private static @NonNull Set<@NonNull String> expressions(@NonNull Set<@NonNull ScimAttributePath> paths) {
		Set<String> expressions = new HashSet<>();
		for (ScimAttributePath path : paths)
			expressions.add(path.toScimString());
		return expressions;
	}
}
