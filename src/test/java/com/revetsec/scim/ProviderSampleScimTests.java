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

import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The SCIM samples of {@link ProviderSamples}: each request goes to a provider with the standard User, Enterprise User
 * and Group schemas and with nothing but the preset named in the sample.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleScimTests {
	private static final List<String> CONTENT_TYPE = List.of("application/scim+json");
	private static final ScimResourceType USER = ScimResourceType.withName("User").id("User").endpoint("/Users")
			.schema(ScimSchema.userInstance())
			.schemaExtensions(List.of(ScimSchemaExtension.fromSchema(ScimSchema.enterpriseUserInstance(), false))).build();

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> scim() {
		return ProviderSamples.tests("scim", sample -> {
			ScimResourceType type = switch (sample.getText("resourceType")) {
				case "User" -> USER;
				case "Group" -> ScimResourceType.groupInstance();
				default -> throw new IllegalArgumentException(sample.getText("resourceType"));
			};
			ScimServiceProvider provider = provider(sample.getText("preset"));
			byte[] body = sample.getJson("body").toJson().getBytes(StandardCharsets.UTF_8);
			Optional<ScimError> error = sample.getText("request").equals("patch") ? patch(provider, type, body, sample)
					: createOrReplace(provider, type, body, sample);
			return error.map(value -> ProviderSamples.REFUSED + value.getStatusCode()
					+ value.getErrorType().map(errorType -> " " + errorType.getValue()).orElse("")).orElse(ProviderSamples.ACCEPTED);
		});
	}

	private static @NonNull ScimServiceProvider provider(@NonNull String preset) {
		ScimCompatibility compatibility = switch (preset) {
			case "entra" -> ScimCompatibility.microsoftEntraIdInstance();
			case "okta" -> ScimCompatibility.oktaInstance();
			default -> throw new IllegalArgumentException(preset);
		};
		return ScimServiceProvider.builder().baseUri(URI.create("https://scim.example/v2"))
				.resourceTypes(List.of(USER, ScimResourceType.groupInstance()))
				.serviceProviderConfig(ScimServiceProviderConfig.builder().patchSupported(true).build())
				.stringMatching((path, definition, operator, value, literal) -> operator == ScimComparisonOperator.EQ
						? ScimStringMatchResult.fromMatched(value.equals(literal)) : ScimStringMatchResult.unsupportedInstance())
				.compatibility(compatibility).build();
	}

	private static @NonNull Optional<@NonNull ScimError> createOrReplace(@NonNull ScimServiceProvider provider,
			@NonNull ScimResourceType type, byte @NonNull [] body, @NonNull SampleObject sample) {
		ScimResourceParseResult result = switch (sample.getText("request")) {
			case "create" -> provider.parseResourceResult(type, CONTENT_TYPE, body);
			case "replace" -> provider.parseReplacementResult(type, stored(provider, type, sample), CONTENT_TYPE, body);
			default -> throw new IllegalArgumentException(sample.getText("request"));
		};
		if (result instanceof ScimResourceParseResult.Rejected rejected)
			return Optional.of(rejected.getError());
		assertResource(sample, assertInstanceOf(ScimResourceParseResult.Succeeded.class, result).getResource());
		return Optional.empty();
	}

	private static @NonNull Optional<@NonNull ScimError> patch(@NonNull ScimServiceProvider provider,
			@NonNull ScimResourceType type, byte @NonNull [] body, @NonNull SampleObject sample) {
		ScimPatchParseResult parsed = provider.parsePatchRequestResult(type, CONTENT_TYPE, body);
		if (parsed instanceof ScimPatchParseResult.Rejected rejected)
			return Optional.of(rejected.getError());
		ScimPatchRequest patch = assertInstanceOf(ScimPatchParseResult.Succeeded.class, parsed).getPatchRequest();
		if (sample.has("membershipReduction"))
			assertEquals(sample.getText("membershipReduction"), provider.reduceMembershipPatchResult(patch).getClass().getSimpleName());
		ScimPatchApplicationResult applied = provider.applyPatchResult(stored(provider, type, sample), patch);
		if (applied instanceof ScimPatchApplicationResult.Rejected rejected)
			return Optional.of(rejected.getError());
		assertResource(sample, assertInstanceOf(ScimPatchApplicationResult.Succeeded.class, applied).getPatchResult().getResource());
		return Optional.empty();
	}

	private static @NonNull ScimResource stored(@NonNull ScimServiceProvider provider, @NonNull ScimResourceType type,
			@NonNull SampleObject sample) {
		return ScimResource.withResourceType(type).document(sample.getJson("stored")).limits(provider.getLimits()).build();
	}

	/**
	 * Compares each member that the sample lists with the resulting resource. A listed null means that the resource must
	 * not have the member.
	 */
	private static void assertResource(@NonNull SampleObject sample, @NonNull ScimResource resource) {
		JsonObject document = resource.getDocument();
		sample.getJson("resource").getMembers().forEach((name, expected) -> assertEquals(
				expected instanceof JsonNull ? Optional.empty() : Optional.of(expected), document.find(name), name));
	}
}
