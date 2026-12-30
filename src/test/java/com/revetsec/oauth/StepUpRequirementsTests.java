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

import com.revetsec.jose.JwsAlgorithm;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import static org.junit.jupiter.api.Assertions.*;

final class StepUpRequirementsTests {
	private static final String ERROR = "insufficient_user_authentication";
	private static final Set<JwsAlgorithm> ALGORITHMS = Set.of(JwsAlgorithm.ES256);

	private static @NonNull ResourceChallenge parse(@NonNull String field) {
		return assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(List.of(field))).getChallenges().get(0);
	}

	@Test void builtHintsRoundTripAndStayWithTheirScheme() {
		var acr = List.of("urn:example:strong", "a\"b\\c");
		var hints = StepUpRequirements.builder().acrValues(acr).maxAge(Duration.ZERO).build();
		var bearer = BearerChallenge.builder().stepUpRequirements(hints).error(null).scopes(List.of("read")).build();
		var dpop = DpopChallenge.withAlgorithms(ALGORITHMS).error(DpopError.INSUFFICIENT_USER_AUTHENTICATION)
				.stepUpRequirements(hints).scopes(List.of("read")).build();
		for (String value : List.of(bearer.getHeaderValue(), dpop.getHeaderValue())) {
			var parsed = parse(value);
			assertEquals(ERROR, parsed.getError().orElseThrow());
			assertEquals(List.of("read"), parsed.getScopes());
			assertEquals(acr, parsed.getStepUpRequirements().orElseThrow().getAcrValues());
			assertEquals(Duration.ZERO, parsed.getStepUpRequirements().orElseThrow().getMaxAge().orElseThrow());
			assertTrue(value.contains("max_age=\"0\""));
		}
		assertEquals(401, BearerError.INSUFFICIENT_USER_AUTHENTICATION.getStatusCode());
		assertEquals(401, DpopError.INSUFFICIENT_USER_AUTHENTICATION.getStatusCode());
		assertTrue(parse("Bearer error=" + ERROR).getStepUpRequirements().orElseThrow().getMaxAge().isEmpty());
		assertEquals(Duration.ofSeconds(5), parse("DPoP error=" + ERROR + ", max_age=5").getStepUpRequirements().orElseThrow().getMaxAge().orElseThrow());
		assertTrue(parse("Bearer error=invalid_token, max_age=none").getStepUpRequirements().isEmpty());
	}

	@Test void clearingIsIndependentAndConflictsAreSymmetric() {
		var hints = StepUpRequirements.builder().build();
		assertThrows(IllegalArgumentException.class, () -> BearerChallenge.builder().stepUpRequirements(hints).error(BearerError.INVALID_TOKEN).build());
		assertThrows(IllegalArgumentException.class, () -> BearerChallenge.builder().error(BearerError.INVALID_TOKEN).stepUpRequirements(hints).build());
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ALGORITHMS).stepUpRequirements(hints).error(DpopError.INVALID_TOKEN).build());
		assertThrows(IllegalArgumentException.class, () -> DpopChallenge.withAlgorithms(ALGORITHMS).error(DpopError.INVALID_REQUEST).stepUpRequirements(hints).build());
		var builder = BearerChallenge.builder().realm("api").stepUpRequirements(hints);
		assertEquals("Bearer realm=\"api\"", builder.stepUpRequirements(null).build().getHeaderValue());
		assertEquals(ERROR, parse(builder.error(BearerError.INSUFFICIENT_USER_AUTHENTICATION).stepUpRequirements(hints)
				.stepUpRequirements(null).build().getHeaderValue()).getError().orElseThrow());
	}

	@Test void acrLimitsAndAgeAreInclusiveAndImmutable() {
		var values = new java.util.ArrayList<>(java.util.stream.IntStream.range(0, 32).mapToObj(i -> "context" + i).toList());
		var builder = StepUpRequirements.builder().acrValues(values).maxAge(Duration.ofSeconds(90));
		var frozen = builder.build();
		values.clear();
		assertEquals(32, frozen.getAcrValues().size());
		assertEquals("context31", frozen.getAcrValues().get(31));
		assertThrows(UnsupportedOperationException.class, () -> frozen.getAcrValues().clear());
		assertFalse(frozen.toString().contains("context"));
		var empty = builder.acrValues(null).maxAge(null).build();
		assertTrue(empty.getAcrValues().isEmpty());
		assertTrue(empty.getMaxAge().isEmpty());
		var parsed = parse("Bearer error=" + ERROR + ", max_age=90, acr_values=\"! ~\"");
		assertEquals(Duration.ofSeconds(90), parsed.getStepUpRequirements().orElseThrow().getMaxAge().orElseThrow());
		assertEquals(List.of("!", "~"), parsed.getStepUpRequirements().orElseThrow().getAcrValues());
		assertEquals(2, builder.acrValues(List.of("x".repeat(65_534), "y")).build().getAcrValues().size());
		assertThrows(IllegalArgumentException.class, () -> builder.acrValues(List.of("x".repeat(65_535), "y")));
		for (String invalid : List.of("", "a b", "\u007f", "é"))
			assertThrows(IllegalArgumentException.class, () -> builder.acrValues(List.of(invalid)));
	}

	@Test void malformedOrExcessiveRequirementsCannotClearAPolicy() {
		for (String hint : List.of("max_age=-1", "max_age=+1", "max_age=1.5", "max_age=9223372036854775808",
				"max_age=\"\"", "acr_values=\"a a\"", "acr_values=\"a  b\"", "acr_values=\"\"", "max_age=1, MAX_AGE=1"))
			assertInstanceOf(ResourceChallengeParseResult.Rejected.class,
					ResourceChallenge.fromHeaderValuesResult(List.of("Bearer error=" + ERROR + ", " + hint)));
		String longList = String.join(" ", java.util.stream.IntStream.range(0, 33).mapToObj(Integer::toString).toList());
		assertEquals(ResourceChallengeParseResult.Reason.LIMIT_EXCEEDED, assertInstanceOf(ResourceChallengeParseResult.Rejected.class,
				ResourceChallenge.fromHeaderValuesResult(List.of("DPoP error=" + ERROR + ", acr_values=\"" + longList + "\""))).getReason());
		assertThrows(IllegalArgumentException.class, () -> StepUpRequirements.builder().maxAge(Duration.ofNanos(1)));
		assertThrows(IllegalArgumentException.class, () -> StepUpRequirements.builder().acrValues(List.of()));
	}
}
