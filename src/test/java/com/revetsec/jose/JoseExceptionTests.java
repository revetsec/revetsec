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

package com.revetsec.jose;

import org.jspecify.annotations.NonNull;

import com.revetsec.ErrorCategory;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The JOSE exceptions (plan M2-2, G6-1 to G6-3): the {@link JoseException.Reason} partition over the three leaves and
 * categories, with fixed messages, no cause and no transience; and {@link JwksUnavailableException}'s four
 * categories, one fixed message each, and a cause only for {@link ErrorCategory#TRANSPORT}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class JoseExceptionTests {
	/**
	 * Plan "Exceptions, transience and observers": each reason's leaf, transcribed.
	 */
	private static final Map<Class<? extends JoseException>, Set<JoseException.Reason>> PARTITION = Map.of(
			MalformedJoseInputException.class, EnumSet.of(JoseException.Reason.TOKEN_TOO_LARGE,
					JoseException.Reason.TOKEN_SYNTAX, JoseException.Reason.HEADER, JoseException.Reason.CLAIMS,
					JoseException.Reason.KEY_SET),
			UnsupportedJoseFeatureException.class, EnumSet.of(JoseException.Reason.ENCRYPTED_TOKEN,
					JoseException.Reason.JSON_SERIALIZATION, JoseException.Reason.CRITICAL_HEADER,
					JoseException.Reason.UNENCODED_PAYLOAD, JoseException.Reason.COMPRESSED_PAYLOAD,
					JoseException.Reason.NESTED_TOKEN),
			JwtValidationException.class, EnumSet.of(JoseException.Reason.ALGORITHM_NOT_ALLOWED,
					JoseException.Reason.UNTRUSTED_KEY_REFERENCE, JoseException.Reason.SIGNATURE_MALFORMED,
					JoseException.Reason.UNKNOWN_KEY, JoseException.Reason.AMBIGUOUS_KEY,
					JoseException.Reason.KEY_ALGORITHM_MISMATCH, JoseException.Reason.KEY_ISSUER_MISMATCH,
					JoseException.Reason.SIGNATURE_MISMATCH, JoseException.Reason.INVALID_TYPE,
					JoseException.Reason.ISSUER_MISMATCH, JoseException.Reason.AUDIENCE_MISMATCH,
					JoseException.Reason.MISSING_CLAIM, JoseException.Reason.EXPIRED, JoseException.Reason.NOT_YET_VALID,
					JoseException.Reason.ISSUED_IN_FUTURE, JoseException.Reason.CONFIRMATION_NOT_VERIFIED));

	private static final Map<Class<? extends JoseException>, ErrorCategory> CATEGORIES = Map.of(
			MalformedJoseInputException.class, ErrorCategory.MALFORMED_INPUT,
			UnsupportedJoseFeatureException.class, ErrorCategory.UNSUPPORTED,
			JwtValidationException.class, ErrorCategory.VALIDATION_FAILURE);

	// M2-2: every reason belongs to exactly one leaf, and the leaves cover every reason (27 in all).
	@Test
	void theReasonsArePartitionedOverTheThreeLeaves() {
		Set<JoseException.Reason> seen = new HashSet<>();
		for (Set<JoseException.Reason> reasons : PARTITION.values())
			for (JoseException.Reason reason : reasons)
				Assertions.assertTrue(seen.add(reason), reason::name);
		Assertions.assertEquals(EnumSet.allOf(JoseException.Reason.class), seen);
		Assertions.assertEquals(27, seen.size());
	}

	// Each reason builds its own leaf, with the leaf's category, a fixed one-sentence message, no cause, not transient
	// and nothing suppressed; a leaf refuses another leaf's reasons.
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> eachReasonBuildsItsLeafWithAFixedMessage() {
		Set<String> messages = new HashSet<>();
		return Stream.of(JoseException.Reason.values()).map(reason -> DynamicTest.dynamicTest(reason.name(), () -> {
			Class<? extends JoseException> leaf = PARTITION.entrySet().stream().filter(entry -> entry.getValue()
					.contains(reason)).findFirst().orElseThrow().getKey();
			JoseException exception = JoseException.fromReason(reason);

			Assertions.assertSame(leaf, exception.getClass());
			Assertions.assertSame(reason, exception.getReason());
			Assertions.assertEquals(CATEGORIES.get(leaf), exception.getCategory());
			Assertions.assertFalse(exception.isTemporaryCondition());
			Assertions.assertNull(exception.getCause());
			exception.addSuppressed(new IllegalStateException());
			Assertions.assertEquals(0, exception.getSuppressed().length);
			String message = exception.getMessage();
			Assertions.assertNotNull(message);
			Assertions.assertTrue(message.endsWith("."), message);
			Assertions.assertTrue(messages.add(message), "one message per reason: " + message);
			Assertions.assertEquals(message, JoseException.fromReason(reason).getMessage());

			JoseException direct = leaf == MalformedJoseInputException.class ? MalformedJoseInputException.fromReason(reason)
					: leaf == UnsupportedJoseFeatureException.class ? UnsupportedJoseFeatureException.fromReason(reason)
					: JwtValidationException.fromReason(reason);
			Assertions.assertSame(leaf, direct.getClass());
			if (leaf != MalformedJoseInputException.class)
				Assertions.assertThrows(IllegalArgumentException.class, () -> MalformedJoseInputException.fromReason(reason));
			if (leaf != UnsupportedJoseFeatureException.class)
				Assertions.assertThrows(IllegalArgumentException.class,
						() -> UnsupportedJoseFeatureException.fromReason(reason));
			if (leaf != JwtValidationException.class)
				Assertions.assertThrows(IllegalArgumentException.class, () -> JwtValidationException.fromReason(reason));
		}));
	}

	// Each key set failure reason has one category and one fixed message, and is transient only where the category allows
	// it. The message for a limit names the builder setting that raises it.
	@Test
	void jwksFailuresHaveFixedReasons() {
		Map<JwksUnavailableException.Reason, String> messages = Map.ofEntries(
				Map.entry(JwksUnavailableException.Reason.NETWORK_FAILURE, "The JSON Web Key Set could not be fetched."),
				Map.entry(JwksUnavailableException.Reason.INTERRUPTED, "The JSON Web Key Set request was interrupted."),
				Map.entry(JwksUnavailableException.Reason.ATTEMPT_LIMIT,
						"The JSON Web Key Set request is temporarily held back."),
				Map.entry(JwksUnavailableException.Reason.ENDPOINT_ERROR,
						"The JSON Web Key Set endpoint answered with an error."),
				Map.entry(JwksUnavailableException.Reason.RESPONSE_TOO_LARGE,
						"The JSON Web Key Set response is larger than RemoteJwksSource.Builder.maximumResponseBytes allows."),
				Map.entry(JwksUnavailableException.Reason.TOO_MANY_KEYS,
						"The JSON Web Key Set has more keys than RemoteJwksSource.Builder.maximumKeys allows."),
				Map.entry(JwksUnavailableException.Reason.UNEXPECTED_CONTENT_TYPE,
						"The JSON Web Key Set response has an unexpected content type."),
				Map.entry(JwksUnavailableException.Reason.RESPONSE_MALFORMED,
						"The JSON Web Key Set response is malformed."),
				Map.entry(JwksUnavailableException.Reason.NOT_A_KEY_SET, "The response is not a JSON Web Key Set."),
				Map.entry(JwksUnavailableException.Reason.NO_USABLE_KEY,
						"The JSON Web Key Set has no key for an allowed algorithm."),
				Map.entry(JwksUnavailableException.Reason.HTTP_CLIENT_UNAVAILABLE,
						"The JSON Web Key Set cannot be fetched in this configuration."));
		Map<ErrorCategory, Set<JwksUnavailableException.Reason>> categories = Map.of(
				ErrorCategory.TRANSPORT, Set.of(JwksUnavailableException.Reason.NETWORK_FAILURE,
						JwksUnavailableException.Reason.INTERRUPTED, JwksUnavailableException.Reason.ATTEMPT_LIMIT),
				ErrorCategory.REMOTE_ERROR, Set.of(JwksUnavailableException.Reason.ENDPOINT_ERROR),
				ErrorCategory.MALFORMED_INPUT, Set.of(JwksUnavailableException.Reason.RESPONSE_TOO_LARGE,
						JwksUnavailableException.Reason.TOO_MANY_KEYS, JwksUnavailableException.Reason.UNEXPECTED_CONTENT_TYPE,
						JwksUnavailableException.Reason.RESPONSE_MALFORMED, JwksUnavailableException.Reason.NOT_A_KEY_SET),
				ErrorCategory.CONFIGURATION, Set.of(JwksUnavailableException.Reason.NO_USABLE_KEY,
						JwksUnavailableException.Reason.HTTP_CLIENT_UNAVAILABLE));

		for (JwksUnavailableException.Reason reason : JwksUnavailableException.Reason.values()) {
			JwksUnavailableException exception = JwksUnavailableException.fromReason(reason, false, null);
			ErrorCategory category = exception.getCategory();
			Assertions.assertEquals(reason, exception.getReason());
			Assertions.assertTrue(categories.getOrDefault(category, Set.of()).contains(reason), reason::name);
			Assertions.assertFalse(exception.isTemporaryCondition());
			Assertions.assertNull(exception.getCause());
			Assertions.assertEquals(messages.get(reason), exception.getMessage());

			boolean mayBeTransient = category == ErrorCategory.TRANSPORT || category == ErrorCategory.REMOTE_ERROR;
			if (mayBeTransient)
				Assertions.assertTrue(JwksUnavailableException.fromReason(reason, true, null).isTemporaryCondition());
			else
				Assertions.assertThrows(IllegalArgumentException.class,
						() -> JwksUnavailableException.fromReason(reason, true, null), reason::name);
		}
	}

	// Only the caller whose own request failed with an I/O error keeps the JDK's IOException, and only for TRANSPORT.
	@Test
	void onlyATransportFailureKeepsItsIoExceptionAsTheCause() {
		IOException cause = new IOException("connection reset");
		JwksUnavailableException withCause = JwksUnavailableException.fromReason(
				JwksUnavailableException.Reason.NETWORK_FAILURE, true, cause);

		Assertions.assertSame(cause, withCause.getCause());
		Assertions.assertEquals("The JSON Web Key Set could not be fetched.", withCause.getMessage());
		for (JwksUnavailableException.Reason reason : List.of(JwksUnavailableException.Reason.ENDPOINT_ERROR,
				JwksUnavailableException.Reason.NOT_A_KEY_SET, JwksUnavailableException.Reason.NO_USABLE_KEY))
			Assertions.assertThrows(IllegalArgumentException.class,
					() -> JwksUnavailableException.fromReason(reason, false, cause), reason::name);
	}
}
