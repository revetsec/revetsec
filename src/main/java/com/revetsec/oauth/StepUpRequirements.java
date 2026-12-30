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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import com.revetsec.internal.Limits;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.NotThreadSafe;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;

/**
 * RFC 9470 authentication requirements for an eligible user. Hints do not prove a login event or
 * authorize a retry. Use a provider that supplies evidence for the exact new access credential.
 * @since 1.3.0
 */
@Immutable
public final class StepUpRequirements {
	private final @NonNull List<@NonNull String> acrValues;
	private final @Nullable Duration maxAge;

	private StepUpRequirements(@NonNull Builder builder) {
		this.acrValues = builder.values;
		this.maxAge = builder.age;
	}

	static final class TooMany extends IllegalArgumentException {
		private static final long serialVersionUID = 1L;
	}

	static @NonNull StepUpRequirements parse(@Nullable String values, @Nullable String age) {
		Builder builder = builder();
		if (values != null) builder = builder.acrValues(List.of(values.split(" ", -1)));
		if (age != null) {
			if (age.isEmpty() || !age.chars().allMatch(c -> c >= '0' && c <= '9')) throw new IllegalArgumentException();
			builder = builder.maxAge(Duration.ofSeconds(Long.parseLong(age)));
		}
		return builder.build();
	}

	/** Starts with no hints.
	 * @return a new builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder builder() { return new Builder(); }

	/** Returns the context references in preference order or an empty list.
	 * @return the context references in preference order or an empty list
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull List<@NonNull String> getAcrValues() { return this.acrValues; }

	/** Returns the optional maximum authentication age.
	 * @return the optional maximum authentication age
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull Duration> getMaxAge() { return Optional.ofNullable(this.maxAge); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "StepUpRequirements{<redacted>}"; }

	/** Builds an immutable challenge requirement.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private @NonNull List<@NonNull String> values = List.of();
		private @Nullable Duration age;

		private Builder() {}

		/** Sets distinct visible ASCII context references in preference order.
		 * @param value one to 32 values or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder acrValues(@Nullable List<@NonNull String> value) {
			if (value == null) { this.values = List.of(); return this; }
			if (value.isEmpty()) throw new IllegalArgumentException("Empty ACR preference list.");
			if (value.size() > Limits.STEP_UP_ACR_VALUES.getDefaultIntValue()) throw new TooMany();
			List<String> copy = List.copyOf(value);
			long remaining = Limits.BEARER_CHALLENGE_SIZE.getCap();
			for (String item : copy) {
				if (item.isEmpty() || item.length() > remaining || item.chars().anyMatch(c -> c <= 32 || c >= 127))
					throw new IllegalArgumentException("Invalid ACR preference.");
				remaining -= item.length() + 1;
			}
			if (new HashSet<>(copy).size() != copy.size()) throw new IllegalArgumentException("Repeated ACR preference.");
			this.values = copy;
			return this;
		}

		/** Sets maximum age in whole seconds. Zero requests an active login.
		 * @param value nonnegative duration or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder maxAge(@Nullable Duration value) {
			if (value != null && (value.isNegative() || !value.equals(value.truncatedTo(java.time.temporal.ChronoUnit.SECONDS))))
				throw new IllegalArgumentException("Expected whole nonnegative seconds.");
			this.age = value;
			return this;
		}

		/** Builds the immutable hint set.
		 * @return authentication requirements
		 * @since 1.3.0
		 */
		public @NonNull StepUpRequirements build() { return new StepUpRequirements(this); }
	}
}
