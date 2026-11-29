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

package com.revetsec.internal.oauth;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Set;

/** Shared OIDC prompt grammar for login requests and restored pending authorizations. */
public final class OidcPrompts {
	private static final Set<String> SUPPORTED = Set.of("none", "login", "consent", "select_account", "create");

	private OidcPrompts() {}

	public static @NonNull Set<@NonNull String> parse(@Nullable String value) {
		if (value == null) return Set.of();
		List<String> tokens = List.of(value.split(" ", -1));
		Set<String> prompts = Set.copyOf(tokens);
		if (!SUPPORTED.containsAll(prompts) || prompts.size() != tokens.size()
				|| (prompts.contains("none") && prompts.size() > 1))
			throw new IllegalArgumentException("The OIDC prompt is invalid.");
		return prompts;
	}
}
