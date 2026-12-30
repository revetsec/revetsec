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
import org.jspecify.annotations.Nullable;
import com.revetsec.internal.Limits;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.ResourceChallengeParseResult.Reason.*;

/**
 * One untrusted authentication challenge. Check all eligible locations for conflicts before
 * selecting one challenge. Its hints grant no permission to retrieve metadata, acquire a token
 * or repeat a request. Never combine parameters from separate challenges.
 * @since 1.3.0
 */
@Immutable
public final class ResourceChallenge {
	/** Supported resource authentication schemes.
	 * @since 1.3.0
	 */
	@Immutable public enum Scheme {
		/** Bearer access token. */ BEARER,
		/** Proof of possession. */ DPOP
	}

	private final @NonNull Scheme scheme;
	private final @Nullable URI metadata;
	private final @NonNull List<@NonNull String> scopes;
	private final @Nullable Set<@NonNull String> algorithms;
	private final @Nullable String error;
	private final @Nullable StepUpRequirements requirements;

	private ResourceChallenge(@NonNull Scheme scheme, @NonNull Map<@NonNull String, @NonNull String> parameters, boolean loopback) {
		this.scheme = scheme;
		String location = parameters.get("resource_metadata");
		URI uri = location == null ? null : URI.create(location);
		if (uri != null) ProtectedResourceMetadata.requireResourceUri(uri, loopback);
		this.metadata = uri;
		String scope = parameters.get("scope");
		this.scopes = scope == null ? List.of() : words(scope);
		String algs = scheme == Scheme.DPOP ? parameters.get("algs") : null;
		this.algorithms = algs == null ? null : Set.copyOf(words(algs));
		this.error = parameters.get("error");
		this.requirements = BearerError.INSUFFICIENT_USER_AUTHENTICATION.getWireValue().equals(this.error)
				? StepUpRequirements.parse(parameters.get("acr_values"), parameters.get("max_age")) : null;
		if (this.error != null && (this.error.isEmpty() || this.error.indexOf('"') >= 0 || this.error.indexOf('\\') >= 0))
			throw malformed();
	}

	private static @NonNull List<@NonNull String> words(@NonNull String value) {
		return ProtectedResourceMetadata.checkedScopes(List.of(value.split(" ", -1)), Limits.BEARER_CHALLENGE_SIZE.getCap());
	}

	/** Returns the hints only for insufficient user authentication, including an empty requirement when no hints were sent.
	 * @return the hints only for insufficient user authentication, including an empty requirement when no hints were sent
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull StepUpRequirements> getStepUpRequirements() { return Optional.ofNullable(this.requirements); }

	/** Returns the recognized authentication scheme.
	 * @return the recognized authentication scheme
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Scheme getScheme() { return this.scheme; }

	/** Returns the optional untrusted retrieval hint.
	 * @return the optional untrusted retrieval hint
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull URI> getResourceMetadata() { return Optional.ofNullable(this.metadata); }

	/** Returns the scope hints in order, empty when absent.
	 * @return the scope hints in order, empty when absent
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull List<@NonNull String> getScopes() { return this.scopes; }

	/** Returns the case-sensitive error value if supplied.
	 * @return the case-sensitive error value if supplied
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull String> getError() { return Optional.ofNullable(this.error); }

	/** Returns the optional set of DPoP algorithm names.
	 * @return the optional set of DPoP algorithm names
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull Set<@NonNull String>> getDpopAlgorithms() { return Optional.ofNullable(this.algorithms); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "ResourceChallenge{<redacted>}"; }

	/** Parses separate WWW-Authenticate fields using HTTPS defaults.
	 * @param values all field occurrences in order
	 * @return complete parse outcome
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull ResourceChallengeParseResult fromHeaderValuesResult(@NonNull List<@NonNull String> values) {
		return fromHeaderValuesResult(values, ResourceDiscoveryOptions.fromDefaults());
	}

	/** Parses up to 32 fields, 8192 aggregate ASCII bytes, 32 challenges and 32 parameters per challenge.
	 * Unknown schemes count toward the limits and are skipped only after successful parsing.
	 * @param values separate field values in wire order
	 * @param options trusted URI policy
	 * @return ordered Bearer and DPoP challenges or a fixed refusal
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull ResourceChallengeParseResult fromHeaderValuesResult(
			@NonNull List<@NonNull String> values, @NonNull ResourceDiscoveryOptions options) {
		requireNonNull(options);
		if (values.size() > Limits.RESOURCE_CHALLENGE_FIELDS.getDefaultIntValue())
			return ResourceChallengeParseResult.fromRejection(LIMIT_EXCEEDED);
		int left = Limits.BEARER_CHALLENGE_SIZE.getDefaultIntValue();
		Parser parser = new Parser(options.isInsecureLoopbackAllowed());
		try {
			for (String field : values) {
				if (field.length() > left) return ResourceChallengeParseResult.fromRejection(LIMIT_EXCEEDED);
				left -= field.length();
				if (!parser.read(field)) return ResourceChallengeParseResult.fromRejection(LIMIT_EXCEEDED);
			}
			return ResourceChallengeParseResult.fromValue(List.copyOf(parser.result));
		} catch (StepUpRequirements.TooMany exceeded) {
			return ResourceChallengeParseResult.fromRejection(LIMIT_EXCEEDED);
		} catch (IllegalArgumentException invalid) {
			return ResourceChallengeParseResult.fromRejection(CHALLENGE_MALFORMED);
		}
	}

	private static @NonNull IllegalArgumentException malformed() {
		return new IllegalArgumentException("Malformed authentication challenge.");
	}

	/** A comma followed by a token and '=' continues the parameter list. Other tokens start a new challenge. */
	private static final class Parser {
		private final boolean loopback;
		private final @NonNull List<@NonNull ResourceChallenge> result = new ArrayList<>();
		private int count;
		private @NonNull String field = "";
		private int position;

		private Parser(boolean loopback) { this.loopback = loopback; }

		private boolean read(@NonNull String input) {
			this.field = input;
			this.position = 0;
			space();
			while (take(',')) space();
			do {
				if (++this.count > Limits.RESOURCE_CHALLENGES.getDefaultIntValue()) return false;
				String name = token();
				Scheme scheme = name.equalsIgnoreCase("Bearer") ? Scheme.BEARER : name.equalsIgnoreCase("DPoP") ? Scheme.DPOP : null;
				Map<String, String> parameters = new HashMap<>();
				boolean separator = take(' ');
				space();
				if (!end() && peek() != ',') {
					if (!separator) throw malformed();
					if (scheme == null && token68()) {
						space();
					} else {
						while (true) {
							if (parameters.size() == Limits.RESOURCE_CHALLENGE_PARAMETERS.getDefaultIntValue()) return false;
							String key = token().toLowerCase(Locale.ROOT);
							space();
							if (!take('=')) throw malformed();
							space();
							String value = take('"') ? quoted() : token();
							if (parameters.putIfAbsent(key, value) != null) throw malformed();
							space();
							if (end()) break;
							int comma = this.position;
							if (!take(',')) throw malformed();
							space();
							while (take(',')) space();
							if (end()) break;
							int start = this.position;
							token();
							space();
							if (peek() != '=') {
								this.position = comma;
								break;
							}
							this.position = start;
						}
					}
				}
				if (scheme != null) this.result.add(new ResourceChallenge(scheme, parameters, this.loopback));
				if (end()) return true;
				if (!take(',')) throw malformed();
				space();
				while (take(',')) space();
			} while (!end());
			return true;
		}

		private boolean token68() {
			int start = this.position;
			while (alphanumeric(peek()) || "-._~+/".indexOf(peek()) >= 0) this.position++;
			if (this.position == start) return false;
			while (take('=')) { /* trailing padding */ }
			space();
			if (end() || peek() == ',') return true;
			this.position = start;
			return false;
		}

		private @NonNull String quoted() {
			StringBuilder value = new StringBuilder();
			while (!end()) {
				if (take('"')) return value.toString();
				take('\\');
				char c = peek();
				if (c < 0x20 || c > 0x7e) throw malformed();
				value.append(c);
				this.position++;
			}
			throw malformed();
		}

		private @NonNull String token() {
			int start = this.position;
			while (alphanumeric(peek()) || "!#$%&'*+-.^_|~".indexOf(peek()) >= 0 || peek() == '`') this.position++;
			if (start == this.position) throw malformed();
			return this.field.substring(start, this.position);
		}

		private static boolean alphanumeric(char c) {
			return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
		}
		private boolean end() { return this.position == this.field.length(); }
		private char peek() { return end() ? 0 : this.field.charAt(this.position); }
		private boolean take(char c) {
			if (peek() != c) return false;
			this.position++;
			return true;
		}
		private void space() {
			while (peek() == ' ' || peek() == '\t') this.position++;
		}
	}
}
