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

import com.revetsec.internal.Limits;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.List;

/**
 * The parameters {@link BearerChallenge} and {@link DpopChallenge} share, and the one renderer of both
 * WWW-Authenticate values. Each setter checks its value; null restores omission or the default.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@NotThreadSafe
final class ChallengeParameters {
	private @Nullable String realm;
	private @Nullable String error;
	private @Nullable StepUpRequirements stepUp;
	void requirements(@Nullable StepUpRequirements value) { this.stepUp = value; }
	private @Nullable String errorDescription;
	private @NonNull List<@NonNull String> scopes = List.of();
	private @Nullable URI resourceMetadata;
	private int maximumHeaderLength = Limits.BEARER_CHALLENGE_SIZE.getDefaultIntValue();
	private boolean allowInsecureLoopback;

	ChallengeParameters() { }

	void realm(@Nullable String value) { this.realm = requireText(value, false); }
	void error(@Nullable String value) { this.error = value; }
	void errorDescription(@Nullable String value) { this.errorDescription = requireText(value, true); }
	void scopes(@Nullable List<@NonNull String> value) {
		this.scopes = ProtectedResourceMetadata.checkedScopes(value, Limits.BEARER_CHALLENGE_SIZE.getCap());
	}
	void resourceMetadata(@Nullable URI value) { this.resourceMetadata = value; }
	void maximumHeaderLength(@Nullable Integer value) {
		this.maximumHeaderLength = value == null ? Limits.BEARER_CHALLENGE_SIZE.getDefaultIntValue()
				: Limits.BEARER_CHALLENGE_SIZE.require(value);
	}
	void allowInsecureLoopback(@Nullable Boolean value) { this.allowInsecureLoopback = Boolean.TRUE.equals(value); }

	/** Renders the field; {@code algorithms} is the DPoP scheme's {@code algs} value, or null for a bearer challenge. */
	@NonNull String render(@NonNull String scheme, @Nullable String algorithms) {
		String error = this.error;
		if (this.stepUp != null) {
			String implied = BearerError.INSUFFICIENT_USER_AUTHENTICATION.getWireValue();
			if (error != null && !implied.equals(error)) throw new IllegalArgumentException("Conflicting challenge error.");
			error = implied;
		}
		if (this.errorDescription != null && error == null)
			throw new IllegalArgumentException("A challenge error description requires an error.");
		StringBuilder output = new StringBuilder(scheme);
		append(output, scheme, "realm", this.realm);
		append(output, scheme, "error", error);
		append(output, scheme, "error_description", this.errorDescription);
		append(output, scheme, "algs", algorithms);
		append(output, scheme, "scope", this.scopes.isEmpty() ? null : String.join(" ", this.scopes));
		if (this.stepUp != null) {
			List<String> values = this.stepUp.getAcrValues();
			if (!values.isEmpty()) append(output, scheme, "acr_values", String.join(" ", values));
			this.stepUp.getMaxAge().ifPresent(age -> append(output, scheme, "max_age", Long.toString(age.toSeconds())));
		}
		if (this.resourceMetadata != null) {
			ProtectedResourceMetadata.requireResourceUri(this.resourceMetadata, this.allowInsecureLoopback);
			if (this.resourceMetadata.toString().length() > this.maximumHeaderLength) throw tooLarge();
			append(output, scheme, "resource_metadata", this.resourceMetadata.toASCIIString());
		}
		if (output.length() == scheme.length()) throw new IllegalStateException("A challenge requires a parameter.");
		return output.toString();
	}

	private void append(@NonNull StringBuilder output, @NonNull String scheme, @NonNull String name, @Nullable String value) {
		if (value == null) return;
		String separator = output.length() == scheme.length() ? " " : ", ";
		long length = (long) output.length() + separator.length() + name.length() + 3 + value.length();
		for (int index = 0; index < value.length(); index++) {
			char c = value.charAt(index);
			if (c == '"' || c == '\\') length++;
		}
		if (length > this.maximumHeaderLength) throw tooLarge();
		output.append(separator).append(name).append("=\"");
		for (int index = 0; index < value.length(); index++) {
			char c = value.charAt(index);
			if (c == '"' || c == '\\') output.append('\\');
			output.append(c);
		}
		output.append('"');
	}

	private static @NonNull IllegalArgumentException tooLarge() {
		return new IllegalArgumentException("The rendered challenge is too large.");
	}

	private static @Nullable String requireText(@Nullable String value, boolean description) {
		if (value == null) return null;
		if (value.length() > Limits.BEARER_CHALLENGE_SIZE.getCap())
			throw new IllegalArgumentException("A challenge parameter is too large.");
		for (int index = 0; index < value.length(); index++) {
			char c = value.charAt(index);
			if (c < 0x20 || c > 0x7E || (description && (c == '"' || c == '\\')))
				throw new IllegalArgumentException("A challenge parameter contains invalid characters.");
		}
		return value;
	}
}
