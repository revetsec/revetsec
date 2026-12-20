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
import java.util.List;
import java.util.Optional;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/**
 * The tokens and targets of one RFC 8693 token exchange, for {@link OAuthClient#requestTokenExchangeResult}. Scopes,
 * resources and provider-specific parameters belong in {@link TokenRequestOptions}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class TokenExchangeRequest {
	private final @NonNull SecurityToken subjectToken;
	private final @Nullable SecurityToken actorToken;
	private final @Nullable SecurityTokenType requestedTokenType;
	private final @NonNull List<@NonNull String> audiences;

	private TokenExchangeRequest(@NonNull Builder builder) {
		this.subjectToken = builder.subjectToken;
		this.actorToken = builder.actorToken;
		this.requestedTokenType = builder.requestedTokenType;
		this.audiences = builder.audiences;
	}

	/**
	 * Starts a request to exchange the token of the party on whose behalf the new token will be used.
	 *
	 * @param subjectToken the token to exchange
	 * @return a builder
	 * @since 1.2.0
	 */
	public static @NonNull Builder withSubjectToken(@NonNull SecurityToken subjectToken) { return new Builder(subjectToken); }

	/**
	 * Returns the token to exchange.
	 *
	 * @return the subject token
	 * @since 1.2.0
	 */
	public @NonNull SecurityToken getSubjectToken() { return this.subjectToken; }

	/**
	 * Returns the token of the party that acts for the subject, if one is sent.
	 *
	 * @return the actor token
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull SecurityToken> getActorToken() { return Optional.ofNullable(this.actorToken); }

	/**
	 * Returns the type of token asked for. When it is empty no type is sent, and only an access token is accepted.
	 *
	 * @return the requested type
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull SecurityTokenType> getRequestedTokenType() { return Optional.ofNullable(this.requestedTokenType); }

	/**
	 * Returns the names of the services that the new token is for, in order.
	 *
	 * @return the audiences
	 * @since 1.2.0
	 */
	public @NonNull List<@NonNull String> getAudiences() { return this.audiences; }

	/** The type the response must report: without a requested type, an exchange is for an access token. */
	@NonNull SecurityTokenType expectedTokenType() {
		return this.requestedTokenType == null ? SecurityTokenType.accessTokenInstance() : this.requestedTokenType;
	}

	void writeTo(@NonNull OAuthRequestWriter form) {
		form.add("subject_token", this.subjectToken.value()).add("subject_token_type", this.subjectToken.getType().getUri());
		if (this.actorToken != null)
			form.add("actor_token", this.actorToken.value()).add("actor_token_type", this.actorToken.getType().getUri());
		if (this.requestedTokenType != null) form.add("requested_token_type", this.requestedTokenType.getUri());
		for (String audience : this.audiences) form.add("audience", audience);
	}

	/**
	 * Redacts the tokens.
	 *
	 * @return a redacted description
	 * @since 1.2.0
	 */
	@Override public @NonNull String toString() { return "TokenExchangeRequest{tokens=<redacted>}"; }

	/**
	 * Mutable builder for one exchange.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull SecurityToken subjectToken;
		private @Nullable SecurityToken actorToken;
		private @Nullable SecurityTokenType requestedTokenType;
		private @NonNull List<@NonNull String> audiences = List.of();

		private Builder(@NonNull SecurityToken subjectToken) { this.subjectToken = requireNonNull(subjectToken); }

		/**
		 * Sets the token of the party that will act for the subject.
		 *
		 * @param value the actor token, or null to send none
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder actorToken(@Nullable SecurityToken value) {
			this.actorToken = value;
			return this;
		}

		/**
		 * Sets the type of token to ask for. A response that reports any other type is refused.
		 *
		 * @param value the type, or null to send none and accept only an access token
		 * @return this builder
		 * @since 1.2.0
		 */
		public @NonNull Builder requestedTokenType(@Nullable SecurityTokenType value) {
			this.requestedTokenType = value;
			return this;
		}

		/**
		 * Replaces the complete ordered list of services that the new token is for. The authorization server defines the
		 * names, which need not be URIs. Use {@link TokenRequestOptions.Builder#resources} for RFC 8707 resource URIs.
		 *
		 * @param value the audiences, or null to send none
		 * @return this builder
		 * @throws IllegalArgumentException if an audience is empty or contains a control character
		 * @since 1.2.0
		 */
		public @NonNull Builder audiences(@Nullable List<@NonNull String> value) {
			List<String> copy = value == null ? List.of() : List.copyOf(value);
			for (String audience : copy)
				if (audience.isEmpty() || audience.chars().anyMatch(Character::isISOControl))
					throw new IllegalArgumentException("An audience must not be empty or contain control characters.");
			this.audiences = copy;
			return this;
		}

		/**
		 * Builds the immutable request.
		 *
		 * @return the request
		 * @since 1.2.0
		 */
		public @NonNull TokenExchangeRequest build() { return new TokenExchangeRequest(this); }

		/**
		 * Redacts the tokens.
		 *
		 * @return a redacted description
		 * @since 1.2.0
		 */
		@Override public @NonNull String toString() { return "TokenExchangeRequest.Builder{tokens=<redacted>}"; }
	}
}
