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

import com.revetsec.internal.crypto.ConstantTime;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * An access token that passed every configured check except one: nobody has compared its {@code cnf} claim with a key.
 * It is not a {@link VerifiedAccessToken}, and {@link #requireBoundTo(String)} is the only way to turn it into one.
 * The {@code dpop-bound-token-caller} source rule confines the methods that return it to
 * {@link DpopAccessTokenValidator}, so a bound token never passes as a bearer token.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Immutable
final class DpopBoundAccessToken {
	private static final int THUMBPRINT_LENGTH = 43;

	private final @NonNull String issuer;
	private final @Nullable String subject;
	private final @Nullable String clientId;
	private final @NonNull Set<@NonNull String> scopes;
	private final @NonNull List<@NonNull String> audiences;
	private final @Nullable Instant expiresAt;
	private final @NonNull JsonObject claims;

	DpopBoundAccessToken(@NonNull String issuer, @Nullable String subject, @Nullable String clientId,
			@NonNull Set<@NonNull String> scopes, @NonNull List<@NonNull String> audiences, @Nullable Instant expiresAt,
			@NonNull JsonObject claims) {
		this.issuer = requireNonNull(issuer); this.subject = subject; this.clientId = clientId;
		this.scopes = Set.copyOf(scopes); this.audiences = List.copyOf(audiences); this.expiresAt = expiresAt;
		this.claims = requireNonNull(claims);
	}

	/**
	 * Releases the token if it is bound to one key, and to that key only. A cnf with any other member, even beside jkt,
	 * is refused: it would state a binding that nothing here checks. The one exception is Keycloak's
	 * {@code "kc-jkt-type":"DPoP"}, which only says that jkt names a DPoP key. Keycloak also uses jkt for the key of a
	 * client attestation, so another value is refused.
	 * @param keyThumbprint the RFC 7638 SHA-256 thumbprint of the key that signed the proof
	 * @throws AccessTokenValidationException if the token is unbound, bound in another way or bound to another key
	 */
	@NonNull VerifiedAccessToken requireBoundTo(@NonNull String keyThumbprint) {
		requireNonNull(keyThumbprint);
		JsonValue confirmation = this.claims.getMembers().get("cnf");
		if (confirmation == null) throw rejected(AccessTokenValidationException.Reason.CONFIRMATION_MISSING);
		if (!(confirmation instanceof JsonObject binding) || binding.getMembers().size() != (namesDpopKey(binding) ? 2 : 1)
				|| !(binding.getMembers().get("jkt") instanceof JsonString thumbprint) || !isThumbprint(thumbprint.getValue()))
			throw rejected(AccessTokenValidationException.Reason.CONFIRMATION_NOT_VERIFIED);
		if (!ConstantTime.isEqual(keyThumbprint, thumbprint.getValue()))
			throw rejected(AccessTokenValidationException.Reason.PROOF_KEY_MISMATCH);
		return new VerifiedAccessToken(this.issuer, this.subject, this.clientId, this.scopes, this.audiences, this.expiresAt,
				this.claims);
	}

	private static boolean namesDpopKey(@NonNull JsonObject binding) {
		return binding.getMembers().get("kc-jkt-type") instanceof JsonString kind && kind.getValue().equals("DPoP");
	}

	private static boolean isThumbprint(@NonNull String value) {
		return value.length() == THUMBPRINT_LENGTH && value.chars().allMatch(c -> Base64Url.isAlphabet((char) c));
	}

	private static @NonNull AccessTokenValidationException rejected(AccessTokenValidationException.@NonNull Reason reason) {
		return AccessTokenValidationException.fromReason(reason);
	}

	@Override
	public @NonNull String toString() { return "DpopBoundAccessToken{data=<redacted>}"; }
}
