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

package com.revetsec.oidc;

import com.revetsec.StateSealer;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.internal.crypto.ConstantTime;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.crypto.SealedStateType;
import com.revetsec.internal.crypto.UnsealException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.json.*;
import com.revetsec.jose.JwtClaims;
import com.revetsec.json.*;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import static java.util.Objects.requireNonNull;

/**
 * Continuity reference for refresh and future logout. It holds original continuity claims, client binding and a
 * SHA-256 digest of any original nonce and the original flow's ACR acceptance set. It is not proof of identity and contains no access, refresh or compact ID token. Persist
 * it in trusted application storage or seal it; parsing a serialized reference does not authenticate its fields.
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class OidcSessionReference {
	private static final int MAXIMUM_BYTES = 64 * 1_024;
	private static final Set<String> CLAIM_NAMES = Set.of("iss", "sub", "aud", "iat", "azp", "auth_time", "sid");
	private final JsonObject continuityClaims;
	private final String clientId;
	private final @Nullable String nonceDigest;
	private final Set<String> requiredAcrValues;
	private final @Nullable String sessionId;
	OidcSessionReference(@NonNull IdToken token, @NonNull String clientId) {
		this(token, clientId, Set.of());
	}
	OidcSessionReference(@NonNull IdToken token, @NonNull String clientId, @NonNull Set<@NonNull String> requiredAcrValues) {
		this.requiredAcrValues = Set.copyOf(OidcAuthenticationOptions.requireAcrValues(requiredAcrValues));
		JsonObject.Builder fields = JsonObject.builder();
		for (String name : CLAIM_NAMES) token.getClaims().getClaim(name).ifPresent(value -> fields.put(name, value));
		this.continuityClaims = fields.build(); this.clientId = requireNonNull(clientId);
		this.nonceDigest = token.getClaims().getClaim("nonce").map(value -> digest(((JsonString) value).getValue())).orElse(null);
		this.sessionId = token.getClaims().getClaim("sid").map(value -> ((JsonString) value).getValue()).orElse(null);
	}
	private OidcSessionReference(@NonNull JsonObject claims, @NonNull String clientId, @Nullable String nonceDigest, @NonNull Set<@NonNull String> requiredAcrValues) {
		this.requiredAcrValues = Set.copyOf(OidcAuthenticationOptions.requireAcrValues(requiredAcrValues));
		this.continuityClaims = claims; this.clientId = clientId; this.nonceDigest = nonceDigest;
		this.sessionId = claims.find("sid").map(value -> ((JsonString) value).getValue()).orElse(null);
	}
	static @NonNull String digest(@NonNull String nonce) {
		byte[] input = nonce.getBytes(StandardCharsets.UTF_8);
		try {
			byte[] result = MessageDigest.getInstance("SHA-256").digest(input);
			try { return Base64.getUrlEncoder().withoutPadding().encodeToString(result); }
			finally { Arrays.fill(result, (byte) 0); }
		} catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException("SHA-256 is unavailable."); }
		finally { Arrays.fill(input, (byte) 0); }
	}
	/**
	 * Returns the original flow's immutable local ACR acceptance set. An empty set imposes no ACR acceptance
	 * requirement. This is comparison policy from trusted storage, never authenticated identity or current assurance.
	 * @return saved acceptable ACR values
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getRequiredAcrValues() { return this.requiredAcrValues; }
	@NonNull JsonObject continuityClaims() { return this.continuityClaims; }
	@NonNull String clientId() { return this.clientId; }
	@NonNull String issuer() { return text("iss"); }
	@NonNull String subject() { return text("sub"); }
	private @NonNull String text(@NonNull String claim) { return ((JsonString) this.continuityClaims.find(claim).orElseThrow()).getValue(); }
	boolean matchesNonce(@NonNull String nonce) { return this.nonceDigest != null && ConstantTime.isEqual(this.nonceDigest, digest(nonce)); }
	boolean matchesOriginalReference(@NonNull OidcSessionReference other) {
		boolean sameNonce = this.nonceDigest == null ? other.nonceDigest == null : ConstantTime.isEqual(this.nonceDigest, other.nonceDigest);
		if (!this.clientId.equals(other.clientId) || !this.requiredAcrValues.equals(other.requiredAcrValues) || !sameNonce
				|| !audiences(this.continuityClaims).equals(audiences(other.continuityClaims))) return false;
		Map<String, JsonValue> original = new HashMap<>(this.continuityClaims.getMembers());
		Map<String, JsonValue> restored = new HashMap<>(other.continuityClaims.getMembers());
		original.remove("aud"); restored.remove("aud");
		return original.equals(restored);
	}
	void checkMicrosoftEntraClient(@NonNull String clientId) {
		if (!this.clientId.equals(clientId) || OidcIssuerPolicy.tenantFromIssuer(issuer()) == null) throw mismatch();
	}
	void checkClient(@NonNull String issuer, @NonNull String clientId) {
		if (!issuer().equals(issuer) || !this.clientId.equals(clientId)) throw mismatch();
	}
	/**
	 * Whether the sign-in time of a later ID token fits the original one: absent, equal or later. Some providers, Keycloak
	 * among them, report a later time after the user signed in again for another application.
	 */
	static boolean continuesAuthenticationTime(@NonNull JsonObject current, @NonNull JsonObject original) throws JsonFieldException {
		Instant authenticatedAt = JsonFields.numericDate(current, "auth_time").orElse(null);
		Instant originallyAt = JsonFields.numericDate(original, "auth_time").orElse(null);
		return authenticatedAt == null || (originallyAt != null && !authenticatedAt.isBefore(originallyAt));
	}

	void checkContinuity(@NonNull JwtClaims claims) {
		try {
			JsonObject current = claims.toJsonObject();
			if (!Objects.equals(current.getMembers().get("iss"), this.continuityClaims.getMembers().get("iss"))
					|| !Objects.equals(current.getMembers().get("sub"), this.continuityClaims.getMembers().get("sub"))
					|| !Set.copyOf(claims.getAudiences()).equals(audiences(this.continuityClaims))
					|| !Objects.equals(current.getMembers().get("azp"), this.continuityClaims.getMembers().get("azp"))) throw mismatch();
			if (current.getMembers().containsKey("sid")
					&& !Objects.equals(current.getMembers().get("sid"), this.continuityClaims.getMembers().get("sid"))) throw mismatch();
			Instant issuedAt = claims.getIssuedAt().orElseThrow();
			if (issuedAt.isBefore(JsonFields.numericDate(this.continuityClaims, "iat").orElseThrow())) throw mismatch();
			if (!continuesAuthenticationTime(current, this.continuityClaims)) throw mismatch();
			if (current.getMembers().get("nonce") instanceof JsonString nonce && !matchesNonce(nonce.getValue())) throw mismatch();
		} catch (JsonFieldException invalid) { throw mismatch(); }
	}
	private static @NonNull OidcValidationException mismatch() { return OidcValidationException.fromReason(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH); }
	private static @NonNull Set<@NonNull String> audiences(@NonNull JsonObject claims) {
		JsonValue value = claims.getMembers().get("aud"); Set<String> result = new HashSet<>();
		if (value instanceof JsonString text && !text.getValue().isEmpty()) result.add(text.getValue());
		else if (value instanceof JsonArray array && !array.getElements().isEmpty()) {
			for (JsonValue item : array.getElements()) {
				if (!(item instanceof JsonString text) || text.getValue().isEmpty()) throw new IllegalArgumentException();
				result.add(text.getValue());
			}
		} else throw new IllegalArgumentException();
		return Set.copyOf(result);
	}
	/**
	 * Explicitly serializes the original continuity fields and nonce digest for trusted storage. This discloses
	 * issuer, subject and session data; do not log it. It neither authenticates fields nor creates an identity.
	 * @return versioned, bounded JSON storage form
	 * @since 1.0.0
	 */
	public @NonNull String toSerializedForm() {
		JsonObject.Builder envelope = JsonObject.builder().put("v", this.nonceDigest == null ? 3L : 2L)
				.put("client_id", this.clientId).put("claims", this.continuityClaims);
		if (this.nonceDigest != null) envelope.put("nonce_digest", this.nonceDigest);
		String value = envelope.put("required_acr_values", JsonArray.fromElements(this.requiredAcrValues.stream().sorted().map(acr -> (JsonValue) JsonString.fromValue(acr)).toList())).build().toJson();
		if (value.length() > MAXIMUM_BYTES) throw invalid();
		byte[] bytes;
		try { bytes = StrictUtf8.encode(value); } catch (EncodingException malformed) { throw invalid(); }
		try { if (bytes.length > MAXIMUM_BYTES) throw invalid(); return value; } finally { Arrays.fill(bytes, (byte) 0); }
	}
	/**
	 * Parses a bounded version-2 or nonce-free version-3 reference from trusted application storage, returning a fixed rejection for invalid structure.
	 * Version 1 lacks the original acceptance policy and is rejected; authenticate again rather than infer it.
	 * This supplies no identity. Untrusted browser storage must use
	 * {@link #fromSealedFormResult(String, StateSealer, String)}.
	 * @param serializedForm versioned storage form
	 * @return parsed reference or fixed rejection
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull OidcSessionReferenceParseResult fromSerializedFormResult(@NonNull String serializedForm) {
		try { return OidcSessionReferenceParseResult.fromReference(parseSerializedForm(serializedForm)); }
		catch (OidcValidationException rejected) { return OidcSessionReferenceParseResult.fromRejection(); }
	}

	/**
	 * Parses a bounded reference from trusted application storage. This factory checks structure only, supplies no
	 * identity and accepts no credentials. Untrusted browser storage must use {@link #fromSealedFormResult(String, StateSealer, String)}.
	 * @param serializedForm versioned storage form
	 * @return continuity reference, not authenticated identity
	 * @throws OidcValidationException if the structure is invalid
	 * @since 1.0.0
	 */
	private static @NonNull OidcSessionReference parseSerializedForm(@NonNull String serializedForm) {
		requireNonNull(serializedForm); byte @Nullable [] bytes = null;
		try {
			if (serializedForm.length() > MAXIMUM_BYTES) throw new IllegalArgumentException();
			bytes = StrictUtf8.encode(serializedForm); JsonValue value = JsonCodec.parse(bytes, JsonLimits.protocolDocument(MAXIMUM_BYTES));
			if (!(value instanceof JsonObject envelope) || !(envelope.getMembers().get("claims") instanceof JsonObject claims)) throw new IllegalArgumentException();
			long version = referenceLong(envelope, "v").orElseThrow(IllegalArgumentException::new);
			Set<String> fields = version == 2 ? Set.of("v", "client_id", "claims", "nonce_digest", "required_acr_values")
					: Set.of("v", "client_id", "claims", "required_acr_values");
			if ((version != 2 && version != 3) || !envelope.getMembers().keySet().equals(fields)) throw new IllegalArgumentException();
			String client = JsonFields.string(envelope, "client_id").filter(v -> !v.isEmpty()).orElseThrow(IllegalArgumentException::new);
			String digest = null;
			if (version == 2) {
				digest = JsonFields.string(envelope, "nonce_digest").orElseThrow(IllegalArgumentException::new);
				if (digest.length() != 43) throw new IllegalArgumentException();
				byte[] decoded = Base64Url.decode(digest);
				try { if (decoded.length != 32) throw new IllegalArgumentException(); }
				finally { Arrays.fill(decoded, (byte) 0); }
			}
			if (!CLAIM_NAMES.containsAll(claims.getMembers().keySet()) || !JsonFields.string(claims, "iss").filter(v -> !v.isEmpty()).isPresent()) throw new IllegalArgumentException();
			String subject = JsonFields.string(claims, "sub").orElseThrow(IllegalArgumentException::new);
			if (subject.isEmpty() || subject.length() > 255 || subject.chars().anyMatch(c -> c > 0x7f)) throw new IllegalArgumentException();
			if (!audiences(claims).contains(client) || JsonFields.numericDate(claims, "iat").isEmpty()) throw new IllegalArgumentException();
			JsonFields.numericDate(claims, "auth_time");
			if (claims.getMembers().containsKey("azp") && !(claims.getMembers().get("azp") instanceof JsonString)) throw new IllegalArgumentException();
			JsonValue sid = claims.getMembers().get("sid");
			if (sid != null && (!(sid instanceof JsonString valueSid) || !IdTokenValidator.validSessionSelector(valueSid.getValue()))) throw new IllegalArgumentException();
			if (!(envelope.getMembers().get("required_acr_values") instanceof JsonArray values)) throw new IllegalArgumentException();
			Set<String> required = new HashSet<>();
			for (JsonValue item : values.getElements()) {
				if (!(item instanceof JsonString text) || !required.add(text.getValue())) throw new IllegalArgumentException();
			}
			return new OidcSessionReference(claims, client, digest, OidcAuthenticationOptions.requireAcrValues(required));
		} catch (JsonParseException | JsonFieldException | EncodingException | IllegalArgumentException invalid) { throw invalid(); }
		finally { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
	}
	/**
	 * Seals a reference under the OIDC-session type, an application-specific context and explicit lifetime. The sealer's lifetime and size
	 * bounds apply. The application owns session lifetime and refresh-token storage.
	 * @param sealer application sealer
	 * @param context application-specific OIDC session context
	 * @param lifetime how long the sealed reference opens
	 * @return sealed storage form
	 * @since 1.0.0
	 */
	public @NonNull String toSealedForm(@NonNull StateSealer sealer, @NonNull String context, @NonNull Duration lifetime) {
		return SealedStateAccess.get().sealForLifetime(requireNonNull(sealer), SealedStateType.OIDC_SESSION,
				toSerializedForm(), requireNonNull(context), requireNonNull(lifetime));
	}
	/**
	 * Opens a sealed reference under its original context. Invalid sealed state and invalid reference structure
	 * return the same fixed, value-free rejection. No identity is created by opening a reference.
	 * @param sealedForm sealed storage form
	 * @param sealer application sealer
	 * @param context original OIDC session context
	 * @return parsed reference or fixed rejection
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull OidcSessionReferenceParseResult fromSealedFormResult(@NonNull String sealedForm,
			@NonNull StateSealer sealer, @NonNull String context) {
		try {
			String opened = SealedStateAccess.get().unsealUsingConfiguredClock(requireNonNull(sealer),
					SealedStateType.OIDC_SESSION, requireNonNull(sealedForm), requireNonNull(context));
			return fromSerializedFormResult(opened);
		} catch (UnsealException invalid) { return OidcSessionReferenceParseResult.fromRejection(); }
	}

	private static @NonNull Optional<@NonNull Long> referenceLong(@NonNull JsonObject object, @NonNull String name) {
		return object.find(name).flatMap(value -> {
			if (!(value instanceof JsonNumber number)) throw new IllegalArgumentException();
			return number.getLongValueExact();
		});
	}
	private static @NonNull OidcValidationException invalid() { return OidcValidationException.fromReason(OidcValidationException.Reason.SESSION_REFERENCE_INVALID); }
	/**
	 * Returns the original session ID, if present. This reference is not proof of identity.
	 * @return session ID
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull String> getSessionId() { return Optional.ofNullable(this.sessionId); }
	/**
	 * Redacts all session continuity fields.
	 * @return a redacted description
	 * @since 1.0.0
	 */
	@Override public @NonNull String toString() { return "OidcSessionReference{session=<redacted>}"; }
}
