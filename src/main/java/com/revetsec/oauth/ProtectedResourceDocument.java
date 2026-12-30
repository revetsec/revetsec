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
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.Limits;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.http.UriChecks;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import static java.util.Objects.requireNonNull;
import static com.revetsec.oauth.ProtectedResourceDocumentParseResult.Reason.*;

/**
 * An RFC 9728 document checked against an exact resource identifier. The issuer names and
 * capabilities remain untrusted. Apply independent network, issuer, registration and scope policy.
 * Extensions including signed_metadata are ignored. Do not use when signed metadata is required.
 * @since 1.3.0
 */
@Immutable
public final class ProtectedResourceDocument {
	private final @NonNull URI resource;
	private final @NonNull List<@NonNull String> issuers;
	private final @NonNull List<@NonNull String> scopes;
	private final @Nullable List<@NonNull String> methods;
	private final @Nullable Set<@NonNull String> algorithms;
	private final boolean required;

	private ProtectedResourceDocument(@NonNull URI resource, @NonNull JsonObject object, boolean loopback) {
		this.resource = resource;
		this.issuers = strings(object, "authorization_servers", false, false);
		for (String issuer : this.issuers) {
			URI uri = URI.create(issuer);
			UriChecks.requirePermitted(uri, OutboundUriPolicy.defaultInstance(), loopback);
			if (uri.getRawQuery() != null) throw malformed();
		}
		this.scopes = ProtectedResourceMetadata.checkedScopes(strings(object, "scopes_supported", false, false),
				Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue());
		this.methods = object.getMembers().containsKey("bearer_methods_supported")
				? strings(object, "bearer_methods_supported", true, false) : null;
		List<String> algs = strings(object, "dpop_signing_alg_values_supported", false, true);
		this.algorithms = algs.isEmpty() ? null : Set.copyOf(algs);
		JsonValue flag = object.getMembers().get("dpop_bound_access_tokens_required");
		if (flag != null && !(flag instanceof JsonBoolean)) throw malformed();
		this.required = flag != null && ((JsonBoolean) flag).getValue();
	}

	private static @NonNull List<@NonNull String> strings(@NonNull JsonObject object, @NonNull String name,
			boolean allowEmpty, boolean deduplicate) {
		JsonValue field = object.getMembers().get(name);
		if (field == null) return List.of();
		if (!(field instanceof JsonArray array) || (!allowEmpty && array.getElements().isEmpty())) throw malformed();
		Set<String> strings = new LinkedHashSet<>();
		for (JsonValue value : array.getElements()) {
			if (!(value instanceof JsonString string)) throw malformed();
			String text = string.getValue();
			if (text.isEmpty() || (!strings.add(text) && !deduplicate)) throw malformed();
			if (!name.equals("authorization_servers")) {
				for (int i = 0; i < text.length(); i++) if (text.charAt(i) < 33 || text.charAt(i) > 126) throw malformed();
			}
		}
		return List.copyOf(strings);
	}

	private static @NonNull IllegalArgumentException malformed() {
		return new IllegalArgumentException("Invalid resource metadata.");
	}

	/** Checks a supplied document with HTTPS required.
	 * @param expectedResource exact trusted identifier for this retrieval
	 * @param json untrusted document
	 * @return complete document or fixed rejection
	 * @throws IllegalArgumentException if the expected identifier is invalid
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull ProtectedResourceDocumentParseResult fromJsonResult(
			@NonNull URI expectedResource, @NonNull String json) {
		return fromJsonResult(expectedResource, json, ResourceDiscoveryOptions.fromDefaults());
	}

	/** Reads bounded JSON without making requests or changing the configured resource spelling.
	 * @param expectedResource exact identifier used for discovery, or the actual challenged URL
	 * @param json untrusted document
	 * @param options trusted URI policy
	 * @return complete document or fixed rejection
	 * @throws IllegalArgumentException if the expected identifier is invalid
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull ProtectedResourceDocumentParseResult fromJsonResult(
			@NonNull URI expectedResource, @NonNull String json, @NonNull ResourceDiscoveryOptions options) {
		boolean loopback = options.isInsecureLoopbackAllowed();
		ProtectedResourceMetadata.requireResourceUri(requireNonNull(expectedResource), loopback);
		int cap = Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue();
		if (json.length() > cap) return ProtectedResourceDocumentParseResult.fromRejection(LIMIT_EXCEEDED);
		try {
			byte[] encoded = StrictUtf8.encode(json);
			if (encoded.length > cap) return ProtectedResourceDocumentParseResult.fromRejection(LIMIT_EXCEEDED);
			if (!(JsonCodec.parse(encoded, JsonLimits.protocolDocument(cap)) instanceof JsonObject object)
					|| !(object.getMembers().get("resource") instanceof JsonString id)) throw malformed();
			ProtectedResourceMetadata.requireResourceUri(URI.create(id.getValue()), loopback);
			if (!id.getValue().equals(expectedResource.toString()))
				return ProtectedResourceDocumentParseResult.fromRejection(RESOURCE_MISMATCH);
			return ProtectedResourceDocumentParseResult.fromValue(new ProtectedResourceDocument(expectedResource, object, loopback));
		} catch (JsonParseException invalid) {
			return ProtectedResourceDocumentParseResult.fromRejection(switch (invalid.getKind()) {
				case DEPTH, NODES, STRING_LENGTH, NUMBER_LENGTH, EXPONENT, INPUT_SIZE -> LIMIT_EXCEEDED;
				default -> DOCUMENT_MALFORMED;
			});
		} catch (EncodingException | IllegalArgumentException invalid) {
			return ProtectedResourceDocumentParseResult.fromRejection(DOCUMENT_MALFORMED);
		}
	}

	/** Returns the exact matched resource identifier.
	 * @return the exact matched resource identifier
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull URI getResource() { return this.resource; }

	/** Returns the advertised issuer candidates in order, empty when omitted.
	 * @return the advertised issuer candidates in order, empty when omitted
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull List<@NonNull String> getAuthorizationServers() { return List.copyOf(this.issuers); }

	/** Returns the advertised scopes in order, empty when omitted.
	 * @return the advertised scopes in order, empty when omitted
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull List<@NonNull String> getScopesSupported() { return List.copyOf(this.scopes); }

	/** Returns the optional bearer methods, an empty list disables bearer.
	 * @return the optional bearer methods, an empty list disables bearer
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull List<@NonNull String>> getBearerMethodsSupported() { return Optional.ofNullable(this.methods); }

	/** Returns the optional DPoP algorithm names, including unfamiliar values.
	 * @return the optional DPoP algorithm names, including unfamiliar values
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull Set<@NonNull String>> getDpopSigningAlgValuesSupported() { return Optional.ofNullable(this.algorithms); }

	/** Returns the advertised proof requirement, false when absent.
	 * @return the advertised proof requirement, false when absent
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Boolean isDpopBoundAccessTokensRequired() { return this.required; }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "ProtectedResourceDocument{<redacted>}"; }
}
