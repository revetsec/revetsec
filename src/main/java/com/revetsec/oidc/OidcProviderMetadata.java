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

import com.google.errorprone.annotations.CheckReturnValue;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.*;
import static java.util.Objects.requireNonNull;
import com.revetsec.oauth.AuthorizationServerMetadata;
import com.revetsec.oauth.AuthorizationServerMetadataParseResult;
import com.revetsec.oauth.OAuthException;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.internal.Limits;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.*;

/**
 * OpenID provider metadata (OpenID Connect Discovery 1.0 section 3), from discovery or explicit configuration. It is
 * not authenticated identity. The client validates every known requestable URI against its outbound policy.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class OidcProviderMetadata {
	/** Returns advertised proof algorithms, preserving an explicitly empty set.
	 * @return advertised proof algorithms, preserving an explicitly empty set
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull Set<@NonNull String>> getDpopSigningAlgValuesSupported() { return this.oauth.getDpopSigningAlgValuesSupported(); }

	private final AuthorizationServerMetadata oauth;
	private final String advertisedIssuer;
	private final URI jwksUri;
	private final @Nullable URI userInfoEndpoint;
	private final @Nullable URI endSessionEndpoint;
	private final boolean backChannelLogoutSupported;
	private final boolean backChannelLogoutSessionSupported;
	private final Set<String> subjectTypes;
	private final Set<String> algorithms;
	private final Set<String> responseTypes;
	private final @Nullable Set<String> userInfoAlgorithms;
	private final @Nullable Set<String> promptValuesSupported;
	private OidcProviderMetadata(@NonNull Builder builder) {
		this.backChannelLogoutSupported = builder.backChannelLogoutSupported;
		this.backChannelLogoutSessionSupported = builder.backChannelLogoutSessionSupported;
		this.promptValuesSupported = builder.promptValuesSupported;
		this.oauth = builder.oauth.build();
		if (this.oauth.getBrowserAuthorizationEndpoint().isEmpty())
			throw new IllegalStateException("An OIDC provider requires a browser authorization endpoint.");
		this.advertisedIssuer = this.oauth.getIssuer(); this.jwksUri = requireNonNull(builder.jwksUri);
		this.userInfoEndpoint = builder.userInfoEndpoint; this.endSessionEndpoint = builder.endSessionEndpoint; this.subjectTypes = builder.subjectTypes;
		this.algorithms = builder.algorithms; this.responseTypes = builder.responseTypes;
		this.userInfoAlgorithms = builder.userInfoAlgorithms == null ? null : Set.copyOf(builder.userInfoAlgorithms);
	}
	private OidcProviderMetadata(@NonNull AuthorizationServerMetadata oauth, @NonNull URI jwksUri, @Nullable URI userInfo, @Nullable URI endSession,
			@NonNull Set<@NonNull String> subjects, @NonNull Set<@NonNull String> algorithms, @NonNull Set<@NonNull String> responses, @Nullable Set<@NonNull String> userInfoAlgorithms, @NonNull String advertisedIssuer,
			boolean backChannelLogoutSupported, boolean backChannelLogoutSessionSupported, @Nullable Set<@NonNull String> promptValuesSupported) {
		this.promptValuesSupported = promptValuesSupported;
		this.backChannelLogoutSupported = backChannelLogoutSupported;
		this.backChannelLogoutSessionSupported = backChannelLogoutSessionSupported;
		this.advertisedIssuer = advertisedIssuer; this.oauth = oauth; this.jwksUri = jwksUri; this.userInfoEndpoint = userInfo; this.endSessionEndpoint = endSession;
		this.userInfoAlgorithms = userInfoAlgorithms == null ? null : Set.copyOf(userInfoAlgorithms);
		this.subjectTypes = Set.copyOf(subjects); this.algorithms = Set.copyOf(algorithms); this.responseTypes = Set.copyOf(responses);
	}
	/**
	 * Parses a strict, bounded discovery document and compares the issuer exactly. Required OIDC fields must be
	 * present; explicit configuration defaults are never applied to a remote document. Unknown members and future
	 * algorithm names do not enlarge a client's allowlist. The ID-token algorithm list must be present and not empty.
	 * Discovery section 3 also requires providers to include RS256 in it, which some do not; such a document is
	 * accepted, and the client's configured algorithms decide. Repeated algorithm names are ignored, and an empty
	 * UserInfo algorithm list counts as absent. The client separately checks every requestable URI.
	 * @param expectedIssuer exact configured issuer
	 * @param json metadata JSON text
	 * @return checked provider metadata, not authenticated identity
	 * @since 1.0.0
	 */
	public static @NonNull OidcProviderMetadataParseResult fromJsonResult(@NonNull String expectedIssuer, @NonNull String json) {
		return fromJsonResult(expectedIssuer, json, OidcIssuerPolicy.exactInstance());
	}
	/**
	 * Parses bounded metadata using the configured issuer policy and reports document rejection as a value.
	 * @param expectedIssuer configured trust issuer
	 * @param json metadata JSON text
	 * @param issuerPolicy selected issuer policy
	 * @return the metadata parsing outcome
	 * @throws NullPointerException if an argument is null
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public static @NonNull OidcProviderMetadataParseResult fromJsonResult(@NonNull String expectedIssuer,
			@NonNull String json, @NonNull OidcIssuerPolicy issuerPolicy) {
		requireNonNull(expectedIssuer); requireNonNull(json); requireNonNull(issuerPolicy);
		issuerPolicy.checkConfiguredIssuer(expectedIssuer);
		try { return OidcProviderMetadataParseResult.succeeded(parse(expectedIssuer, json, issuerPolicy)); }
		catch (OAuthException rejected) {
			if (rejected.getReason() != OAuthException.Reason.DOCUMENT_MALFORMED
					&& rejected.getReason() != OAuthException.Reason.ISSUER_MISMATCH) throw rejected;
			return OidcProviderMetadataParseResult.rejected(rejected.getReason());
		}
	}

	private static @NonNull AuthorizationServerMetadata oauthMetadata(@NonNull String expectedIssuer, @NonNull String json) {
		AuthorizationServerMetadataParseResult result = AuthorizationServerMetadata.fromJsonResult(expectedIssuer, json);
		if (result instanceof AuthorizationServerMetadataParseResult.Succeeded success) return success.getMetadata();
		throw OidcTransactionAccess.get().endpointFailure(((AuthorizationServerMetadataParseResult.Rejected) result).getReason());
	}

	/**
	 * Parses bounded metadata using exact issuer validation or the selected fixed Entra template.
	 * getIssuer retains configured trust; getAdvertisedIssuer retains the received issuer string.
	 * @param expectedIssuer configured trust issuer
	 * @param json metadata JSON
	 * @param issuerPolicy selected fixed issuer policy; no predicate runs during parsing
	 * @return checked metadata, not identity
	 * @throws NullPointerException if an argument is null
	 * @since 1.0.0
	 */
	@CheckReturnValue
	private static @NonNull OidcProviderMetadata parse(@NonNull String expectedIssuer, @NonNull String json, @NonNull OidcIssuerPolicy issuerPolicy) {
		requireNonNull(expectedIssuer); requireNonNull(json); requireNonNull(issuerPolicy);
		issuerPolicy.checkConfiguredIssuer(expectedIssuer);
		@Nullable AuthorizationServerMetadata exact = issuerPolicy.isMicrosoftEntra() ? null : oauthMetadata(expectedIssuer, json);
		byte @Nullable [] bytes = null;
		try {
			bytes = StrictUtf8.encode(json);
			JsonValue parsed = JsonCodec.parse(bytes, JsonLimits.protocolDocument(Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue()));
			if (!(parsed instanceof JsonObject object)) throw new IllegalArgumentException();
			Map<String, JsonValue> members = object.getMembers();
			String advertisedIssuer = requiredString(members, "issuer");
			AuthorizationServerMetadata oauth;
			if (issuerPolicy.isMicrosoftEntra()) {
				if (!OidcIssuerPolicy.TEMPLATE.equals(advertisedIssuer)) throw new IllegalArgumentException();
				JsonObject.Builder projection = JsonObject.builder();
				for (Map.Entry<String, JsonValue> member : members.entrySet())
					if (!member.getKey().equals("issuer")) projection = projection.put(member.getKey(), member.getValue());
				oauth = oauthMetadata(expectedIssuer, projection.put("issuer", expectedIssuer).build().toJson());
			} else oauth = requireNonNull(exact);
			if (oauth.getBrowserAuthorizationEndpoint().isEmpty()) throw new IllegalArgumentException();
			URI jwks = URI.create(requiredString(members, "jwks_uri"));
			URI userInfo = members.containsKey("userinfo_endpoint") ? URI.create(requiredString(members, "userinfo_endpoint")) : null;
			URI endSession = members.containsKey("end_session_endpoint") ? URI.create(requiredString(members, "end_session_endpoint")) : null;
			Set<String> subjects = stringSet(members.get("subject_types_supported"));
			Set<String> algorithms = stringSet(members.get("id_token_signing_alg_values_supported"), true);
			Set<String> responses = stringSet(members.get("response_types_supported"));
			if (subjects.isEmpty() || subjects.stream().anyMatch(type -> !Set.of("public", "pairwise").contains(type))
					|| algorithms.isEmpty() || !responses.contains("code"))
				throw new IllegalArgumentException();
			Set<String> userInfoAlgorithms = members.containsKey("userinfo_signing_alg_values_supported")
					? stringSet(members.get("userinfo_signing_alg_values_supported"), true) : null;
			if (userInfoAlgorithms != null && userInfoAlgorithms.isEmpty()) userInfoAlgorithms = null;
			return new OidcProviderMetadata(oauth, jwks, userInfo, endSession, subjects, algorithms, responses, userInfoAlgorithms, advertisedIssuer,
					optionalFlag(members, "backchannel_logout_supported"),
					optionalFlag(members, "backchannel_logout_session_supported"),
					discoveredPromptValues(members.get("prompt_values_supported")));
		} catch (EncodingException | JsonParseException | IllegalArgumentException invalid) {
			throw OidcTransactionAccess.get().endpointFailure(OAuthException.Reason.DOCUMENT_MALFORMED);
		} finally { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
	}
	private static boolean optionalFlag(@NonNull Map<@NonNull String, @NonNull JsonValue> members,
			@NonNull String name) {
		JsonValue value = members.get(name);
		return value instanceof JsonBoolean flag && flag.getValue();
	}
	private static @Nullable Set<@NonNull String> discoveredPromptValues(@Nullable JsonValue advertisement) {
		if (advertisement == null) return null;
		try {
			return promptValues(stringSet(advertisement));
		} catch (IllegalArgumentException malformedAdvertisement) {
			return null;
		}
	}
	private static @NonNull String requiredString(@NonNull Map<@NonNull String, @NonNull JsonValue> members, @NonNull String name) {
		if (!(members.get(name) instanceof JsonString text) || text.getValue().isEmpty()) throw new IllegalArgumentException();
		return text.getValue();
	}
	private static @NonNull Set<@NonNull String> stringSet(@Nullable JsonValue value) { return stringSet(value, false); }
	private static @NonNull Set<@NonNull String> stringSet(@Nullable JsonValue value, boolean ignoreRepeats) {
		if (!(value instanceof JsonArray array)) throw new IllegalArgumentException();
		Set<String> values = new LinkedHashSet<>();
		for (JsonValue item : array.getElements()) {
			if (!(item instanceof JsonString text) || text.getValue().isEmpty() || (!values.add(text.getValue()) && !ignoreRepeats))
				throw new IllegalArgumentException();
		}
		return Set.copyOf(values);
	}
	private static @NonNull Set<@NonNull String> promptValues(@NonNull Set<@NonNull String> values) {
		Set<String> copy = Set.copyOf(values);
		for (String value : copy) {
			if (value.isEmpty() || value.chars().anyMatch(c -> c <= 0x20 || c >= 0x7f))
				throw new IllegalArgumentException("Each advertised prompt must be one visible ASCII value.");
		}
		return copy;
	}
	/**
	 * Starts explicit provider configuration for an exact issuer.
	 * @param issuer exact issuer identifier
	 * @return the builder
	 * @since 1.0.0
	 */
	public static @NonNull Builder withIssuer(@NonNull String issuer) { return new Builder(issuer); }
	/**
	 * Returns the optional token_endpoint_auth_signing_alg_values_supported role policy without enabling unknown names.
	 * @return names when present, retaining empty versus absent
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getTokenEndpointAuthSigningAlgValuesSupported() { return this.oauth.getTokenEndpointAuthSigningAlgValuesSupported(); }
	/**
	 * Returns the optional revocation_endpoint_auth_methods_supported role policy without enabling unknown names.
	 * @return names when present, retaining empty versus absent
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getRevocationEndpointAuthMethodsSupported() { return this.oauth.getRevocationEndpointAuthMethodsSupported(); }
	/**
	 * Returns the optional revocation_endpoint_auth_signing_alg_values_supported role policy without enabling unknown names.
	 * @return names when present, retaining empty versus absent
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getRevocationEndpointAuthSigningAlgValuesSupported() { return this.oauth.getRevocationEndpointAuthSigningAlgValuesSupported(); }
	/**
	 * Returns the optional introspection_endpoint_auth_signing_alg_values_supported role policy without enabling unknown names.
	 * @return names when present, retaining empty versus absent
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getIntrospectionEndpointAuthSigningAlgValuesSupported() { return this.oauth.getIntrospectionEndpointAuthSigningAlgValuesSupported(); }
	/**
	 * Returns the optional introspection_endpoint_auth_methods_supported role policy without enabling unknown names.
	 * @return names when present, retaining empty versus absent
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getIntrospectionEndpointAuthMethodsSupported() { return this.oauth.getIntrospectionEndpointAuthMethodsSupported(); }
	/** Returns the provider's RFC 8628 device authorization endpoint.
	 * @return endpoint when advertised
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getDeviceAuthorizationEndpoint() { return this.oauth.getDeviceAuthorizationEndpoint(); }

	/**
	 * Returns the RFC 9126 endpoint that accepts pushed authorization requests.
	 * @return the advertised endpoint, if present
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getPushedAuthorizationRequestEndpoint() { return this.oauth.getPushedAuthorizationRequestEndpoint(); }

	/**
	 * Returns whether this server requires pushed authorization requests.
	 * @return true when the server requires PAR for browser authorization
	 * @since 1.1.0
	 */
	public @NonNull Boolean isPushedAuthorizationRequestsRequired() { return this.oauth.isPushedAuthorizationRequestsRequired(); }

	/**
	 * Returns the provider's advertised prompt values, including extension names. Provider-hosted
	 * signup requires an explicit {@code create} value.
	 * @return the immutable set when advertised, or empty when the provider omitted it or supplied an unusable advertisement
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getPromptValuesSupported() {
		return Optional.ofNullable(this.promptValuesSupported);
	}

	@NonNull AuthorizationServerMetadata oauthMetadata() { return this.oauth; }
	/**
	 * Returns the exact issuer.
	 *
	 * @return exact issuer
	 * @since 1.0.0
	 */
	public @NonNull String getIssuer() { return this.oauth.getIssuer(); }
	/**
	 * Returns the exact issuer string advertised by parsed metadata, or the configured issuer for explicit metadata.
	 * @return advertised issuer, possibly the selected Entra template
	 * @since 1.0.0
	 */
	public @NonNull String getAdvertisedIssuer() { return this.advertisedIssuer; }
	/**
	 * Returns the authorization endpoint.
	 *
	 * @return authorization endpoint
	 * @since 1.0.0
	 */
	public @NonNull URI getAuthorizationEndpoint() { return this.oauth.getAuthorizationEndpoint(); }
	/**
	 * Returns the token endpoint.
	 *
	 * @return token endpoint
	 * @since 1.0.0
	 */
	public @NonNull URI getTokenEndpoint() { return this.oauth.getTokenEndpoint(); }
	/**
	 * Returns the signing-key URI.
	 *
	 * @return signing-key URI
	 * @since 1.0.0
	 */
	public @NonNull URI getJwksUri() { return this.jwksUri; }
	/**
	 * Returns the optional UserInfo endpoint.
	 *
	 * @return optional UserInfo endpoint
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull URI> getUserInfoEndpoint() { return Optional.ofNullable(this.userInfoEndpoint); }
	/**
	 * Returns the provider's optional RP-Initiated Logout endpoint. A client must apply its configured URI policy
	 * before handing a logout request to a browser; this metadata accessor performs no request or logout.
	 * @return the advertised or explicitly configured logout endpoint, when present
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull URI> getEndSessionEndpoint() { return Optional.ofNullable(this.endSessionEndpoint); }
	/** Returns the provider's advertised back-channel logout support. An absent or malformed flag means false.
	 * @return whether back-channel logout is advertised
	 * @since 1.1.0
	 */
	public @NonNull Boolean isBackChannelLogoutSupported() { return this.backChannelLogoutSupported; }

	/** Returns whether the provider advertises session-specific back-channel logout.
	 * An absent or malformed flag means false.
	 * @return whether session identifiers are advertised for back-channel logout
	 * @since 1.1.0
	 */
	public @NonNull Boolean isBackChannelLogoutSessionSupported() { return this.backChannelLogoutSessionSupported; }

	/**
	 * Returns the subject types.
	 *
	 * @return subject types
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getSubjectTypesSupported() { return this.subjectTypes; }
	/**
	 * Returns the advertised ID-token algorithm names.
	 *
	 * @return advertised ID-token algorithm names
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getIdTokenSigningAlgValuesSupported() { return this.algorithms; }
	/**
	 * Returns the advertised response types.
	 *
	 * @return advertised response types
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getResponseTypesSupported() { return this.responseTypes; }
	/**
	 * Returns advertised signed-UserInfo algorithm names, or empty when the provider sent no list or an empty one. The
	 * client's registered algorithm must occur in this set when the provider advertises it.
	 * @return supported algorithm names when advertised
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getUserInfoSigningAlgValuesSupported() {
		return Optional.ofNullable(this.userInfoAlgorithms);
	}
	/**
	 * Redacts provider configuration.
	 * @return a redacted description
	 * @since 1.0.0
	 */
	@Override public @NonNull String toString() { return "OidcProviderMetadata{configuration=<redacted>}"; }
	/**
	 * Mutable explicit provider configuration.
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private AuthorizationServerMetadata.Builder oauth;
		private @Nullable URI jwksUri;
		private @Nullable URI userInfoEndpoint;
		private @Nullable URI endSessionEndpoint;
		private boolean backChannelLogoutSupported;
		private boolean backChannelLogoutSessionSupported;
		private Set<String> subjectTypes = Set.of("public");
		private Set<String> algorithms = Set.of("RS256");
		private Set<String> responseTypes = Set.of("code");
		private @Nullable Set<String> userInfoAlgorithms;
		private @Nullable Set<String> promptValuesSupported;
		/**
		 * Replaces the complete token_endpoint_auth_signing_alg_values_supported role policy.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.tokenEndpointAuthSigningAlgValuesSupported(value); return this; }
		/**
		 * Replaces the complete revocation_endpoint_auth_methods_supported role policy.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.revocationEndpointAuthMethodsSupported(value); return this; }
		/**
		 * Replaces the complete revocation_endpoint_auth_signing_alg_values_supported role policy.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.revocationEndpointAuthSigningAlgValuesSupported(value); return this; }
		/**
		 * Replaces the complete introspection_endpoint_auth_signing_alg_values_supported role policy.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder introspectionEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.introspectionEndpointAuthSigningAlgValuesSupported(value); return this; }
		/**
		 * Replaces the complete introspection_endpoint_auth_methods_supported role policy.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder introspectionEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.introspectionEndpointAuthMethodsSupported(value); return this; }
		/** Sets the advertised DPoP algorithms.
		 * @param value algorithm names, or null for omission
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder dpopSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			this.oauth = this.oauth.dpopSigningAlgValuesSupported(value);
			return this;
		}

		private Builder(@NonNull String issuer) { this.oauth = AuthorizationServerMetadata.withIssuer(issuer); }
		/**
		 * Replaces the provider's complete {@code prompt_values_supported} capability.
		 * @param value advertised prompt names, or null to restore absence
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder promptValuesSupported(@Nullable Set<@NonNull String> value) {
			this.promptValuesSupported = value == null ? null : promptValues(value);
			return this;
		}

		/**
		 * Sets the RFC 9126 endpoint that accepts pushed authorization requests.
		 * @param value endpoint URI, or null to omit
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder pushedAuthorizationRequestEndpoint(@Nullable URI value) {
			this.oauth = this.oauth.pushedAuthorizationRequestEndpoint(value);
			return this;
		}

		/**
		 * Sets the server's RFC 9126 requirement for pushed authorization requests.
		 * @param value true if required, or null to restore the false default
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder requirePushedAuthorizationRequests(@Nullable Boolean value) {
			this.oauth = this.oauth.requirePushedAuthorizationRequests(value);
			return this;
		}

		/**
		 * Sets the authorizationEndpoint.
		 *
		 * @param value endpoint, or null to restore the unset default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authorizationEndpoint(@Nullable URI value) { this.oauth = this.oauth.authorizationEndpoint(value); return this; }
		/** Sets the provider's RFC 8628 device authorization endpoint.
		 * @param value endpoint, or null to omit
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder deviceAuthorizationEndpoint(@Nullable URI value) {
			this.oauth = this.oauth.deviceAuthorizationEndpoint(value);
			return this;
		}
		/**
		 * Sets the tokenEndpoint.
		 *
		 * @param value endpoint, or null to restore the unset default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpoint(@Nullable URI value) { this.oauth = this.oauth.tokenEndpoint(value); return this; }
		/**
		 * Sets the revocationEndpoint.
		 *
		 * @param value endpoint, or null to restore the unset default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpoint(@Nullable URI value) { this.oauth = this.oauth.revocationEndpoint(value); return this; }
		/**
		 * Sets the jwksUri.
		 *
		 * @param value endpoint, or null to restore the unset default, or null to clear
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder jwksUri(@Nullable URI value) { this.jwksUri = value; return this; }
		/**
		 * Sets the userInfoEndpoint.
		 *
		 * @param value endpoint, or null to restore the unset default, or null to clear
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder userInfoEndpoint(@Nullable URI value) { this.userInfoEndpoint = value; return this; }
		/**
		 * Sets the optional RP-Initiated Logout endpoint without making a request. Null restores absence.
		 * @param value the explicit provider endpoint, or null to clear it
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder endSessionEndpoint(@Nullable URI value) { this.endSessionEndpoint = value; return this; }
		/** Sets the provider's advertised back-channel logout support.
		 * @param value the advertised flag, or null to restore false
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder backChannelLogoutSupported(@Nullable Boolean value) {
			this.backChannelLogoutSupported = Boolean.TRUE.equals(value);
			return this;
		}

		/** Sets whether the provider advertises session identifiers for back-channel logout.
		 * @param value the advertised flag, or null to restore false
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder backChannelLogoutSessionSupported(@Nullable Boolean value) {
			this.backChannelLogoutSessionSupported = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Replaces the complete subjectTypesSupported set. Null restores the explicit configuration default.
		 *
		 * @param value values, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder subjectTypesSupported(@Nullable Set<@NonNull String> value) { this.subjectTypes = value == null ? Set.of("public") : Set.copyOf(value); return this; }
		/**
		 * Replaces the complete idTokenSigningAlgValuesSupported set. Null restores the explicit configuration default.
		 *
		 * @param value values, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder idTokenSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) { this.algorithms = value == null ? Set.of("RS256") : Set.copyOf(value); return this; }
		/**
		 * Replaces the complete responseTypesSupported set. Null restores the explicit configuration default.
		 *
		 * @param value values, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder responseTypesSupported(@Nullable Set<@NonNull String> value) { this.responseTypes = value == null ? Set.of("code") : Set.copyOf(value); return this; }
		/**
		 * Replaces the complete advertised codeChallengeMethodsSupported set.
		 *
		 * @param value values, or null for absent
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder codeChallengeMethodsSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.codeChallengeMethodsSupported(value); return this; }
		/**
		 * Replaces the complete advertised tokenEndpointAuthMethodsSupported set.
		 *
		 * @param value values, or null for absent
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) { this.oauth = this.oauth.tokenEndpointAuthMethodsSupported(value); return this; }
		/**
		 * Replaces advertised signed-UserInfo algorithms. Null denotes absent advertisement.
		 * @param value complete supported set, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder userInfoSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			if (value != null && (value.isEmpty() || value.contains("")))
				throw new IllegalArgumentException("UserInfo algorithm capabilities must not be empty.");
			this.userInfoAlgorithms = value == null ? null : Set.copyOf(value); return this;
		}
		/**
		 * Sets RFC 9207 callback issuer support.
		 *
		 * @param value whether advertised, or null to restore false
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authorizationResponseIssuerSupported(@Nullable Boolean value) { this.oauth = this.oauth.authorizationResponseIssuerSupported(Boolean.TRUE.equals(value)); return this; }
		/**
		 * Builds explicit provider metadata without I/O.
		 *
		 * @return the metadata
		 * @since 1.0.0
		 */
		public @NonNull OidcProviderMetadata build() {
			if (this.jwksUri == null)
				throw new IllegalStateException("An OIDC provider requires a JWKS URI.");
			if (this.subjectTypes.isEmpty() || this.algorithms.isEmpty()
					|| this.responseTypes.isEmpty() || this.algorithms.contains("") || this.responseTypes.contains("")
					|| this.subjectTypes.stream().anyMatch(type -> !Set.of("public", "pairwise").contains(type)))
				throw new IllegalArgumentException("The OIDC provider metadata is incomplete or invalid.");
			return new OidcProviderMetadata(this);
		}
	}
}
