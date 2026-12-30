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

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.Limits;
import com.revetsec.internal.http.UriChecks;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.StrictUtf8;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Known authorization-server metadata. A remote document's issuer must match the configured issuer exactly. A
 * manual instance is application configuration, not proof from a remote server. The {@link OAuthClient} builder
 * checks every known requestable endpoint against its outbound URI policy before use.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class AuthorizationServerMetadata {
	private final @Nullable Set<@NonNull String> dpopAlgorithms;
	private final boolean dpopMalformed;

	void requireDpopSupport() {
		if (this.dpopMalformed) throw OAuthValidationException.fromReason(OAuthException.Reason.METADATA_INVALID);
		if (this.dpopAlgorithms != null && !this.dpopAlgorithms.contains("ES256"))
			throw OAuthValidationException.fromReason(OAuthException.Reason.DPOP_UNSUPPORTED);
	}

	/** Returns advertised proof algorithms, preserving an explicitly empty set.
	 * @return advertised proof algorithms, preserving an explicitly empty set
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Optional<@NonNull Set<@NonNull String>> getDpopSigningAlgValuesSupported() { return Optional.ofNullable(this.dpopAlgorithms); }

	private final @NonNull String issuer;
	private final @Nullable URI authorizationEndpoint;
	private final @Nullable URI deviceAuthorizationEndpoint;
	private final @Nullable URI pushedAuthorizationRequestEndpoint;
	private final boolean pushedAuthorizationRequestsRequired;
	private final @NonNull URI tokenEndpoint;
	private final @Nullable URI jwksUri;
	private final @Nullable URI introspectionEndpoint;
	private final @Nullable URI revocationEndpoint;
	private final @Nullable Set<@NonNull String> codeChallengeMethodsSupported;
	private final @Nullable Set<@NonNull String> tokenEndpointAuthMethodsSupported;
	private final @Nullable Set<@NonNull String> introspectionEndpointAuthMethodsSupported;
	private final @Nullable Set<@NonNull String> tokenEndpointAuthSigningAlgValuesSupported;
	private final @Nullable Set<@NonNull String> revocationEndpointAuthMethodsSupported;
	private final @Nullable Set<@NonNull String> revocationEndpointAuthSigningAlgValuesSupported;
	private final @Nullable Set<@NonNull String> introspectionEndpointAuthSigningAlgValuesSupported;
	private final boolean authorizationResponseIssuerSupported;
	private final boolean remotelyDiscovered;

	private AuthorizationServerMetadata(@NonNull Builder builder, boolean remotelyDiscovered) {
		this.issuer = builder.issuer;
		this.authorizationEndpoint = builder.authorizationEndpoint;
		this.deviceAuthorizationEndpoint = builder.deviceAuthorizationEndpoint;
		if (builder.pushedAuthorizationRequestsRequired && builder.pushedAuthorizationRequestEndpoint == null)
			throw new IllegalArgumentException("Required pushed authorization requests need a PAR endpoint.");
		this.pushedAuthorizationRequestEndpoint = builder.pushedAuthorizationRequestEndpoint;
		this.pushedAuthorizationRequestsRequired = builder.pushedAuthorizationRequestsRequired;
		this.tokenEndpoint = requireNonNull(builder.tokenEndpoint);
		this.jwksUri = builder.jwksUri;
		this.introspectionEndpoint = builder.introspectionEndpoint;
		this.revocationEndpoint = builder.revocationEndpoint;
		this.codeChallengeMethodsSupported = builder.codeChallengeMethodsSupported;
		this.tokenEndpointAuthMethodsSupported = builder.tokenEndpointAuthMethodsSupported;
		this.introspectionEndpointAuthMethodsSupported = builder.introspectionEndpointAuthMethodsSupported;
		this.dpopAlgorithms = builder.dpopAlgorithms;
		this.dpopMalformed = builder.dpopMalformed;
		this.tokenEndpointAuthSigningAlgValuesSupported = builder.tokenEndpointAuthSigningAlgValuesSupported;
		this.revocationEndpointAuthMethodsSupported = builder.revocationEndpointAuthMethodsSupported;
		this.revocationEndpointAuthSigningAlgValuesSupported = builder.revocationEndpointAuthSigningAlgValuesSupported;
		this.introspectionEndpointAuthSigningAlgValuesSupported = builder.introspectionEndpointAuthSigningAlgValuesSupported;
		this.authorizationResponseIssuerSupported = builder.authorizationResponseIssuerSupported;
		this.remotelyDiscovered = remotelyDiscovered;
	}

	/**
	 * Returns the RFC 9126 endpoint that accepts pushed authorization requests.
	 * @return the advertised endpoint, if present
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getPushedAuthorizationRequestEndpoint() { return Optional.ofNullable(this.pushedAuthorizationRequestEndpoint); }

	/**
	 * Returns whether this server requires pushed authorization requests.
	 * @return true when the server requires PAR for browser authorization
	 * @since 1.1.0
	 */
	public @NonNull Boolean isPushedAuthorizationRequestsRequired() { return this.pushedAuthorizationRequestsRequired; }

	/**
	 * Starts a manual metadata builder for an AS without discovery.
	 *
	 * @param issuer the deployment's exact issuer identifier
	 * @return the builder
	 * @since 1.0.0
	 */
	public static @NonNull Builder withIssuer(@NonNull String issuer) {
		return new Builder(issuer);
	}

	/**
	 * Parses bounded metadata and reports a fixed document or issuer rejection as a value.
	 * Repeated names in a signing-algorithm list are ignored; in any other list they reject the document.
	 * @param expectedIssuer configured trust issuer
	 * @param json metadata JSON text
	 * @return the metadata parsing outcome
	 * @throws NullPointerException if an argument is null
	 * @since 1.0.0
	 */
	@com.google.errorprone.annotations.CheckReturnValue
	public static @NonNull AuthorizationServerMetadataParseResult fromJsonResult(@NonNull String expectedIssuer,
			@NonNull String json) {
		requireNonNull(expectedIssuer); requireNonNull(json);
		withIssuer(expectedIssuer);
		try { return AuthorizationServerMetadataParseResult.succeeded(parse(expectedIssuer, json)); }
		catch (OAuthException rejected) {
			if (rejected.getReason() != OAuthException.Reason.DOCUMENT_MALFORMED
					&& rejected.getReason() != OAuthException.Reason.ISSUER_MISMATCH) throw rejected;
			return AuthorizationServerMetadataParseResult.rejected(rejected.getReason());
		}
	}

	/**
	 * Parses a strict, bounded metadata JSON document and compares its issuer exactly.
	 *
	 * @param expectedIssuer the configured issuer
	 * @param json the JSON text
	 * @return the metadata
	 * @since 1.0.0
	 */
	private static @NonNull AuthorizationServerMetadata parse(@NonNull String expectedIssuer,
			@NonNull String json) {
		requireNonNull(expectedIssuer);
		requireNonNull(json);
		try {
			byte[] bytes = StrictUtf8.encode(json);
			JsonValue parsed = JsonCodec.parse(bytes,
					JsonLimits.protocolDocument(Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue()));
			if (!(parsed instanceof JsonObject object))
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
			Map<String, JsonValue> members = object.getMembers();
			String actualIssuer = requiredString(members, "issuer");
			if (!expectedIssuer.equals(actualIssuer))
				throw OAuthValidationException.fromReason(OAuthException.Reason.ISSUER_MISMATCH);
			Builder builder = withIssuer(expectedIssuer)
					.tokenEndpoint(URI.create(requiredString(members, "token_endpoint")));
			if (members.containsKey("authorization_endpoint"))
				builder = builder.authorizationEndpoint(URI.create(requiredString(members, "authorization_endpoint")));
			if (members.containsKey("pushed_authorization_request_endpoint"))
				builder = builder.pushedAuthorizationRequestEndpoint(URI.create(requiredString(members, "pushed_authorization_request_endpoint")));
			if (members.containsKey("require_pushed_authorization_requests")) {
				if (!(members.get("require_pushed_authorization_requests") instanceof JsonBoolean flag))
					throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
				builder = builder.requirePushedAuthorizationRequests(flag.getValue());
			}
			if (members.containsKey("device_authorization_endpoint"))
				builder = builder.deviceAuthorizationEndpoint(URI.create(requiredString(members, "device_authorization_endpoint")));
			if (members.containsKey("jwks_uri")) builder = builder.jwksUri(URI.create(requiredString(members, "jwks_uri")));
			if (members.containsKey("introspection_endpoint")) builder = builder.introspectionEndpoint(URI.create(requiredString(members, "introspection_endpoint")));
			if (members.containsKey("revocation_endpoint"))
				builder = builder.revocationEndpoint(URI.create(requiredString(members, "revocation_endpoint")));
			if (members.containsKey("code_challenge_methods_supported"))
				builder = builder.codeChallengeMethodsSupported(stringSet(members.get("code_challenge_methods_supported")));
			if (members.containsKey("token_endpoint_auth_methods_supported"))
				builder = builder.tokenEndpointAuthMethodsSupported(stringSet(members.get("token_endpoint_auth_methods_supported")));
			if (members.containsKey("introspection_endpoint_auth_methods_supported")) builder = builder.introspectionEndpointAuthMethodsSupported(stringSet(members.get("introspection_endpoint_auth_methods_supported")));
			if (members.containsKey("dpop_signing_alg_values_supported")) {
				try {
					builder = builder.dpopSigningAlgValuesSupported(stringSet(members.get("dpop_signing_alg_values_supported"), true));
				} catch (OAuthResponseException | IllegalArgumentException malformed) {
					builder.dpopMalformed = true;
				}
			}
			if (members.containsKey("token_endpoint_auth_signing_alg_values_supported")) builder = builder.tokenEndpointAuthSigningAlgValuesSupported(stringSet(members.get("token_endpoint_auth_signing_alg_values_supported"), true));
			if (members.containsKey("revocation_endpoint_auth_methods_supported")) builder = builder.revocationEndpointAuthMethodsSupported(stringSet(members.get("revocation_endpoint_auth_methods_supported")));
			if (members.containsKey("revocation_endpoint_auth_signing_alg_values_supported")) builder = builder.revocationEndpointAuthSigningAlgValuesSupported(stringSet(members.get("revocation_endpoint_auth_signing_alg_values_supported"), true));
			if (members.containsKey("introspection_endpoint_auth_signing_alg_values_supported")) builder = builder.introspectionEndpointAuthSigningAlgValuesSupported(stringSet(members.get("introspection_endpoint_auth_signing_alg_values_supported"), true));
			if (members.containsKey("authorization_response_iss_parameter_supported")) {
				JsonValue value = members.get("authorization_response_iss_parameter_supported");
				if (!(value instanceof JsonBoolean booleanValue))
					throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
				builder = builder.authorizationResponseIssuerSupported(booleanValue.getValue());
			}
			return new AuthorizationServerMetadata(builder, true);
		} catch (EncodingException | JsonParseException | IllegalArgumentException exception) {
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
	}

	private static @NonNull String requiredString(@NonNull Map<@NonNull String, @NonNull JsonValue> members, @NonNull String name) {
		JsonValue value = members.get(name);
		if (!(value instanceof JsonString text) || text.getValue().isEmpty())
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		return text.getValue();
	}

	private static @NonNull Set<@NonNull String> stringSet(@NonNull JsonValue value) { return stringSet(value, false); }

	private static @NonNull Set<@NonNull String> stringSet(@NonNull JsonValue value, boolean ignoreRepeats) {
		if (!(value instanceof JsonArray array))
			throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		Set<String> strings = new LinkedHashSet<>();
		for (JsonValue element : array.getElements()) {
			if (!(element instanceof JsonString text) || text.getValue().isEmpty()
					|| (!strings.add(text.getValue()) && !ignoreRepeats))
				throw OAuthResponseException.fromReason(OAuthException.Reason.DOCUMENT_MALFORMED);
		}
		return Set.copyOf(strings);
	}

	/**
	 * Returns the exact issuer identifier.
	 *
	 * @return issuer
	 * @since 1.0.0
	 */
	public @NonNull String getIssuer() { return this.issuer; }

	/**
	 * Returns the authorization endpoint.
	 *
	 * @return endpoint
	 * @throws IllegalStateException if the server has no browser authorization endpoint
	 * @since 1.0.0
	 */
	public @NonNull URI getAuthorizationEndpoint() {
		if (this.authorizationEndpoint == null) throw new IllegalStateException("No browser authorization endpoint was configured.");
		return this.authorizationEndpoint;
	}

	/** Returns the browser endpoint when the server supports browser authorization.
	 * @return browser authorization endpoint, if present
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getBrowserAuthorizationEndpoint() {
		return Optional.ofNullable(this.authorizationEndpoint);
	}

	/** Returns the RFC 8628 device authorization endpoint.
	 * @return device authorization endpoint, if present
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getDeviceAuthorizationEndpoint() {
		return Optional.ofNullable(this.deviceAuthorizationEndpoint);
	}

	/**
	 * Returns the token endpoint.
	 *
	 * @return endpoint
	 * @since 1.0.0
	 */
	public @NonNull URI getTokenEndpoint() { return this.tokenEndpoint; }

    /** Returns the optional jwks_uri.
     * @return endpoint when configured or advertised
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getJwksUri() { return Optional.ofNullable(this.jwksUri); }
    /** Returns the optional introspection_endpoint.
     * @return endpoint when configured or advertised
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull URI> getIntrospectionEndpoint() { return Optional.ofNullable(this.introspectionEndpoint); }
	/**
	 * Returns the revocation endpoint, when one was advertised or configured.
	 *
	 * @return endpoint
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull URI> getRevocationEndpoint() {
		return Optional.ofNullable(this.revocationEndpoint);
	}

	/**
	 * Returns advertised PKCE methods, or empty when the metadata field was absent.
	 *
	 * @return methods if advertised
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getCodeChallengeMethodsSupported() {
		return Optional.ofNullable(this.codeChallengeMethodsSupported);
	}

	/**
	 * Returns advertised token endpoint client authentication methods, or empty when absent.
	 *
	 * @return methods if advertised
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getTokenEndpointAuthMethodsSupported() {
		return Optional.ofNullable(this.tokenEndpointAuthMethodsSupported);
	}

    /** Returns introspection endpoint methods separately from token endpoint methods.
     * @return advertised methods, or empty when absent
     * @since 1.0.0
     */
    public @NonNull Optional<@NonNull Set<@NonNull String>> getIntrospectionEndpointAuthMethodsSupported() { return Optional.ofNullable(this.introspectionEndpointAuthMethodsSupported); }
	/**
	 * Returns the optional token_endpoint_auth_signing_alg_values_supported role policy, retaining absent versus empty and unknown names.
	 * @return advertised or configured names when present
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getTokenEndpointAuthSigningAlgValuesSupported() { return Optional.ofNullable(this.tokenEndpointAuthSigningAlgValuesSupported); }
	/**
	 * Returns the optional revocation_endpoint_auth_methods_supported role policy, retaining absent versus empty and unknown names.
	 * @return advertised or configured names when present
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getRevocationEndpointAuthMethodsSupported() { return Optional.ofNullable(this.revocationEndpointAuthMethodsSupported); }
	/**
	 * Returns the optional revocation_endpoint_auth_signing_alg_values_supported role policy, retaining absent versus empty and unknown names.
	 * @return advertised or configured names when present
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getRevocationEndpointAuthSigningAlgValuesSupported() { return Optional.ofNullable(this.revocationEndpointAuthSigningAlgValuesSupported); }
	/**
	 * Returns the optional introspection_endpoint_auth_signing_alg_values_supported role policy, retaining absent versus empty and unknown names.
	 * @return advertised or configured names when present
	 * @since 1.0.0
	 */
	public @NonNull Optional<@NonNull Set<@NonNull String>> getIntrospectionEndpointAuthSigningAlgValuesSupported() { return Optional.ofNullable(this.introspectionEndpointAuthSigningAlgValuesSupported); }
	/**
	 * Returns whether metadata advertised RFC 9207 issuer response support.
	 *
	 * @return whether support was advertised
	 * @since 1.0.0
	 */
	public @NonNull Boolean isAuthorizationResponseIssuerSupported() {
		return this.authorizationResponseIssuerSupported;
	}

	/**
	 * Returns whether this instance came from a checked remote metadata document.
	 *
	 * @return whether discovered
	 * @since 1.0.0
	 */
	public @NonNull Boolean isRemotelyDiscovered() { return this.remotelyDiscovered; }

	/**
	 * Builds manually configured metadata.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.0.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private final @NonNull String issuer;
		private @Nullable URI authorizationEndpoint;
		private @Nullable URI deviceAuthorizationEndpoint;
		private @Nullable URI pushedAuthorizationRequestEndpoint;
		private boolean pushedAuthorizationRequestsRequired;
		private @Nullable URI tokenEndpoint;
		private @Nullable URI jwksUri;
		private @Nullable URI introspectionEndpoint;
		private @Nullable URI revocationEndpoint;
		private @Nullable Set<@NonNull String> codeChallengeMethodsSupported;
		private @Nullable Set<@NonNull String> tokenEndpointAuthMethodsSupported;
		private @Nullable Set<@NonNull String> introspectionEndpointAuthMethodsSupported;
		private boolean authorizationResponseIssuerSupported;

		private @Nullable Set<@NonNull String> tokenEndpointAuthSigningAlgValuesSupported;

		/**
		 * Replaces the complete token_endpoint_auth_signing_alg_values_supported role policy, preserving an empty set.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			this.tokenEndpointAuthSigningAlgValuesSupported = value == null ? null : AccessTokenClaims.names(value, false); return this;
		}

		private @Nullable Set<@NonNull String> revocationEndpointAuthMethodsSupported;

		/**
		 * Replaces the complete revocation_endpoint_auth_methods_supported role policy, preserving an empty set.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) {
			this.revocationEndpointAuthMethodsSupported = value == null ? null : AccessTokenClaims.names(value, false); return this;
		}

		private @Nullable Set<@NonNull String> revocationEndpointAuthSigningAlgValuesSupported;

		/**
		 * Replaces the complete revocation_endpoint_auth_signing_alg_values_supported role policy, preserving an empty set.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			this.revocationEndpointAuthSigningAlgValuesSupported = value == null ? null : AccessTokenClaims.names(value, false); return this;
		}

		private @Nullable Set<@NonNull String> introspectionEndpointAuthSigningAlgValuesSupported;

		/**
		 * Replaces the complete introspection_endpoint_auth_signing_alg_values_supported role policy, preserving an empty set.
		 * @param value names, or null to restore absence
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder introspectionEndpointAuthSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			this.introspectionEndpointAuthSigningAlgValuesSupported = value == null ? null : AccessTokenClaims.names(value, false); return this;
		}

		private @Nullable Set<@NonNull String> dpopAlgorithms;
		private boolean dpopMalformed;

		/** Sets the advertised DPoP algorithms.
		 * @param value algorithm names, or null for omission
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder dpopSigningAlgValuesSupported(@Nullable Set<@NonNull String> value) {
			this.dpopAlgorithms = value == null ? null : AccessTokenClaims.names(value, false);
			return this;
		}

		private Builder(@NonNull String issuer) {
			if (requireNonNull(issuer).isEmpty())
				throw new IllegalArgumentException("An issuer must not be empty.");
			this.issuer = issuer;
		}

		/**
		 * Sets the RFC 9126 endpoint that accepts pushed authorization requests.
		 * @param value endpoint URI, or null to omit
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder pushedAuthorizationRequestEndpoint(@Nullable URI value) {
			if (value != null && !UriChecks.isPermitted(value, OutboundUriPolicy.defaultInstance(), true))
				throw new IllegalArgumentException("Invalid pushed authorization request endpoint.");
			this.pushedAuthorizationRequestEndpoint = value;
			return this;
		}

		/**
		 * Sets the server's RFC 9126 requirement for pushed authorization requests.
		 * @param value true if required, or null to restore the false default
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder requirePushedAuthorizationRequests(@Nullable Boolean value) {
			this.pushedAuthorizationRequestsRequired = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Sets the authorization endpoint.
		 *
		 * @param value endpoint, or null to restore the unset default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authorizationEndpoint(@Nullable URI value) {
			this.authorizationEndpoint = value;
			return this;
		}

		/**
		 * Sets the token endpoint.
		 *
		 * @param value endpoint, or null to restore the unset default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpoint(@Nullable URI value) {
			this.tokenEndpoint = value;
			return this;
		}

        /** Sets optional jwks_uri.
         * @param value endpoint, or null to omit
         * @return this builder
         * @since 1.0.0
         */
        public @NonNull Builder jwksUri(@Nullable URI value) { this.jwksUri = value; return this; }
        /** Sets optional introspection_endpoint.
         * @param value endpoint, or null to omit
         * @return this builder
         * @since 1.0.0
         */
        public @NonNull Builder introspectionEndpoint(@Nullable URI value) { this.introspectionEndpoint = value; return this; }
		/** Sets the RFC 8628 device authorization endpoint. A device-only server may omit the browser endpoint.
		 * @param value endpoint, or null to omit it
		 * @return this builder
		 * @since 1.1.0
		 */
		public @NonNull Builder deviceAuthorizationEndpoint(@Nullable URI value) {
			if (value != null && (value.toString().length() > DeviceAuthorization.MAXIMUM_URI_LENGTH
					|| !UriChecks.isPermitted(value, OutboundUriPolicy.defaultInstance(), true)))
				throw new IllegalArgumentException("Invalid device authorization endpoint.");
			this.deviceAuthorizationEndpoint = value;
			return this;
		}

		/**
		 * Sets an optional revocation endpoint.
		 *
		 * @param value endpoint, or null to restore the unset default, or null to omit
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder revocationEndpoint(@Nullable URI value) {
			this.revocationEndpoint = value;
			return this;
		}

		/**
		 * Sets the complete advertised PKCE method set. Null denotes absent metadata.
		 *
		 * @param value methods, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder codeChallengeMethodsSupported(@Nullable Set<@NonNull String> value) {
			this.codeChallengeMethodsSupported = value == null ? null : Set.copyOf(value);
			return this;
		}

		/**
		 * Sets the complete advertised client authentication method set. Null denotes absent metadata.
		 *
		 * @param value methods, or null
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder tokenEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) {
			this.tokenEndpointAuthMethodsSupported = value == null ? null : Set.copyOf(value);
			return this;
		}

        /** Sets introspection endpoint client authentication methods.
         * @param value methods, or null to restore absence
         * @return this builder
         * @since 1.0.0
         */
        public @NonNull Builder introspectionEndpointAuthMethodsSupported(@Nullable Set<@NonNull String> value) { this.introspectionEndpointAuthMethodsSupported = value == null ? null : AccessTokenClaims.names(value, false); return this; }
		/**
		 * Sets whether RFC 9207 issuer response support was advertised.
		 *
		 * @param value whether advertised, or null which restores the default
		 * @return this builder
		 * @since 1.0.0
		 */
		public @NonNull Builder authorizationResponseIssuerSupported(@Nullable Boolean value) {
			this.authorizationResponseIssuerSupported = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Builds manually configured metadata. The token endpoint is required. Browser and device
		 * authorization endpoints are needed only for their respective grants.
		 *
		 * @return metadata
		 * @since 1.0.0
		 */
		public @NonNull AuthorizationServerMetadata build() {
			if (this.tokenEndpoint == null)
				throw new IllegalStateException("A token endpoint is required.");
			return new AuthorizationServerMetadata(this, false);
		}
	}
}
