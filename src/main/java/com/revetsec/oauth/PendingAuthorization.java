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

import com.revetsec.BrowserBinding;
import com.revetsec.StateSealer;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.crypto.SealedStateType;
import com.revetsec.internal.http.Deadline;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.net.URI;
import java.time.Instant;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * One pending browser authorization, including secret state, PKCE verifier and an OIDC nonce slot. The public
 * accessors expose only descriptive fields. The complete record can be placed in a sealed cookie or saved in a
 * browser-bound store; neither path exposes a free-standing serializer. A sealed cookie can be replayed concurrently:
 * use a durable shared atomic store when client-side single use is required across callbacks, nodes or restarts.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public final class PendingAuthorization {
	private final @NonNull String kind;
	private final @NonNull String issuer;
	private final @NonNull String clientId;
	private final @NonNull URI redirectUri;
	private final @NonNull String state;
	private final @NonNull String verifier;
	private final @Nullable String nonce;
	private final @NonNull Set<@NonNull String> scopes;
	private final @NonNull List<@NonNull URI> resources;
	private final AuthorizationRequestOptions.@NonNull ResponseMode responseMode;
	private final @NonNull Instant createdAt;
	private final @NonNull Instant expiresAt;
	private final @NonNull Map<@NonNull String, @NonNull String> applicationData;
	private final boolean issuerRequired;
	private final @NonNull URI authorizationEndpoint;
	private final @NonNull URI tokenEndpoint;
	private final @Nullable Duration maxAge;
	private final @NonNull Set<@NonNull String> acrValues;
	private final @Nullable String prompt;

	PendingAuthorization(@NonNull String kind, @NonNull String issuer, @NonNull String clientId,
			@NonNull URI redirectUri, @NonNull String state, @NonNull String verifier, @Nullable String nonce,
			@NonNull Set<@NonNull String> scopes, @NonNull List<@NonNull URI> resources,
			AuthorizationRequestOptions.@NonNull ResponseMode responseMode, @NonNull Instant createdAt,
			@NonNull Instant expiresAt, @NonNull Map<@NonNull String, @NonNull String> applicationData,
			boolean issuerRequired, @NonNull URI authorizationEndpoint, @NonNull URI tokenEndpoint) {
		this(kind, issuer, clientId, redirectUri, state, verifier, nonce, scopes, resources, responseMode, createdAt,
				expiresAt, applicationData, issuerRequired, authorizationEndpoint, tokenEndpoint, null, Set.of(), null);
	}

	PendingAuthorization(@NonNull String kind, @NonNull String issuer, @NonNull String clientId,
			@NonNull URI redirectUri, @NonNull String state, @NonNull String verifier, @Nullable String nonce,
			@NonNull Set<@NonNull String> scopes, @NonNull List<@NonNull URI> resources,
			AuthorizationRequestOptions.@NonNull ResponseMode responseMode, @NonNull Instant createdAt,
			@NonNull Instant expiresAt, @NonNull Map<@NonNull String, @NonNull String> applicationData,
			boolean issuerRequired, @NonNull URI authorizationEndpoint, @NonNull URI tokenEndpoint,
			@Nullable Duration maxAge, @NonNull Set<@NonNull String> acrValues, @Nullable String prompt) {
		this(kind, issuer, clientId, redirectUri, state, verifier, nonce, scopes, resources, responseMode, createdAt,
				expiresAt, applicationData, issuerRequired, authorizationEndpoint, tokenEndpoint, maxAge, acrValues, prompt, null);
	}

	private final @Nullable String sealedKey;
	@Nullable String sealedKey() { return this.sealedKey; }

	PendingAuthorization(@NonNull String kind, @NonNull String issuer, @NonNull String clientId,
			@NonNull URI redirectUri, @NonNull String state, @NonNull String verifier, @Nullable String nonce,
			@NonNull Set<@NonNull String> scopes, @NonNull List<@NonNull URI> resources,
			AuthorizationRequestOptions.@NonNull ResponseMode responseMode, @NonNull Instant createdAt,
			@NonNull Instant expiresAt, @NonNull Map<@NonNull String, @NonNull String> applicationData,
			boolean issuerRequired, @NonNull URI authorizationEndpoint, @NonNull URI tokenEndpoint,
			@Nullable Duration maxAge, @NonNull Set<@NonNull String> acrValues, @Nullable String prompt,
			@Nullable String sealedKey) {
		this.sealedKey = sealedKey;
		this.kind = requireNonNull(kind);
		this.issuer = requireNonNull(issuer);
		this.clientId = requireNonNull(clientId);
		this.redirectUri = requireNonNull(redirectUri);
		this.state = requireNonNull(state);
		this.verifier = requireNonNull(verifier);
		this.nonce = nonce;
		this.scopes = Set.copyOf(scopes);
		this.resources = List.copyOf(resources);
		this.responseMode = requireNonNull(responseMode);
		this.createdAt = requireNonNull(createdAt);
		this.expiresAt = requireNonNull(expiresAt);
		this.applicationData = Map.copyOf(applicationData);
		this.issuerRequired = issuerRequired;
		this.authorizationEndpoint = requireNonNull(authorizationEndpoint);
		this.tokenEndpoint = requireNonNull(tokenEndpoint);
		this.maxAge = maxAge; this.acrValues = Set.copyOf(acrValues); this.prompt = prompt;
	}

	/**
	 * Returns the initiating authorization-server issuer.
	 *
	 * @return the issuer
	 * @since 1.0.0
	 */
	public @NonNull String getIssuer() { return this.issuer; }

	/**
	 * Returns the initiating client ID.
	 *
	 * @return the client ID
	 * @since 1.0.0
	 */
	public @NonNull String getClientId() { return this.clientId; }

	/**
	 * Returns the exact registered redirect URI sent at begin.
	 *
	 * @return the redirect URI
	 * @since 1.0.0
	 */
	public @NonNull URI getRedirectUri() { return this.redirectUri; }

	/**
	 * Returns the requested scope set.
	 *
	 * @return scopes
	 * @since 1.0.0
	 */
	public @NonNull Set<@NonNull String> getRequestedScopes() { return this.scopes; }

	/**
	 * Returns the creation instant.
	 *
	 * @return creation
	 * @since 1.0.0
	 */
	public @NonNull Instant getCreatedAt() { return this.createdAt; }

	/**
	 * Returns the expiry bound by the sealed form or trusted-store integrity.
	 *
	 * @return expiry
	 * @since 1.0.0
	 */
	public @NonNull Instant getExpiresAt() { return this.expiresAt; }

	/**
	 * Returns application data bound by the seal or trusted-store integrity, still subject to application redirect allowlisting.
	 *
	 * @return data
	 * @since 1.0.0
	 */
	public @NonNull Map<@NonNull String, @NonNull String> getApplicationData() { return this.applicationData; }

	/**
	 * Seals the complete record under the pending-authorization label and exact application context.
	 *
	 * @param sealer the active and verification keys
	 * @param context an application-chosen fixed context
	 * @return the sealed form for a secure browser cookie
	 * @since 1.0.0
	 */
	public @NonNull String toSealedForm(@NonNull StateSealer sealer, @NonNull String context) {
		return SealedStateAccess.get().seal(requireNonNull(sealer), SealedStateType.PENDING_AUTHORIZATION,
				PendingAuthorizationCodec.encode(this, null), requireNonNull(context), this.expiresAt);
	}

	/**
	 * Saves plaintext protocol state with an unkeyed digest of the browser binding. The trusted store must protect
	 * confidentiality and integrity; the digest is a comparison value, not cryptographic authentication. It receives the exact expiry and must
	 * consume atomically. This convenience overload supplies a five-second budget.
	 *
	 * @param store the store
	 * @param browserBinding a browser-specific secret
	 * @return the fixed storage outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull PendingAuthorizationSaveResult saveToResult(@NonNull PendingAuthorizationStore store, @NonNull BrowserBinding browserBinding) {
		return saveToResult(store, requireNonNull(browserBinding), Duration.ofSeconds(5));
	}

	@CheckReturnValue
	@NonNull PendingAuthorizationSaveResult saveToResult(@NonNull PendingAuthorizationStore store, @NonNull String browserBinding) {
		return saveToResult(store, browserBinding, Duration.ofSeconds(5));
	}

	/**
	 * Saves the complete browser-bound record within the supplied operation budget. Continue the browser
	 * authorization flow only after SAVED. A late, failed or possibly completed provider call returns
	 * INDETERMINATE; it must not be treated as an absent record or an instruction to retry.
	 * @param store the store
	 * @param browserBinding browser-specific secret
	 * @param remaining positive time left for this operation
	 * @return the fixed storage outcome
	 * @since 1.0.0
	 */
	@CheckReturnValue
	public @NonNull PendingAuthorizationSaveResult saveToResult(@NonNull PendingAuthorizationStore store, @NonNull BrowserBinding browserBinding,
			@NonNull Duration remaining) {
		return saveToResult(store, requireNonNull(browserBinding).toSecretString(), remaining);
	}

	@CheckReturnValue
	@NonNull PendingAuthorizationSaveResult saveToResult(@NonNull PendingAuthorizationStore store, @NonNull String browserBinding,
			@NonNull Duration remaining) {
		requireNonNull(store);
		requireNonNull(browserBinding);
		if (browserBinding.isEmpty()) throw new IllegalArgumentException("A browser binding must not be empty.");
		requireNonNull(remaining);
		if (remaining.isNegative() || remaining.isZero() || Thread.currentThread().isInterrupted())
			return PendingAuthorizationSaveResult.UNAVAILABLE;
		Deadline deadline = Deadline.fromNow(remaining);
		String encoded = PendingAuthorizationCodec.encode(this, PendingAuthorizationCodec.bindingDigest(browserBinding));
		if (deadline.isExpired() || Thread.currentThread().isInterrupted())
			return PendingAuthorizationSaveResult.UNAVAILABLE;
		try {
			PendingAuthorizationSaveResult result = store.save(browserBinding, this.state, encoded, this.expiresAt, deadline.remaining());
			if (result == null || deadline.isExpired() || Thread.currentThread().isInterrupted())
				return PendingAuthorizationSaveResult.INDETERMINATE;
			return result;
		} catch (VirtualMachineError fatal) {
			throw fatal;
		} catch (Throwable failure) {
			if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
			return PendingAuthorizationSaveResult.INDETERMINATE;
		}
	}

	@Nullable Duration maxAge() { return this.maxAge; }
	@NonNull Set<@NonNull String> acrValues() { return this.acrValues; }
	@Nullable String prompt() { return this.prompt; }

	@NonNull String kind() { return this.kind; }
	@NonNull String state() { return this.state; }
	@NonNull String verifier() { return this.verifier; }
	@Nullable String nonce() { return this.nonce; }
	@NonNull List<@NonNull URI> resources() { return this.resources; }
	AuthorizationRequestOptions.@NonNull ResponseMode responseMode() { return this.responseMode; }
	boolean issuerRequired() { return this.issuerRequired; }
	@NonNull URI authorizationEndpoint() { return this.authorizationEndpoint; }
	@NonNull URI tokenEndpoint() { return this.tokenEndpoint; }

	/**
	 * Redacts all pending secrets and application data.
	 *
	 * @return a redacted description
	 * @since 1.0.0
	 */
	@Override
	public @NonNull String toString() { return "PendingAuthorization{secrets=<redacted>}"; }
}
