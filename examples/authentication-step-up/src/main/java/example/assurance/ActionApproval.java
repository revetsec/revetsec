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

package example.assurance;

import org.jspecify.annotations.Nullable;
import org.jspecify.annotations.NonNull;
import com.revetsec.BrowserBinding;
import com.revetsec.oauth.*;
import com.revetsec.oidc.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * One protected action in a single-process application sharing authority with its resource.
 * The application creates this object for an authenticated user, never for a service account.
 * All user/session facts come from that authoritative session. No HTTP call holds its lock.
 */
final class ActionApproval {
	static final String INTERACTIVE = "urn:example:interactive";
	static final Set<String> SCOPES = Set.of("openid", "read");
	private static final Duration ACTION_LIMIT = Duration.ofSeconds(60);
	private enum Phase { NEW, CHALLENGED, PROMPT, PENDING, CHECKING, APPROVED, CLOSED }

	// The record is an internal key for a session, account incarnation and immutable operation.
	record Action(@NonNull String tenant, @NonNull String subject, long generation, @NonNull String session, @NonNull String operation) {
		@Override public @NonNull String toString() { return "Action{<redacted>}"; }
	}
	private final Clock clock;
	private final Action action;
	private final String issuer, clientId;
	private final URI resource, callback;
	private final JwtAccessTokenValidator validator;
	private final OidcClient client;
	private final BrowserBinding browser;
	private final PendingAuthorizationStore pending;
	private final List<String> clientContexts;
	private final Duration clientAge;
	private Phase phase = Phase.NEW;
	private Instant deadline, began, event;
	private String context;
	private Duration age;
	private byte[] initial, approved;
	private boolean performed;

	ActionApproval(@NonNull Action action, @NonNull Clock clock, @NonNull URI resource, @NonNull URI callback, @NonNull String issuer, @NonNull String clientId,
			@NonNull JwtAccessTokenValidator validator, @NonNull OidcClient client, @NonNull BrowserBinding browser,
			@NonNull List<@NonNull String> clientContexts, @NonNull Duration clientAge, @NonNull PendingAuthorizationStore pending) {
		this.action = action;
		this.clock = clock;
		this.resource = resource;
		this.callback = callback;
		this.issuer = issuer;
		this.clientId = clientId;
		this.validator = validator;
		this.client = client;
		this.browser = browser;
		this.clientContexts = List.copyOf(clientContexts);
		this.clientAge = clientAge;
		this.pending = pending;
	}

	private static byte @NonNull [] identifier(@NonNull String value) {
		try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII)); }
		catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
	}

	private boolean valid(@NonNull AccessToken token) {
		if (!"Bearer".equalsIgnoreCase(token.getTokenType()) || token.getDpopKey().isPresent()) return false;
		var parsed = BearerToken.fromAuthorizationHeaderValuesResult(List.of(token.getAuthorizationHeaderValue()));
		if (!(parsed instanceof BearerTokenResult.Present present)) return false;
		var result = this.validator.validateResult(present.getToken());
		if (!(result instanceof AccessTokenValidationResult.Succeeded checked)) return false;
		var access = checked.getAccessToken();
		return this.issuer.equals(access.getIssuer()) && access.getSubject().filter(this.action.subject()::equals).isPresent()
				&& access.getClientId().filter(this.clientId::equals).isPresent()
				&& access.getAudiences().contains(this.resource.toString()) && access.getScopes().contains("read")
				&& access.getExpiresAt().filter(this.clock.instant()::isBefore).isPresent();
	}

	// Caller maps a present value to a 401. Outage and refusal cannot initiate an interactive redirect.
	@NonNull Optional<@NonNull String> challenge(@NonNull Action current, @NonNull AccessToken token) {
		synchronized (this) {
			if (!this.action.equals(current)) return Optional.empty();
			if (this.phase != Phase.NEW) { close(); return Optional.empty(); }
			this.phase = Phase.CHECKING;
		}
		if (!valid(token)) { close(); return Optional.empty(); }
		synchronized (this) {
			if (this.phase != Phase.CHECKING) return Optional.empty();
			this.initial = identifier(token.getValue());
			this.deadline = this.clock.instant().plusSeconds(120);
			this.phase = Phase.CHALLENGED;
			var required = StepUpRequirements.builder().acrValues(List.of(INTERACTIVE)).maxAge(ACTION_LIMIT).build();
			return Optional.of(BearerChallenge.builder().stepUpRequirements(required).build().getHeaderValue());
		}
	}

	private boolean current(@NonNull Action current, @NonNull Phase phase) {
		return this.action.equals(current) && this.phase == phase && this.clock.instant().isBefore(this.deadline);
	}

	@NonNull Optional<@NonNull URI> begin(@NonNull Action current, @NonNull URI from, int status, @NonNull List<@NonNull String> fields) {
		OidcAuthenticationOptions options;
		synchronized (this) {
			if (!current(current, Phase.CHALLENGED)) {
				if (this.action.equals(current)) close();
				return Optional.empty();
			}
			this.phase = Phase.CLOSED;
			if (!this.resource.toString().equals(from.toString()) || status != 401) return Optional.empty();
			var parsed = ResourceChallenge.fromHeaderValuesResult(fields);
			if (!(parsed instanceof ResourceChallengeParseResult.Succeeded result) || result.getChallenges().size() != 1)
				return Optional.empty();
			var challenge = result.getChallenges().get(0);
			if (challenge.getScheme() != ResourceChallenge.Scheme.BEARER || challenge.getStepUpRequirements().isEmpty()
					|| !SCOPES.containsAll(challenge.getScopes())) return Optional.empty();
			var hint = challenge.getStepUpRequirements().orElseThrow();
			var contexts = List.of(INTERACTIVE).stream()
					.filter(c -> this.clientContexts.isEmpty() || this.clientContexts.contains(c))
					.filter(c -> hint.getAcrValues().isEmpty() || hint.getAcrValues().contains(c)).toList();
			if (contexts.isEmpty()) return Optional.empty();
			this.age = Collections.min(List.of(ACTION_LIMIT, this.clientAge, hint.getMaxAge().orElse(ACTION_LIMIT)));
			this.began = this.clock.instant();
			options = OidcAuthenticationOptions.builder().prompt("login").maxAge(this.age)
					.requiredAcrValues(Set.copyOf(contexts)).acrPreferences(contexts)
					.resources(List.of(this.resource)).scopes(SCOPES).build();
			this.phase = Phase.PROMPT;
		}
		var redirect = this.client.beginAuthentication(options);
		var saved = redirect.getPendingAuthorization().saveToResult(this.pending, this.browser);
		synchronized (this) {
			if (!current(current, Phase.PROMPT) || saved != PendingAuthorizationSaveResult.SAVED) {
				close();
				return Optional.empty();
			}
			this.phase = Phase.PENDING;
			return Optional.of(redirect.getAuthorizationUri());
		}
	}

	private boolean strong() {
		return freshEvent(this.context, this.event, this.clock.instant(), this.began, this.age);
	}

	static boolean freshEvent(@Nullable String context, @Nullable Instant event, @NonNull Instant now,
			@NonNull Instant began, @NonNull Duration age) {
		return INTERACTIVE.equals(context) && event != null && !event.isAfter(now)
				&& (age.isZero() ? event.isAfter(began) : now.isBefore(event.plus(age)));
	}

	@NonNull Optional<@NonNull AccessToken> callback(@NonNull Action current, @NonNull BrowserBinding binding, @NonNull AuthorizationResponse response) {
		synchronized (this) {
			if (!current(current, Phase.PENDING)) return Optional.empty();
			this.phase = Phase.CHECKING;
		}
		var result = this.client.completeAuthenticationResult(response, PendingAuthorizationSource.fromStore(this.pending, binding), this.callback);
		if (!(result instanceof OidcAuthenticationResult.Succeeded success)) { close(); return Optional.empty(); }
		var login = success.getAuthentication();
		var token = login.getTokens().getAccessToken();
		if (!this.issuer.equals(login.getIssuer()) || !this.action.subject().equals(login.getSubject()) || !valid(token)
				|| MessageDigest.isEqual(this.initial, identifier(token.getValue()))) { close(); return Optional.empty(); }
		synchronized (this) {
			if (!current(current, Phase.CHECKING)) return Optional.empty();
			this.phase = Phase.CLOSED;
			this.event = login.getAuthenticationTime().orElse(null);
			this.context = login.getAuthenticationContextClassReference().orElse(null);
			if (!strong()) return Optional.empty();
			this.approved = identifier(token.getValue());
			this.deadline = this.clock.instant().plusSeconds(20);
			this.phase = Phase.APPROVED;
			return Optional.of(token);
		}
	}

	boolean confirm(@NonNull Action current, @NonNull AccessToken token) {
		if (!valid(token)) return false;
		synchronized (this) {
			if (!current(current, Phase.APPROVED) || !strong() || !MessageDigest.isEqual(this.approved, identifier(token.getValue()))) return false;
			this.performed = true; // In the same conditional write as consuming approval.
			close();
			return true;
		}
	}

	synchronized boolean performed() { return this.performed; }
	// Logout, permission loss, suspension or loss of current authority invalidates this object.
	synchronized void close() { this.phase = Phase.CLOSED; this.approved = null; }
}
