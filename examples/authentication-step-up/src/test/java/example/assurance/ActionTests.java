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

import org.jspecify.annotations.NonNull;
import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.*;
import com.revetsec.oidc.*;
import com.revetsec.testkit.FakeOidcProvider;
import example.assurance.ActionApproval.Action;
import java.net.URI;
import java.time.*;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static example.assurance.ActionApproval.*;
import static org.junit.jupiter.api.Assertions.*;

final class ActionTests {
	private static final URI API = URI.create("https://api.example/records"), CALLBACK = URI.create("https://app.example/callback");
	private final Action action = new Action("north", "a", 4, "session", "read record 42");
	private final BrowserBinding browser = BrowserBinding.fresh();
	private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-01T12:00:00Z"));
	private final Clock clock = ((InstantSource) this.now::get).withZone(ZoneOffset.UTC);
	private final FakeOidcProvider provider = FakeOidcProvider.withIssuer("https://issuer.example").clock(this.clock).build();
	private final OidcClient client = OidcClient.withIssuer(this.provider.getIssuer()).clientId("web")
			.clientAuthentication(ClientAuthentication.fromClientSecretBasic("test")).redirectUri(CALLBACK).scopes(SCOPES)
			.clock(this.clock).httpClient(this.provider.getHttpClient()).build();
	private final JwtAccessTokenValidator validator = JwtAccessTokenValidator.withIssuer(this.provider.getIssuer())
			.expectedAudiences(Set.of(API.toString())).clock(this.clock).httpClient(this.provider.getHttpClient()).build();

	private @NonNull ActionApproval gate(long age) {
		return new ActionApproval(this.action, this.clock, API, CALLBACK, this.provider.getIssuer(), "web",
				this.validator, this.client, this.browser, List.of(INTERACTIVE), Duration.ofSeconds(age),
				InMemoryPendingAuthorizationStore.builder().clock(this.clock).build());
	}

	private @NonNull OidcAuthentication login() {
		return this.provider.signIn(this.client, OidcAuthenticationOptions.builder().resources(List.of(API)).build(),
				JwtClaimsSet.builder().subject("a").build());
	}

	private @NonNull AuthorizationResponse reply(@NonNull URI redirect, @NonNull String subject, long seconds) {
		var claims = JwtClaimsSet.builder().subject(subject).claim("acr", INTERACTIVE)
				.claim("auth_time", this.clock.instant().plusSeconds(seconds).getEpochSecond()).build();
		var callback = this.provider.approve(redirect, claims);
		return assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
				AuthorizationResponse.fromQueryStringResult(callback.getUri().getRawQuery())).getResponse();
	}

	private @NonNull URI start(@NonNull ActionApproval gate, @NonNull AccessToken old) {
		var fields = List.of(gate.challenge(this.action, old).orElseThrow());
		var begin = gate.begin(this.action, API, 401, fields).orElseThrow();
		return begin;
	}

	@Test void onlyExplicitConfirmationWithNewCredentialOnce() {
		var gate = gate(45);
		var old = login();
		var first = old.getTokens().getAccessToken();
		var other = login().getTokens().getAccessToken();
		var redirect = start(gate, first);
		var approved = gate.callback(this.action, this.browser, reply(redirect, "a", 0)).orElseThrow();
		var refresh = assertInstanceOf(OidcRefreshResult.Succeeded.class, this.client.refreshResult(
				old.getTokens().getRefreshToken().orElseThrow(), old.getSessionReference())).getRefresh();
		for (var token : List.of(first, other, refresh.getTokens().getAccessToken())) assertFalse(gate.confirm(this.action, token));
		assertFalse(gate.confirm(new Action("north", "a", 4, "other", "read record 42"), approved));
		assertFalse(gate.performed());
		assertTrue(gate.confirm(this.action, approved));
		assertTrue(gate.performed());
		assertFalse(gate.confirm(this.action, approved));
	}

	@Test void denialAndCancellationCannotBeReopenedByASecondCallback() {
		var old = login().getTokens().getAccessToken();
		var gate = gate(20);
		var denial = this.provider.reject(start(gate, old), "access_denied");
		var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
				AuthorizationResponse.fromQueryStringResult(denial.getUri().getRawQuery())).getResponse();
		assertTrue(gate.callback(this.action, this.browser, response).isEmpty());
		assertTrue(gate.callback(this.action, this.browser, response).isEmpty());
		assertFalse(gate.performed());
		var cancelled = gate(20);
		var valid = reply(start(cancelled, old), "a", 0);
		cancelled.close();
		assertTrue(cancelled.callback(this.action, this.browser, valid).isEmpty());
		assertFalse(cancelled.confirm(this.action, old));
	}

	@Test void ageConstraintSurvivesValidatorSkewAndExpiry() {
		var token = login().getTokens().getAccessToken();
		for (int seconds : new int[]{-30, 1}) {
			var gate = gate(10);
			assertTrue(gate.callback(this.action, this.browser, reply(start(gate, token), "a", seconds)).isEmpty());
		}
		var zero = gate(0);
		assertTrue(zero.callback(this.action, this.browser, reply(start(zero, token), "a", 0)).isEmpty());
		var gate = gate(10);
		var fresh = gate.callback(this.action, this.browser, reply(start(gate, token), "a", 0)).orElseThrow();
		this.now.updateAndGet(t -> t.plusSeconds(10));
		assertFalse(gate.confirm(this.action, fresh));
	}

	@Test void zeroAgeRequiresALaterLoginAndHasItsOwnConfirmationWindow() {
		var old = login().getTokens().getAccessToken();
		for (int wait : new int[]{19, 20}) {
			var gate = gate(0);
			var redirect = start(gate, old);
			assertTrue(redirect.getRawQuery().contains("prompt=login"));
			assertTrue(redirect.getRawQuery().contains("max_age=0"));
			this.now.updateAndGet(time -> time.plusSeconds(1));
			var fresh = gate.callback(this.action, this.browser, reply(redirect, "a", 0)).orElseThrow();
			this.now.updateAndGet(time -> time.plusSeconds(wait));
			assertEquals(wait < 20, gate.confirm(this.action, fresh));
			assertFalse(gate.confirm(this.action, fresh));
		}
	}

	@Test void disjointContextRequirementsNeverStartLogin() {
		var gate = gate(30);
		var token = login().getTokens().getAccessToken();
		var normal = gate.challenge(this.action, token).orElseThrow();
		var other = normal.replace(INTERACTIVE, "urn:example:unsupported");
		assertNotEquals(normal, other);
		assertTrue(gate.begin(this.action, API, 401, List.of(other)).isEmpty());
		assertTrue(gate.begin(this.action, API, 401, List.of(normal)).isEmpty());
		assertFalse(gate.performed());
	}

	@Test void wrongBrowserSubjectAndLogoutEndTheAttempt() {
		var old = login().getTokens().getAccessToken();
		var switched = gate(20);
		assertTrue(switched.callback(this.action, this.browser, reply(start(switched, old), "b", 0)).isEmpty());
		var wrong = gate(20);
		assertTrue(wrong.callback(this.action, BrowserBinding.fresh(), reply(start(wrong, old), "a", 0)).isEmpty());
		var closed = gate(20);
		var ok = closed.callback(this.action, this.browser, reply(start(closed, old), "a", 0)).orElseThrow();
		closed.close();
		assertFalse(closed.confirm(this.action, ok));
	}

	@Test void noRedirectOnConflictingChallengesOrPolicy() {
		var old = login().getTokens().getAccessToken();
		for (var headers : List.of(List.of("Bearer error=\"insufficient_user_authentication\", acr_values=\"unknown\""),
				List.of("Bearer", "Bearer"), List.of("DPoP"), List.of("Bearer error=\"invalid_token\""))) {
			var gate = gate(45);
			var standard = gate.challenge(this.action, old).orElseThrow();
			assertTrue(gate.begin(this.action, API, 401, headers).isEmpty());
			assertTrue(gate.begin(this.action, API, 401, List.of(standard)).isEmpty());
		}
	}

	@Test void repeatedChallengeOrPromptEndsTheOriginalAttempt() {
		var old = login().getTokens().getAccessToken();
		for (boolean repeatedChallenge : List.of(true, false)) {
			var gate = gate(45);
			var fields = List.of(gate.challenge(this.action, old).orElseThrow());
			var prompt = gate.begin(this.action, API, 401, fields).orElseThrow();
			if (repeatedChallenge) assertTrue(gate.challenge(this.action, old).isEmpty());
			else assertTrue(gate.begin(this.action, API, 401, fields).isEmpty());
			assertTrue(gate.callback(this.action, this.browser, reply(prompt, "a", 0)).isEmpty());
			assertFalse(gate.performed());
		}
	}

	@Test void missingOrDifferentEventEvidenceCannotAuthorizeTheAction() {
		var old = login().getTokens().getAccessToken();
		for (String variant : List.of("absent-acr", "other")) {
			var gate = gate(45);
			var prompt = start(gate, old);
			var claims = JwtClaimsSet.builder().subject("a");
			if (!variant.equals("absent-acr")) claims.claim("acr", variant.equals("other") ? "urn:other" : INTERACTIVE);
			claims.claim("auth_time", this.clock.instant().getEpochSecond());
			var reply = this.provider.approve(prompt, claims.build());
			var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
					AuthorizationResponse.fromQueryStringResult(reply.getUri().getRawQuery())).getResponse();
			assertTrue(gate.callback(this.action, this.browser, response).isEmpty());
			assertFalse(gate.performed());
		}
	}

	@Test void aContextAloneCannotSupplyEventTime() {
		var now = this.clock.instant();
		assertFalse(ActionApproval.freshEvent(INTERACTIVE, null, now, now, Duration.ofSeconds(10)));
		assertFalse(ActionApproval.freshEvent(null, now, now, now, Duration.ofSeconds(10)));
	}

	@Test void aKeyServiceOutageCannotStartAnAction() {
		var missing = com.revetsec.jose.RemoteJwksSource.withUri(URI.create(this.provider.getIssuer() + "/missing"))
				.httpClient(this.provider.getHttpClient()).build();
		var validator = JwtAccessTokenValidator.withIssuer(this.provider.getIssuer()).jwksSource(missing)
				.expectedAudiences(Set.of(API.toString())).clock(this.clock).build();
		var gate = new ActionApproval(this.action, this.clock, API, CALLBACK, this.provider.getIssuer(), "web",
				validator, this.client, this.browser, List.of(INTERACTIVE), Duration.ZERO,
				InMemoryPendingAuthorizationStore.builder().clock(this.clock).build());
		var token = login().getTokens().getAccessToken();
		assertThrows(com.revetsec.jose.JwksUnavailableException.class, () -> gate.challenge(this.action, token));
		assertTrue(gate.challenge(this.action, token).isEmpty());
		assertFalse(gate.performed());
	}

	@Test void pendingStoreFailureDoesNotExposeTheRedirectOrPermitAnotherAttempt() {
		var old = login().getTokens().getAccessToken();
		for (var status : List.of(PendingAuthorizationSaveResult.UNAVAILABLE, PendingAuthorizationSaveResult.INDETERMINATE)) {
			var store = new PendingAuthorizationStore() {
				@Override public @NonNull PendingAuthorizationSaveResult save(@NonNull String binding, @NonNull String state,
						@NonNull String record, @NonNull Instant expiry, @NonNull Duration remaining) { return status; }
				@Override public java.util.@NonNull Optional<@NonNull String> consume(@NonNull String binding,
						@NonNull String state, @NonNull Duration remaining) { throw new AssertionError(); }
			};
			var gate = new ActionApproval(this.action, this.clock, API, CALLBACK, this.provider.getIssuer(), "web",
					this.validator, this.client, this.browser, List.of(INTERACTIVE), Duration.ZERO, store);
			var fields = List.of(gate.challenge(this.action, old).orElseThrow());
			assertTrue(gate.begin(this.action, API, 401, fields).isEmpty());
			assertTrue(gate.begin(this.action, API, 401, fields).isEmpty());
			assertFalse(gate.performed());
		}
	}
}
