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

package com.revetsec.webauthn;

import com.revetsec.OperationBinding;
import com.revetsec.StateSealer;
import com.revetsec.testing.ScriptedWebAuthnStore;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestSealers;
import com.revetsec.webauthn.TestAuthenticator.Response;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Development on localhost relaxes the scheme of one host and nothing else. */
final class WebAuthnLocalhostTests {
	private static final String ORIGIN = "http://localhost:8080";
	private static final byte[] HANDLE = {4, 5, 6};
	private static final OperationBinding BINDING = OperationBinding.fresh();

	private final @NonNull TestClock clock = TestClock.fromInstant(Instant.parse("2026-10-09T12:00:00Z"));
	private final @NonNull ScriptedWebAuthnStore store = new ScriptedWebAuthnStore(this.clock.instant());
	private final @NonNull WebAuthnRelyingParty rp = build(WebAuthnRelyingParty.withLocalhostForDevelopment()
			.allowedOrigins(Set.of(ORIGIN)));

	@Test void onlyTheExactHostIsAcceptedOverEitherScheme() {
		for (String origin : List.of("http://localhost", "http://localhost:8080", "http://localhost:1",
				"http://localhost:65535", "http://localhost:443", "https://localhost", "https://localhost:8443",
				"https://localhost:80"))
			assertDoesNotThrow(() -> WebAuthnRelyingParty.withLocalhostForDevelopment().allowedOrigins(Set.of(origin)), origin);
		for (String origin : List.of("http://127.0.0.1:8080", "http://[::1]:8080", "http://127.0.0.1", "http://app.localhost",
				"http://app.localhost:8080", "https://app.localhost", "http://localhost.", "http://localhost.:8080",
				"http://LOCALHOST:8080", "HTTP://localhost:8080", "http://localhost:80", "https://localhost:443",
				"http://localhost:0", "http://localhost:65536", "http://localhost:08080", "http://localhost:",
				"http://localhost/", "http://localhost:8080/app", "http://localhost?", "http://localhost#",
				"http://user@localhost:8080", "http://localhost@evil.example", "http://localhost.evil.example",
				"http://evil.example", "https://login.example.com", "ws://localhost:8080", "localhost:8080", "null", ""))
			assertThrows(IllegalArgumentException.class,
					() -> WebAuthnRelyingParty.withLocalhostForDevelopment().allowedOrigins(Set.of(origin)), origin);
	}

	@Test void aRealRelyingPartyCannotUsePlainHttpOrLocalhost() {
		assertThrows(IllegalArgumentException.class, () -> WebAuthnRelyingParty.withRelyingPartyId("localhost"));
		for (String id : List.of("LOCALHOST", "localhost.", "127.0.0.1", "[::1]", "example"))
			assertThrows(IllegalArgumentException.class, () -> WebAuthnRelyingParty.withRelyingPartyId(id), id);
		for (String origin : List.of("http://login.example.com", "http://login.example.com:8080", "http://localhost",
				"http://localhost:8080", "https://localhost", "http://app.login.example.com"))
			assertThrows(IllegalArgumentException.class,
					() -> WebAuthnRelyingParty.withRelyingPartyId("login.example.com").allowedOrigins(Set.of(origin)), origin);
		// A subdomain of localhost is an ordinary name and keeps the ordinary rules.
		assertThrows(IllegalArgumentException.class,
				() -> WebAuthnRelyingParty.withRelyingPartyId("app.localhost").allowedOrigins(Set.of("http://app.localhost:8080")));
	}

	@Test void registrationAndSignInKeepEveryOtherCheck() { registerAndSignIn(); }
	private void registerAndSignIn() {
		TestAuthenticator passkey = new TestAuthenticator("localhost", new byte[] {1});
		WebAuthnBrowserRequest enrollment = beginRegistration();
		Response unverified = passkey.registration(enrollment);
		unverified.origin = ORIGIN;
		unverified.flags &= ~TestAuthenticator.USER_VERIFIED;
		assertEquals(WebAuthnRejectionReason.USER_NOT_VERIFIED, rejected(enrollment, unverified));
		for (String origin : List.of("http://localhost:8081", "http://localhost", "https://localhost:8080",
				"http://127.0.0.1:8080", "http://app.localhost:8080")) {
			Response response = passkey.registration(enrollment);
			response.origin = origin;
			assertEquals(WebAuthnRejectionReason.ORIGIN_NOT_ALLOWED, rejected(enrollment, response), origin);
		}
		Response other = passkey.registration(enrollment);
		other.origin = ORIGIN;
		other.relyingPartyId = "login.example.com";
		assertEquals(WebAuthnRejectionReason.RELYING_PARTY_ID_MISMATCH, rejected(enrollment, other));
		Response good = passkey.registration(enrollment);
		good.origin = ORIGIN;
		assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
				this.rp.completeRegistrationResult(enrollment.getCeremonyId(), good.json(), BINDING));

		WebAuthnBrowserRequest signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
				this.rp.beginAuthenticationResult(BINDING)).getRequest();
		Response assertion = passkey.assertion(signIn, HANDLE);
		assertion.origin = ORIGIN;
		assertEquals("localhost", assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
				this.rp.completeAuthenticationResult(signIn.getCeremonyId(), assertion.json(), BINDING))
				.getAuthentication().getRelyingPartyId());
	}

	@Test void localhostRecordsAreInvisibleToARealRelyingPartyInTheSameStore() {
		registerAndSignIn();
		WebAuthnRelyingParty real = build(WebAuthnRelyingParty.withRelyingPartyId("login.example.com")
				.allowedOrigins(Set.of("https://login.example.com")));
		assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class, real.beginAuthenticationResult(BINDING));
		assertEquals(1, listed(this.rp));
		assertEquals(0, listed(real));
	}

	private static int listed(@NonNull WebAuthnRelyingParty rp) {
		return assertInstanceOf(WebAuthnCredentialListResult.Listed.class, rp.listCredentialsResult(HANDLE))
				.getCredentialIds().size();
	}

	private @NonNull WebAuthnRejectionReason rejected(@NonNull WebAuthnBrowserRequest request, @NonNull Response response) {
		return assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
				this.rp.completeRegistrationResult(request.getCeremonyId(), response.json(), BINDING)).getReason();
	}

	private @NonNull WebAuthnBrowserRequest beginRegistration() {
		return assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class, this.rp.beginRegistrationResult(
				WebAuthnRegistrationOptions.withUserHandle(HANDLE).userName("alice").userDisplayName("Alice").build(),
				BINDING)).getRequest();
	}

	private @NonNull WebAuthnRelyingParty build(WebAuthnRelyingParty.@NonNull Builder builder) {
		return builder.relyingPartyName("Example").credentialNamespace("tenant").store(this.store)
				.stateSealer(StateSealer.withActiveKey(TestSealers.fixedKey("k")).clock(this.clock).build())
				.recoveryGate(remaining -> new WebAuthnRecoveryGate.Permit() {
					@Override public @NonNull Boolean isCurrent() { return true; }
					@Override public void close() { }
				}).clockForTesting(this.clock).build();
	}
}
