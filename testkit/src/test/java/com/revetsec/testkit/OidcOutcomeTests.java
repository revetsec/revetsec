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

package com.revetsec.testkit;

import com.revetsec.BrowserBinding;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.JwtClaims;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.JwtValidationResult;
import com.revetsec.jose.JwtValidator;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.AuthorizationRequestOptions;
import com.revetsec.oauth.AuthorizationStartResult;
import com.revetsec.oauth.ClientAssertionKeyProvider;
import com.revetsec.oauth.ClientAssertionSigningKey;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcIssuerPolicy;
import com.revetsec.oidc.OidcLogoutRequest;
import com.revetsec.oidc.OidcRefresh;
import com.revetsec.oidc.OidcRefreshResult;
import com.revetsec.oidc.OidcUserInfoResult;
import com.revetsec.oidc.OidcValidationException;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static com.revetsec.testkit.TestApplication.CLIENT_ID;
import static com.revetsec.testkit.TestApplication.ISSUER;
import static com.revetsec.testkit.TestApplication.START;
import static com.revetsec.testkit.TestApplication.user;

/**
 * Signs in, refreshes and signs out through a real {@link OidcClient}, and reaches each outcome that the
 * documentation tells an application how to test.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class OidcOutcomeTests {
	private static final String TENANT = "11111111-2222-3333-4444-555555555555";
	private static final String OTHER_TENANT = "99999999-2222-3333-4444-555555555555";

	private final TestApplication app = new TestApplication();
	private final FakeOidcProvider provider = this.app.provider();
	private final OidcClient client = this.app.clientBuilder(this.provider).build();

	@Test
	void anApprovedUserIsSignedInWithTheGivenClaims() {
		OidcAuthentication authentication = succeeded(this.app.login(this.provider, this.client, JwtClaimsSet.builder()
				.subject("alice").claim("email", "alice@example.com").claim("sid", "session-1").build()));

		Assertions.assertEquals(ISSUER, authentication.getIssuer());
		Assertions.assertEquals("alice", authentication.getSubject());
		Assertions.assertEquals(START, authentication.getAuthenticationTime().orElseThrow());
		Assertions.assertEquals(JsonString.fromValue("alice@example.com"),
				authentication.getIdToken().getClaims().getClaim("email").orElseThrow());
		Assertions.assertEquals(Set.of("openid", "profile"), authentication.getTokens().getGrantedScopes().orElseThrow());
		Assertions.assertEquals(START.plusSeconds(300), authentication.getTokens().getExpiresAt().orElseThrow());
	}

	@Test
	void aFormPostCallbackIsSignedIn() {
		BrowserBinding browser = BrowserBinding.fresh();
		URI login = this.app.login(this.client, browser, OidcAuthenticationOptions.builder()
				.responseMode(AuthorizationRequestOptions.ResponseMode.FORM_POST).build());
		FakeOidcCallback callback = this.provider.approve(login, user("alice"));

		Assertions.assertEquals(TestApplication.CALLBACK, callback.getUri());
		Assertions.assertTrue(callback.getFormBody().isPresent());
		Assertions.assertEquals("alice", succeeded(this.app.callback(this.client, browser, callback)).getSubject());
	}

	@Test
	void aPushedRequestIsSignedInOnce() {
		OidcClient pushing = this.app.clientBuilder(this.provider).requirePushedAuthorizationRequests(true).build();
		BrowserBinding browser = BrowserBinding.fresh();
		URI login = this.app.login(pushing, browser);

		Assertions.assertFalse(login.getRawQuery().contains("redirect_uri"));
		FakeOidcCallback callback = this.provider.approve(login, user("alice"));
		Assertions.assertEquals("alice", succeeded(this.app.callback(pushing, browser, callback)).getSubject());
		Assertions.assertEquals("The request_uri parameter is unknown or already used.", Assertions.assertThrows(
				IllegalArgumentException.class, () -> this.provider.approve(login, user("alice"))).getMessage());
	}

	@Test
	void everyWayOfNamingTheClientIsAccepted() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2_048);
		KeyPair keys = generator.generateKeyPair();
		ClientAuthentication assertion = ClientAuthentication.fromPrivateKeyJwt(ClientAssertionKeyProvider.fromKey(
				ClientAssertionSigningKey.withSigner(JwsSigner.fromRsaKeyPair(keys.getPrivate(), keys.getPublic(),
						JwsAlgorithm.RS256)).keyId("client-key").build()));
		for (ClientAuthentication authentication : List.of(ClientAuthentication.noneInstance(), assertion,
				ClientAuthentication.fromClientSecretPost("any"), ClientAuthentication.fromClientSecretBasic("any")))
			Assertions.assertEquals("alice", this.provider.signIn(this.app.clientBuilder(this.provider)
					.clientId("web app:+%").clientAuthentication(authentication).build(), user("alice")).getSubject());
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> everySigningAlgorithmIsAcceptedByAClientThatAllowsIt() {
		return ProviderKeys.supportedAlgorithms().stream().map(algorithm ->
				DynamicTest.dynamicTest(algorithm.getWireValue(), () -> {
					if (algorithm.getWireValue().startsWith("ML-DSA"))
						Assumptions.assumeTrue(hasKeyGenerator(algorithm.getWireValue()),
								"this Java runtime has no " + algorithm.getWireValue());
					FakeOidcProvider signing = FakeOidcProvider.withIssuer(ISSUER).clock(this.app.clock())
							.signingAlgorithm(algorithm).build();
					OidcClient allowing = this.app.clientBuilder(signing).idTokenSigningAlgorithms(Set.of(algorithm)).build();

					allowing.warmUp();
					Assertions.assertEquals("alice", signing.signIn(allowing, user("alice")).getSubject());
				}));
	}

	private static boolean hasKeyGenerator(@NonNull String name) {
		try {
			return KeyPairGenerator.getInstance(name) != null;
		} catch (NoSuchAlgorithmException unavailable) {
			return false;
		}
	}

	// The outcomes an application handles at its login and callback routes.

	@Test
	void disconnectedMetadataMakesSignInUnavailable() {
		this.provider.disconnect(OAuthEndpoint.METADATA);

		Assertions.assertInstanceOf(AuthorizationStartResult.Unavailable.class, this.client.beginAuthenticationResult());
	}

	@Test
	void aCancelledLoginIsDeniedAndAnotherErrorIsReported() {
		BrowserBinding browser = BrowserBinding.fresh();
		Assertions.assertInstanceOf(OidcAuthenticationResult.Denied.class, this.app.callback(this.client, browser,
				this.provider.reject(this.app.login(this.client, browser), "access_denied")));

		OidcAuthenticationResult result = this.app.callback(this.client, browser,
				this.provider.reject(this.app.login(this.client, browser), "login_required"));
		Assertions.assertEquals(OAuthEndpointError.LOGIN_REQUIRED, Assertions.assertInstanceOf(
				OidcAuthenticationResult.RejectedAuthorizationError.class, result).getError());
	}

	@Test
	void aReplayedCallbackAndAnotherBrowserAreRejected() {
		BrowserBinding browser = BrowserBinding.fresh();
		FakeOidcCallback callback = this.provider.approve(this.app.login(this.client, browser), user("alice"));

		Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class,
				this.app.callback(this.client, BrowserBinding.fresh(), callback));
		succeeded(this.app.callback(this.client, browser, callback));
		Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class,
				this.app.callback(this.client, browser, callback));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> aWrongClaimRejectsTheIdToken() {
		Map<OidcValidationException.Reason, JwtClaimsSet> cases = new LinkedHashMap<>();
		cases.put(OidcValidationException.Reason.ISSUER_MISMATCH,
				JwtClaimsSet.builder().subject("alice").issuer("https://other.example.com").build());
		cases.put(OidcValidationException.Reason.AUDIENCE_MISMATCH,
				JwtClaimsSet.builder().subject("alice").audiences(List.of("other")).build());
		cases.put(OidcValidationException.Reason.EXPIRED,
				JwtClaimsSet.builder().subject("alice").expiresAt(START.minusSeconds(600)).build());
		cases.put(OidcValidationException.Reason.ISSUED_IN_FUTURE,
				JwtClaimsSet.builder().subject("alice").issuedAt(START.plusSeconds(200)).build());
		cases.put(OidcValidationException.Reason.NOT_YET_VALID,
				JwtClaimsSet.builder().subject("alice").notBefore(START.plusSeconds(200)).build());
		cases.put(OidcValidationException.Reason.NONCE_MISMATCH,
				JwtClaimsSet.builder().subject("alice").claim("nonce", "x").build());
		cases.put(OidcValidationException.Reason.NONCE_MISSING,
				JwtClaimsSet.builder().subject("alice").claimNull("nonce").build());
		cases.put(OidcValidationException.Reason.INVALID_SUBJECT, JwtClaimsSet.builder().build());
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey().name(), () ->
				Assertions.assertEquals(entry.getKey(), Assertions.assertInstanceOf(
						OidcAuthenticationResult.RejectedIdToken.class,
						this.app.login(this.provider, this.client, entry.getValue())).getReason())));
	}

	@Test
	void requirementsOfTheSignInAreMetOrMissedByClaims() {
		OidcAuthenticationOptions strict = OidcAuthenticationOptions.builder().requiredAcrValues(Set.of("gold"))
				.maxAge(Duration.ofMinutes(10)).build();
		Assertions.assertEquals("gold", this.provider.signIn(this.client, strict, JwtClaimsSet.builder().subject("alice")
				.claim("acr", "gold").build()).getAuthenticationContextClassReference().orElseThrow());

		Map<OidcValidationException.Reason, JwtClaimsSet> missed = Map.of(
				OidcValidationException.Reason.INSUFFICIENT_ACR, user("alice"),
				OidcValidationException.Reason.AUTH_TIME_MISSING, JwtClaimsSet.builder().subject("alice")
						.claim("acr", "gold").claimNull("auth_time").build(),
				OidcValidationException.Reason.AUTHENTICATION_TOO_OLD, JwtClaimsSet.builder().subject("alice")
						.claim("acr", "gold").claim("auth_time", START.minusSeconds(3_600).getEpochSecond()).build());
		missed.forEach((reason, claims) -> {
			BrowserBinding browser = BrowserBinding.fresh();
			OidcAuthenticationResult result = this.app.callback(this.client, browser,
					this.provider.approve(this.app.login(this.client, browser, strict), claims));
			Assertions.assertEquals(reason, Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class,
					result).getReason());
		});
	}

	@Test
	void aTokenEndpointCanRefuseOrFail() {
		BrowserBinding browser = BrowserBinding.fresh();
		this.provider.failRequests(OAuthEndpoint.TOKEN, 400, "invalid_grant");
		Assertions.assertEquals(OAuthEndpointError.INVALID_GRANT, Assertions.assertInstanceOf(
				OidcAuthenticationResult.RejectedEndpoint.class, this.app.login(this.provider, this.client, user("alice")))
				.getError());

		this.provider.failRequests(OAuthEndpoint.TOKEN, 503, "temporarily_unavailable");
		FakeOidcCallback unavailable = this.provider.approve(this.app.login(this.client, browser), user("alice"));
		Assertions.assertThrows(OAuthException.class, () -> this.app.callback(this.client, browser, unavailable));

		this.provider.disconnect(OAuthEndpoint.TOKEN);
		FakeOidcCallback disconnected = this.provider.approve(this.app.login(this.client, browser), user("alice"));
		Assertions.assertEquals(OAuthException.Reason.NETWORK_FAILURE, Assertions.assertThrows(OAuthException.class,
				() -> this.app.callback(this.client, browser, disconnected)).getReason());

		this.provider.restore();
		succeeded(this.app.login(this.provider, this.client, user("alice")));
	}

	// One-call sign-in.

	@Test
	void signInNamesTheResultAndReasonWhenTheClientRefuses() {
		JwtClaimsSet wrong = JwtClaimsSet.builder().subject("alice").audiences(List.of("other")).build();

		IllegalStateException refused = Assertions.assertThrows(IllegalStateException.class,
				() -> this.provider.signIn(this.client, wrong));
		Assertions.assertEquals("The application did not accept the sign-in: RejectedIdToken (AUDIENCE_MISMATCH, "
				+ "AUDIENCE_MISMATCH).", refused.getMessage());

		this.provider.failRequests(OAuthEndpoint.TOKEN, 400, "invalid_client");
		Assertions.assertEquals("The application did not accept the sign-in: RejectedEndpoint (INVALID_CLIENT, 400).",
				Assertions.assertThrows(IllegalStateException.class, () -> this.provider.signIn(this.client, user("alice")))
						.getMessage());
	}

	@Test
	void signInPassesTheClientsOwnExceptionThrough() {
		this.provider.disconnect(OAuthEndpoint.TOKEN);
		Assertions.assertEquals(OAuthException.Reason.NETWORK_FAILURE, Assertions.assertThrows(OAuthException.class,
				() -> this.provider.signIn(this.client, user("alice"))).getReason());
	}

	@Test
	void signInUsesTheOptions() {
		OidcAuthentication authentication = this.provider.signIn(this.client, OidcAuthenticationOptions.builder()
				.responseMode(AuthorizationRequestOptions.ResponseMode.FORM_POST).scopes(Set.of("openid"))
				.prompt("create").build(), user("alice"));

		Assertions.assertEquals(Set.of("openid"), authentication.getTokens().getGrantedScopes().orElseThrow());
	}

	// After sign-in.

	@Test
	void aRefreshRotatesTheTokenAndKeepsTheUser() {
		OidcAuthentication alice = this.provider.signIn(this.client, JwtClaimsSet.builder().subject("alice")
				.claim("email", "alice@example.com").expiresAt(START.plusSeconds(30)).build());
		this.app.advance(Duration.ofHours(1));
		RefreshToken first = alice.getTokens().getRefreshToken().orElseThrow();

		OidcRefresh refreshed = Assertions.assertInstanceOf(OidcRefreshResult.Succeeded.class,
				this.client.refreshResult(first, alice.getSessionReference())).getRefresh();

		Assertions.assertEquals("alice", refreshed.getIdToken().orElseThrow().getClaims().getSubject().orElseThrow());
		Assertions.assertTrue(refreshed.getIdToken().orElseThrow().getClaims().getClaim("nonce").isEmpty());
		Assertions.assertEquals(alice.getIdToken().getClaims().getClaim("auth_time"),
				refreshed.getIdToken().orElseThrow().getClaims().getClaim("auth_time"));
		Assertions.assertNotEquals(first.getValue(), refreshed.getRefreshToken().getValue());
		Assertions.assertEquals(OAuthEndpointError.INVALID_GRANT, Assertions.assertInstanceOf(
				OidcRefreshResult.RejectedEndpoint.class, this.client.refreshResult(first, alice.getSessionReference()))
				.getError());
	}

	@Test
	void aRefreshKeepsARemovedClaimRemoved() {
		OidcAuthentication alice = this.provider.signIn(this.client,
				JwtClaimsSet.builder().subject("alice").claimNull("auth_time").build());

		OidcRefresh refreshed = Assertions.assertInstanceOf(OidcRefreshResult.Succeeded.class, this.client.refreshResult(
				alice.getTokens().getRefreshToken().orElseThrow(), alice.getSessionReference())).getRefresh();

		Assertions.assertTrue(refreshed.getIdToken().orElseThrow().getClaims().getClaim("auth_time").isEmpty());
	}

	@Test
	void aRefreshForAnotherUsersSessionIsRejected() {
		OidcAuthentication alice = this.provider.signIn(this.client, user("alice"));
		OidcAuthentication bob = this.provider.signIn(this.client, user("bob"));

		Assertions.assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH, Assertions.assertInstanceOf(
				OidcRefreshResult.Rejected.class, this.client.refreshResult(alice.getTokens().getRefreshToken().orElseThrow(),
						bob.getSessionReference())).getReason());
	}

	@Test
	void userInfoReturnsTheProfileWithoutProtocolClaims() {
		OidcAuthentication alice = this.provider.signIn(this.client, JwtClaimsSet.builder().subject("alice")
				.claim("email", "alice@example.com").claim("sid", "session-1").claimNull("middle_name").build());

		Assertions.assertEquals(JsonObject.builder().put("sub", "alice").put("email", "alice@example.com").build(),
				Assertions.assertInstanceOf(OidcUserInfoResult.Succeeded.class, this.client.fetchUserInfoResult(alice))
						.getUserInfo().getClaims());

		this.provider.failRequests(OAuthEndpoint.USERINFO, 401, "invalid_token");
		Assertions.assertInstanceOf(OidcUserInfoResult.RejectedEndpoint.class, this.client.fetchUserInfoResult(alice));
	}

	@Test
	void aLogoutTokenIsVerifiedByTheClient() {
		String token = this.provider.issueLogoutToken(JwtClaimsSet.builder().subject("alice")
				.audiences(List.of(CLIENT_ID)).claim("sid", "session-1").build());
		OidcBackChannelLogoutResult.Verified verified = Assertions.assertInstanceOf(
				OidcBackChannelLogoutResult.Verified.class, logout(token));
		Assertions.assertEquals("alice", verified.getSubject().orElseThrow());
		Assertions.assertEquals("session-1", verified.getSessionId().orElseThrow());

		for (JwtClaimsSet wrong : List.of(
				JwtClaimsSet.builder().subject("alice").audiences(List.of("other")).build(),
				JwtClaimsSet.builder().subject("alice").audiences(List.of(CLIENT_ID)).claimNull("events").build(),
				JwtClaimsSet.builder().subject("alice").audiences(List.of(CLIENT_ID)).claim("nonce", "x").build(),
				JwtClaimsSet.builder().audiences(List.of(CLIENT_ID)).build()))
			Assertions.assertInstanceOf(OidcBackChannelLogoutResult.Rejected.class,
					logout(this.provider.issueLogoutToken(wrong)));
	}

	/** The type is in the header, so nothing that expects another kind of token accepts an assertion. */
	@Test
	void anIdentityAssertionVerifiesWithEveryClassicalAlgorithm() {
		JwtClaimsSet claims = JwtClaimsSet.builder().subject("employee-7").audiences(List.of("https://issuer.example.com"))
				.claim("client_id", CLIENT_ID).build();
		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.RS256, JwsAlgorithm.RS384, JwsAlgorithm.RS512, JwsAlgorithm.PS256,
				JwsAlgorithm.PS384, JwsAlgorithm.PS512, JwsAlgorithm.ES256, JwsAlgorithm.ES384, JwsAlgorithm.ED25519)) {
			FakeOidcProvider customer = FakeOidcProvider.withIssuer("https://idp.example.com").signingAlgorithm(algorithm)
					.clock(this.app.clock()).build();
			JwtValidator.Builder validator = JwtValidator.withIssuer(customer.getIssuer()).expectedAudiences(Set.of("https://issuer.example.com"))
					.clock(this.app.clock()).allowedAlgorithms(Set.of(algorithm)).jwksSource(RemoteJwksSource
							.withUri(URI.create(customer.getIssuer() + "/jwks")).httpClient(customer.getHttpClient()).build());
			String assertion = customer.issueIdentityAssertion(claims);
			JwtClaims checked = Assertions.assertInstanceOf(JwtValidationResult.Succeeded.class, validator
					.allowedTypes(Set.of("oauth-id-jag+jwt")).typeRequired(true).build().validateResult(assertion)).getJwt().getClaims();
			Assertions.assertEquals("employee-7", checked.getSubject().orElseThrow());
			Assertions.assertTrue(checked.getJwtId().isPresent());
			Assertions.assertInstanceOf(JwtValidationResult.Rejected.class,
					validator.allowedTypes(null).build().validateResult(assertion));
		}
		// A runtime without ML-DSA refuses to build such a provider, with the same exception.
		Assertions.assertThrows(IllegalStateException.class, () -> FakeOidcProvider.withIssuer("https://idp.example.com")
				.signingAlgorithm(JwsAlgorithm.ML_DSA_44).build().issueIdentityAssertion(claims));
	}

	private @NonNull OidcBackChannelLogoutResult logout(@NonNull String token) {
		return this.client.verifyBackChannelLogoutResult(List.of("application/x-www-form-urlencoded"),
				("logout_token=" + token).getBytes(StandardCharsets.US_ASCII));
	}

	@Test
	void aLogoutRequestGoesToTheAdvertisedPage() {
		OidcClient signingOut = this.app.clientBuilder(this.provider)
				.postLogoutRedirectUri(URI.create("https://app.example.com/goodbye")).build();
		OidcAuthentication alice = this.provider.signIn(signingOut, user("alice"));

		OidcLogoutRequest request = signingOut.beginLogout(alice.getSessionReference(), signingOut.logoutHintFrom(alice));
		Assertions.assertTrue(request.getRedirectUri().toString().startsWith(ISSUER + "/logout?"));
	}

	// Providers that differ from the default.

	@Test
	void theEntraPolicyChecksTheTenant() {
		String template = "https://login.microsoftonline.com/{tenantid}/v2.0";
		FakeOidcProvider entra = FakeOidcProvider.withIssuer("https://login.microsoftonline.com/common/v2.0")
				.clock(this.app.clock()).metadata(JsonObject.builder().put("issuer", template).build()).build();
		OidcClient multiTenant = this.app.clientBuilder(entra)
				.issuerPolicy(OidcIssuerPolicy.fromMicrosoftEntraMultiTenant(TENANT::equals)).build();

		Assertions.assertEquals("https://login.microsoftonline.com/" + TENANT + "/v2.0",
				entra.signIn(multiTenant, tenantUser(TENANT)).getIssuer());
		Assertions.assertEquals(OidcValidationException.Reason.TENANT_NOT_ALLOWED, Assertions.assertInstanceOf(
				OidcAuthenticationResult.RejectedIdToken.class,
				this.app.login(entra, multiTenant, tenantUser(OTHER_TENANT))).getReason());
	}

	private static @NonNull JwtClaimsSet tenantUser(@NonNull String tenant) {
		return JwtClaimsSet.builder().subject("alice").issuer("https://login.microsoftonline.com/" + tenant + "/v2.0")
				.claim("tid", tenant).build();
	}

	@Test
	void metadataMovesRemovesAndRestoresMembers() {
		FakeOidcProvider moved = FakeOidcProvider.withIssuer(ISSUER + "/").clock(this.app.clock())
				.metadata(JsonObject.builder().put("authorization_endpoint", "https://accounts.example.net/o/auth?hd=example.com")
						.put("token_endpoint", "https://api.example.net/token?p=policy")
						.put("jwks_uri", "https://keys.example.net/jwks")
						.putNull("authorization_response_iss_parameter_supported").build()).build();
		OidcClient client = this.app.clientBuilder(moved).build();
		BrowserBinding browser = BrowserBinding.fresh();
		URI login = this.app.login(client, browser);
		FakeOidcCallback callback = moved.approve(login, user("alice"));

		Assertions.assertEquals("accounts.example.net", login.getHost());
		Assertions.assertFalse(callback.getUri().getRawQuery().contains("iss="));
		Assertions.assertEquals(ISSUER + "/", succeeded(this.app.callback(client, browser, callback)).getIssuer());

		FakeOidcProvider restored = FakeOidcProvider.withIssuer(ISSUER).clock(null).signingAlgorithm(null)
				.metadata(JsonObject.builder().putNull("token_endpoint").build()).metadata(null).build();
		Assertions.assertEquals("alice", restored.signIn(this.app.clientBuilder(restored).clock(null).build(),
				user("alice")).getSubject());
	}

	@Test
	void aProviderThatAdvertisesTooLittleIsRefusedByTheClient() {
		FakeOidcProvider plain = FakeOidcProvider.withIssuer(ISSUER).clock(this.app.clock())
				.metadata(JsonObject.builder().put("code_challenge_methods_supported",
						JsonArray.fromElements(List.of(JsonString.fromValue("plain")))).build()).build();

		Assertions.assertEquals(OAuthException.Reason.PKCE_UNSUPPORTED, Assertions.assertThrows(OAuthException.class,
				() -> this.app.clientBuilder(plain).build().beginAuthentication()).getReason());
	}

	private static @NonNull OidcAuthentication succeeded(@NonNull OidcAuthenticationResult result) {
		return Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class, result).getAuthentication();
	}
}
