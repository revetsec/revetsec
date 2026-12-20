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
package com.revetsec.oauth.server;

import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.oauth.AccessTokenAcquisitionResult;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.ClientAssertionKeyProvider;
import com.revetsec.oauth.ClientAssertionSigningKey;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.ClientCredentialsTokenSource;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.SecurityToken;
import com.revetsec.oauth.SecurityTokenType;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/**
 * One issuer for users, machines and a customer's identity provider, used over HTTPS by Revetsec's own client, which signs
 * in with its key. The worst case is tested: the machine's client ID is also the ID of a user.
 */
final class OAuthGrantsTogetherTests {
	private static final @NonNull String MCP = "https://resource.example.com/mcp", SCIM = "https://scim.example/v2", PROVIDER = "https://idp.example.com/org";
	private static final @NonNull String MACHINE = "machine", APPLICATION = "application";
	private static final TestJwk.@NonNull Fixture PROVIDER_KEY = TestJwk.Fixture.SP_SIGNING_RSA_2048;
	private final @NonNull Instant now = Instant.now();
	private final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(this.now);
	private final @NonNull Map<@NonNull String, @NonNull OAuthServerClientRegistration> clients = Map.of(
			MACHINE, client(MACHINE).authorizationCodePermitted(false).clientCredentialsPermitted(true).allowedScopesByResource(Map.of(SCIM, Set.of("scim"))).build(),
			APPLICATION, client(APPLICATION).redirectUris(List.of(URI.create(OAuthKeyClientFixture.REDIRECT))).identityAssertionPermitted(true).allowedScopesByResource(Map.of(MCP, Set.of("read", "write"))).build());
	private @Nullable TestHttpsServer https;
	private @Nullable OAuthAuthorizationServer issuer;
	private int assertions;
	OAuthGrantsTogetherTests() { }

	private static OAuthServerClientRegistration.@NonNull Builder client(@NonNull String id) {
		return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()));
	}
	private @NonNull TestHttpsServer https() { return requireNonNull(this.https); }
	private @NonNull OAuthAuthorizationServer issuer() { return requireNonNull(this.issuer); }

	@BeforeEach void start() throws Exception {
		TestHttpsServer front = TestHttpsServer.start(); this.https = front; var key = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		OAuthIdentityAssertionAuthorizer customer = new OAuthIdentityAssertionAuthorizer() {
			@Override public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remainingTime) {
				return hint.getIssuer().equals(PROVIDER) ? Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("customer")
						.jwksSource(ClientAssertionFixture.keys(ClientAssertionFixture.keySet(PROVIDER_KEY, "provider-key"))).build()) : Optional.empty();
			}
			@Override public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remainingTime) {
				return OAuthAuthorizationDecision.withSubject(context.getSubject()).authorizedScopesByResource(Map.of(context.getResource(), context.getScopes())).build();
			}
		};
		OAuthAuthorizationServer server = OAuthAuthorizationServer.withIssuer(front.getBaseUri().toString()).authorizationEndpoint(front.uri("/authorize"))
				.tokenEndpoint(front.uri("/token")).jwksEndpoint(front.uri("/jwks")).revocationEndpoint(front.uri("/revoke"))
				.clientRepository((id, budget) -> Optional.ofNullable(this.clients.get(id))).store(this.store).stateSealer(OAuthIssuerEngineFixture.sealer())
				.clock(Clock.fixed(this.now, ZoneOffset.UTC)).signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",
						key.getPrivateKey(), key.getPublicKey())).generation("g1").publishedAt(this.now.minusSeconds(3600)).build()))
				.resources(Map.of(MCP, Set.of("read", "write"))).grantPolicy((context, budget) -> { throw new AssertionError("no browser"); })
				.clientCredentialsResources(Map.of(SCIM, Set.of("scim"))).clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256))
				.identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(customer).build()).build();
		assertEquals(OAuthStoreCommitStatus.COMMITTED, server.initializeFreshIssuer().getStatus()); this.issuer = server;
		for (String user : List.of(MACHINE, "employee")) server.establishNewSubject(user);
		front.script("/.well-known/oauth-authorization-server", exchange -> send(exchange, server.metadataResponse("GET")));
		front.script("/token", exchange -> {
			OAuthTokenResult result = server.tokenResult("POST", null, exchange.getRequest().getBody(), exchange.getRequest().getHeaders());
			send(exchange, result instanceof OAuthTokenResult.Succeeded issued ? issued.getResponse() : ((OAuthTokenResult.Rejected) result).getResponse());
		});
	}
	@AfterEach void stop() { https().close(); }
	private static void send(TestHttpsServer.@NonNull Exchange exchange, @NonNull OAuthServerResponse response) throws java.io.IOException {
		var copy = TestHttpsServer.Response.withStatus(response.getStatusCode()).body(response.toHttpBodyWithCredentials());
		response.getHeaders().forEach((name, values) -> { if (!name.equalsIgnoreCase("Content-Length")) values.forEach(value -> copy.header(name, value)); });
		exchange.send(copy.build());
	}
	/** Revetsec's own client. It finds everything by discovery and signs a new assertion for each request. */
	private @NonNull OAuthClient program(@NonNull String id) {
		var key = ClientAssertionFixture.KEY;
		return OAuthClient.withIssuer(https().getBaseUri().toString()).clientId(id).httpClient(TestTls.httpClient()).clientAuthentication(ClientAuthentication.fromPrivateKeyJwt(
				ClientAssertionKeyProvider.fromKey(ClientAssertionSigningKey.withSigner(JwsSigner.fromEcKeyPair(key.getPrivateKey(), key.getPublicKey(), JwsAlgorithm.ES256)).keyId("client-key").build()))).build();
	}
	private @NonNull ClientCredentialsTokenSource machineTokens(@NonNull String id) { return ClientCredentialsTokenSource.withClient(program(id)).build(); }
	private @NonNull String machineToken() {
		return assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, machineTokens(MACHINE).getAccessTokenResult()).getAccessToken().getValue();
	}
	private @NonNull SecurityToken vouchesFor(@NonNull String user, @NonNull String client, @NonNull String resource) {
		return SecurityToken.fromValue(SecurityTokenType.fromUri("urn:ietf:params:oauth:token-type:id-jag"), ClientAssertionFixture.from(PROVIDER, https().getBaseUri().toString(), this.now).type("oauth-id-jag+jwt").key(PROVIDER_KEY, TestJws.Algorithm.RS256).keyId("provider-key")
				.claim("sub", user).claim("client_id", client).claim("resource", resource).claim("scope", "read").jti("id-" + this.assertions++).signed());
	}
	private @NonNull OAuthTokenRequestResult exchange(@NonNull String client, @NonNull SecurityToken assertion) {
		return program(client).requestJwtBearerResult(assertion, TokenRequestOptions.builder().build());
	}
	private @NonNull String userToken(@NonNull String user) {
		return assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, exchange(APPLICATION, vouchesFor(user, APPLICATION, MCP))).getTokens().getAccessToken().getValue();
	}
	private static @NonNull BearerToken bearer(@NonNull String token) {
		return assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken();
	}
	private boolean serves(@NonNull String token, @NonNull String resource) { return issuer().validateAccessTokenResult(bearer(token), resource) instanceof OAuthIssuerAccessTokenResult.Succeeded; }
	private boolean servesMachine(@NonNull String token) { return issuer().validateClientAccessTokenResult(bearer(token), SCIM) instanceof OAuthIssuerClientAccessTokenResult.Succeeded; }
	private static void refused(@NonNull OAuthEndpointError error, @NonNull OAuthTokenRequestResult result) {
		assertEquals(error, assertInstanceOf(OAuthTokenRequestResult.Rejected.class, result).getError());
	}

	@Test void eachClientGetsItsOwnKindOfTokenWithItsKey() {
		String machine = machineToken(), user = userToken(MACHINE);
		assertTrue(servesMachine(machine)); assertTrue(serves(user, MCP));
		assertFalse(servesMachine(user)); assertFalse(serves(machine, MCP));
		issuer().revokeSubject(MACHINE); assertFalse(serves(user, MCP)); assertTrue(servesMachine(machine)); // The user is gone, not the machine.
	}
	@Test void neitherClientCanTakeTheOthersWay() {
		refused(OAuthEndpointError.UNAUTHORIZED_CLIENT, exchange(MACHINE, vouchesFor("employee", MACHINE, MCP)));
		assertEquals(OAuthEndpointError.UNAUTHORIZED_CLIENT, assertInstanceOf(AccessTokenAcquisitionResult.Rejected.class, machineTokens(APPLICATION).getAccessTokenResult()).getError());
		// An identity provider cannot open a resource of machines either, not even for a client that users work with.
		refused(OAuthEndpointError.INVALID_GRANT, exchange(APPLICATION, vouchesFor("employee", APPLICATION, SCIM)));
		assertTrue(serves(userToken("employee"), MCP));
	}
	@Test void revokingEverythingEndsBothKinds() {
		String machine = machineToken(), user = userToken("employee");
		issuer().revokeAllGrants(); assertFalse(servesMachine(machine)); assertFalse(serves(user, MCP));
		assertTrue(servesMachine(machineToken())); assertTrue(serves(userToken("employee"), MCP));
	}
}
