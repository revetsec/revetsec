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

package example.lifecycle;

import org.jspecify.annotations.NonNull;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.oauth.*;
import com.revetsec.oauth.server.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import example.issuer.VolatileStore;
import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import static example.lifecycle.LifecycleDirectory.*;

/** Disposable keys and loopback-only transport for the harness. No network listener for the resource. */
final class LocalIssuer implements AutoCloseable {
	static final URI CALLBACK = URI.create("https://app.example/callback");
	static final URI API = BASE.resolve("records");
	final OAuthAuthorizationServer server;
	final StateSealer sealer;
	final OAuthClient browser;
	private final URI issuer;
	private final HttpServer http;
	private final java.util.concurrent.atomic.AtomicInteger submissions = new java.util.concurrent.atomic.AtomicInteger();
	int requests() { return this.submissions.get(); }
	private final Map<String, String> secrets = Map.of("sync-a", random(), "sync-b", random());
	private final DpopRequestSigner signer = DpopRequestSigner.fromDefaults();

	private static @NonNull String random() {
		byte[] value = new byte[32];
		new SecureRandom().nextBytes(value);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
	}

	LocalIssuer(@NonNull Clock clock) throws Exception {
		var generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		var pair = generator.generateKeyPair();
		var keys = OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("demo", pair.getPrivate(), pair.getPublic()))
				.generation("demo").publishedAt(Instant.now().minusSeconds(120)).build();
		byte[] key = new byte[32];
		new SecureRandom().nextBytes(key);
		this.sealer = StateSealer.withActiveKey(SealingKey.fromBase64("local", Base64.getEncoder().encodeToString(key))).build();
		var clients = new HashMap<String, OAuthServerClientRegistration>();
		var resources = Map.of(RESOURCE, Set.of("read"));
		var provisioning = Map.of(RESOURCE, Set.of(WRITE));
		clients.put("web", OAuthServerClientRegistration.withClientId("web").configurationVersion("v1")
				.redirectUris(List.of(CALLBACK)).allowedScopesByResource(resources).refreshTokenPermitted(true).requireDpop(true).build());
		this.secrets.forEach((name, secret) -> clients.put(name, OAuthServerClientRegistration.withClientId(name)
				.configurationVersion("v1").authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, value, left) ->
					name.equals(id) && MessageDigest.isEqual(secret.getBytes(StandardCharsets.US_ASCII), value)))
				.authorizationCodePermitted(false).clientCredentialsPermitted(true).allowedScopesByResource(provisioning).build()));
		this.http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
		this.issuer = URI.create("http://127.0.0.1:" + this.http.getAddress().getPort());
		try {
			this.server = OAuthAuthorizationServer.withIssuer(this.issuer.toString()).allowInsecureLoopback(true)
					.authorizationEndpoint(this.issuer.resolve("/authorize")).tokenEndpoint(this.issuer.resolve("/token"))
					.jwksEndpoint(this.issuer.resolve("/jwks")).revocationEndpoint(this.issuer.resolve("/revoke"))
					.clientRepository((id, left) -> Optional.ofNullable(clients.get(id)))
					.store(new VolatileStore(1024, 8_388_608)).stateSealer(this.sealer)
					.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys)).resources(resources)
					.clientCredentialsResources(provisioning).sharedResources(Set.of(RESOURCE))
					.dpopPolicy(OAuthIssuerDpopPolicy.withReplayCache(InMemoryDpopReplayCache.fromDefaults())
							.publicOriginsByResource(Map.of(RESOURCE, URI.create("https://api.example")))
							.proofWindow(Duration.ofMinutes(3)).build())
					.grantPolicy((ctx, left) -> OAuthAuthorizationDecision.withSubject(ctx.getSubject())
							.authorizedScopesByResource(ctx.getAuthorizedScopesByResource()).refreshTokenPermitted(ctx.isRefreshTokenPermitted()).build())
					.refreshTokensEnabled(true).accessTokenLifetime(Duration.ofSeconds(60)).build();
			if (this.server.initializeFreshIssuer().getStatus() != OAuthStoreCommitStatus.COMMITTED) throw new IllegalStateException();
			this.server.establishNewSubject("north/u-1");
			this.server.establishNewSubject("south/u-1");
			this.http.createContext("/", this::serve);
			this.http.start();
			this.browser = OAuthClient.withIssuer(this.issuer.toString()).clientId("web").clientAuthentication(ClientAuthentication.noneInstance()).allowInsecureLoopback(true)
					.clock(clock).redirectUri(CALLBACK).scopes(Set.of("read")).resources(List.of(BASE))
					.requireDpop(true).dpopKeySealer(this.sealer).build();
		} catch (Exception failure) { this.http.stop(0); throw failure; }
	}

	private void serve(@NonNull HttpExchange exchange) throws IOException {
		try (exchange) {
			var uri = exchange.getRequestURI();
			OAuthServerResponse response;
			var method = exchange.getRequestMethod();
			if (uri.getRawPath().equals("/.well-known/oauth-authorization-server")) response = this.server.metadataResponse(method);
			else if (uri.getRawPath().equals("/token")) {
				this.submissions.incrementAndGet();
				var result = this.server.tokenResult(method, uri.getRawQuery(), exchange.getRequestBody().readNBytes(65_537),
						exchange.getRequestHeaders());
				response = result instanceof OAuthTokenResult.Succeeded ok ? ok.getResponse() : ((OAuthTokenResult.Rejected) result).getResponse();
			} else { exchange.sendResponseHeaders(404, -1); return; }
			var bytes = response.toHttpBodyWithCredentials();
			response.getHeaders().forEach((name, values) -> values.forEach(value -> exchange.getResponseHeaders().add(name, value)));
			exchange.sendResponseHeaders(response.getStatusCode(), bytes.length);
			exchange.getResponseBody().write(bytes);
		}
	}

	@NonNull String machine(@NonNull String client) {
		var service = OAuthClient.withIssuer(this.issuer.toString()).allowInsecureLoopback(true)
				.clientId(client).clientAuthentication(ClientAuthentication.fromClientSecretBasic(this.secrets.get(client))).build();
		var result = service.requestClientCredentialsResult(TokenRequestOptions.builder().resources(List.of(BASE)).scopes(Set.of(WRITE)).build());
		return ((OAuthTokenRequestResult.Succeeded) result).getTokens().getAccessToken().getAuthorizationHeaderValue();
	}

	@NonNull TokenResponse grant(@NonNull String tenant) {
		var start = this.browser.beginAuthorization();
		var binding = com.revetsec.BrowserBinding.fresh();
		var pending = start.getPendingAuthorization().toSealedForm(this.sealer, binding.toSecretString());
		var begin = this.server.beginAuthorizationResult("GET", start.getAuthorizationUri().getRawQuery(), new byte[0], Map.of(), binding);
		var interaction = ((OAuthAuthorizationResult.InteractionRequired) begin).getInteraction();
		var decision = OAuthAuthorizationDecision.withSubject(tenant + "/u-1")
				.authorizedScopesByResource(interaction.getRequestedScopesByResource()).refreshTokenPermitted(true).build();
		var finish = this.server.completeAuthorizationResult(interaction.getInteractionValue(), binding, decision);
		var uri = ((OAuthAuthorizationResult.Completed) finish).getResponse().getLocationWithCredentials().orElseThrow();
		var query = ((AuthorizationResponseParseResult.Succeeded) AuthorizationResponse.fromQueryStringResult(uri.getRawQuery())).getResponse();
		var result = this.browser.completeAuthorizationResult(query, PendingAuthorizationSource.fromSealedForm(pending, this.sealer, binding.toSecretString()), CALLBACK);
		return ((AuthorizationCompletionResult.Succeeded) result).getTokens();
	}

	@NonNull OAuthIssuerCallerResult online(@NonNull AccessToken token) {
		var proof = this.signer.sign(token, "GET", API);
		return this.server.validateDpopCallerResult(RESOURCE, "GET", API.getRawPath(),
				List.of(proof.getAuthorizationHeaderValue()), List.of(proof.getDpopHeaderValue()));
	}

	@Override public void close() { this.http.stop(0); }
}
