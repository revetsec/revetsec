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
import com.revetsec.internal.jose.JoseHeaderPolicy;
import com.revetsec.internal.jose.JwtProcessor;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestSealers;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static com.revetsec.oauth.WorkloadFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

final class DpopClientTests {
	private static final String REFUSAL = "{\"error\":\"use_dpop_nonce\"}";
	private static final String SUCCESS = "{\"access_token\":\"TEST-ONLY-access\",\"token_type\":\"dPoP\",\"refresh_token\":\"TEST-ONLY-new\"}";
	private static final URI CALLBACK = URI.create("https://client.example/callback");
	private static final JoseHeaderPolicy POLICY = JoseHeaderPolicy.fromSettings(8192, Set.of(JwsAlgorithm.ES256), Set.of("dpop+jwt"), true);

	private static OAuthClient.@NonNull Builder builder(@NonNull TestHttpsServer server) {
		return WorkloadFixtures.client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).requireDpop(true);
	}

	private static @NonNull String proof(@NonNull TestHttpsServer server, int index) {
		return server.getRequests("/token").get(index).getHeader("DPoP").orElseThrow();
	}

	private static @NonNull String claims(@NonNull TestHttpsServer server, int index) throws Exception {
		return new String(JwtProcessor.verifyWithEmbeddedKey(proof(server, index), POLICY).getPayload(), StandardCharsets.UTF_8);
	}

	private static TestHttpsServer.@NonNull Response response(int status, @NonNull String body, @NonNull String nonce) {
		return TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json").header("DPoP-Nonce", nonce).body(body).build();
	}

	@Test void nonceOnSuccessAndFinalFailureUpdatesTheNextRequest() throws Exception {
		try (var server = TestHttpsServer.start()) {
			AtomicInteger sends = new AtomicInteger();
			server.script("/token", exchange -> exchange.send(switch (sends.incrementAndGet()) {
				case 1 -> response(400, REFUSAL, "first");
				case 2 -> response(200, SUCCESS, "second");
				case 3 -> response(400, REFUSAL, "third");
				case 4 -> response(400, REFUSAL, "fourth");
				default -> response(200, SUCCESS, "fifth");
			}));
			var options = TokenRequestOptions.builder().resources(List.of(URI.create("https://one.example"), URI.create("https://two.example"))).build();
			var client = builder(server).build();
			var tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(options)).getTokens();
			assertEquals(2, sends.get());
			assertFalse(claims(server, 0).contains("\"nonce\""));
			assertTrue(claims(server, 1).contains("\"nonce\":\"first\""));
			assertFalse(proof(server, 0).equals(proof(server, 1)));
			assertEquals(server.getRequests("/token").get(0).getBodyAsString(), server.getRequests("/token").get(1).getBodyAsString());
			assertEquals(2, form(server, "/token").getValues("resource").size());
			var key = tokens.getAccessToken().getDpopKey().orElseThrow();
			assertEquals(key.getThumbprint(), JwtProcessor.verifyWithEmbeddedKey(proof(server, 0), POLICY).findKey().orElseThrow().thumbprintSha256());
			assertSame(key, tokens.getRefreshToken().orElseThrow().getDpopKey().orElseThrow());
			assertThrows(IllegalStateException.class, tokens.getAccessToken()::getAuthorizationHeaderValue);
			assertThrows(IllegalArgumentException.class, () -> SecurityToken.fromAccessToken(tokens.getAccessToken()));
			var rejected = assertInstanceOf(OAuthTokenRequestResult.Rejected.class, client.refreshResult(tokens.getRefreshToken().orElseThrow(), options));
			assertEquals(OAuthEndpointError.USE_DPOP_NONCE, rejected.getError());
			assertEquals(4, sends.get());
			assertTrue(claims(server, 2).contains("\"nonce\":\"second\""));
			assertTrue(claims(server, 3).contains("\"nonce\":\"third\""));
			var fresh = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(options));
			assertNotSame(key, fresh.getTokens().getAccessToken().getDpopKey().orElseThrow());
			assertTrue(claims(server, 4).contains("\"nonce\":\"fourth\""));
		}
	}

	@Test void nonceRefusalsCanCarryExtensionsOrEmptyDiagnostics() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("login")).clock(CLOCK).build();
			for (String extra : List.of("\"trace_id\":\"abc\"", "\"error_description\":\"\"", "\"error_uri\":\"\"", "\"info\":{\"id\":1}")) {
				for (boolean par : List.of(false, true)) {
					String path = par ? "/push" : "/token";
					int start = server.getHitCount(path);
					var client = builder(server).redirectUri(CALLBACK).dpopKeySealer(sealer).requirePushedAuthorizationRequests(par).build();
					server.script(path, TestHttpsServer.Script.fromSequence(List.of(
							response(400, "{\"error\":\"use_dpop_nonce\"," + extra + "}", "next"),
							par ? response(201, "{\"request_uri\":\"urn:example:pushed\",\"expires_in\":60}", "end") : response(200, SUCCESS, "end"))));
					if (par) assertNotNull(client.beginAuthorization());
					else assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(noOptions()));
					assertEquals(start + 2, server.getHitCount(path));
					var proof = server.getRequests(path).get(start + 1).getHeader("DPoP").orElseThrow();
					assertTrue(new String(JwtProcessor.verifyWithEmbeddedKey(proof, POLICY).getPayload(), StandardCharsets.UTF_8)
							.contains("\"nonce\":\"next\""));
				}
			}
		}
	}

	@Test void ambiguousRefusalsNeverResubmit() throws Exception {
		try (var server = TestHttpsServer.start()) {
			int count = 0;
			var bodies = new java.util.ArrayList<>(List.of(REFUSAL.replace("use_dpop_nonce", "invalid_dpop_proof"),
					"{\"error\":\"use_dpop_nonce\",\"request_uri\":\"urn:a\"}", "{\"error\":\"use_dpop_nonce\",\"error_description\":3}",
					"{\"error\":\"use_dpop_nonce\",\"error\":\"use_dpop_nonce\"}", "{\"error\":\"use_dpop_nonce\",\"error_uri\":false}", "x"));
			for (String name : List.of("access_token", "refresh_token", "id_token", "device_code", "token_type", "expires_in",
					"scope", "request_uri", "issued_token_type"))
				bodies.add("{\"error\":\"use_dpop_nonce\",\"" + name + "\":null}");
			for (String body : bodies) {
				server.script("/token", exchange -> exchange.send(response(400, body, "challenge")));
				assertInstanceOf(OAuthTokenRequestResult.Rejected.class, builder(server).build().requestClientCredentialsResult(noOptions()));
				assertEquals(++count, server.getHitCount("/token"), body);
			}
			for (String nonce : List.of("a b", "x".repeat(1025), "\"", "\\")) {
				server.script("/token", exchange -> exchange.send(response(400, REFUSAL, nonce)));
				assertInstanceOf(OAuthTokenRequestResult.Rejected.class, builder(server).build().requestClientCredentialsResult(noOptions()));
				assertEquals(++count, server.getHitCount("/token"));
			}
			respond(server, "/token", 200, TOKENS);
			assertEquals(OAuthException.Reason.DPOP_TOKEN_REQUIRED, assertThrows(OAuthValidationException.class,
					() -> builder(server).build().requestClientCredentialsResult(noOptions())).getReason());
		}
	}

	@Test void onlyTheNextEligiblePollUsesTheChallenge() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(response(400, "{\"error\":\"use_dpop_nonce\",\"trace_id\":\"abc\"}", "poll"),
					response(400, REFUSAL, "again"))));
			var clock = new java.util.concurrent.atomic.AtomicLong();
			var client = builder(server).build();
			var grant = new DeviceAuthorization(client, metadata(server).tokenEndpointAuthMethodsSupported(null).build(),
					Set.of("read"), "TEST-ONLY-device", "code", URI.create("https://verify.example"), null,
					java.time.Duration.ofMinutes(2), java.time.Duration.ofSeconds(5), 0L, clock::get);
			clock.set(5_000_000_000L);
			assertEquals(DeviceTokenPollResult.RetryReason.USE_DPOP_NONCE,
					assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult()).getReason());
			assertEquals(DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED,
					assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult()).getReason());
			assertEquals(1, server.getHitCount("/token"));
			clock.set(10_000_000_000L);
			assertEquals(OAuthEndpointError.USE_DPOP_NONCE,
					assertInstanceOf(DeviceTokenPollResult.Rejected.class, grant.pollResult()).getError());
			assertTrue(claims(server, 1).contains("\"nonce\":\"poll\""));
			assertEquals(2, server.getHitCount("/token"));
			assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult());
		}
	}

	@Test void publicRefreshMustExplicitlyOptInAndBoundInputsCannotDowngrade() throws Exception {
		try (var server = TestHttpsServer.start()) {
			respond(server, "/token", 200, SUCCESS);
			var client = builder(server).clientAuthentication(ClientAuthentication.noneInstance()).build();
			var token = RefreshToken.fromValue("TEST-ONLY-old");
			assertThrows(IllegalArgumentException.class, () -> client.refreshResult(token, noOptions()));
			assertEquals(0, server.getHitCount("/token"));
			var result = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.refreshResult(token,
					TokenRequestOptions.builder().allowDpopUpgrade(true).build()));
			var bound = result.getTokens().getRefreshToken().orElseThrow();
			var disabled = builder(server).requireDpop(false).build();
			assertThrows(IllegalArgumentException.class, () -> disabled.refreshResult(bound, noOptions()));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void advertisedAlgorithmsGateEveryNewClientEntryPointBeforeSending() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server).tokenEndpointAuthMethodsSupported(null)
					.dpopSigningAlgValuesSupported(Set.of("ES384")).build();
			var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("login")).clock(CLOCK).build();
			var builder = WorkloadFixtures.client(metadata, secret()).redirectUri(CALLBACK).requireDpop(true).dpopKeySealer(sealer);
			var client = builder.build();
			assertEquals(OAuthException.Reason.DPOP_UNSUPPORTED,
					assertThrows(OAuthValidationException.class, client::beginAuthorization).getReason());
			assertEquals(OAuthException.Reason.DPOP_UNSUPPORTED, assertThrows(OAuthValidationException.class,
					() -> client.beginDeviceAuthorizationResult(noOptions())).getReason());
			assertEquals(OAuthException.Reason.DPOP_UNSUPPORTED, assertThrows(OAuthValidationException.class,
					() -> client.requestClientCredentialsResult(noOptions())).getReason());
			for (String path : List.of("/token", "/device", "/push")) assertEquals(0, server.getHitCount(path));
			var bearer = builder.requireDpop(null).dpopKeySealer(null).build();
			assertFalse(bearer.beginAuthorization().getAuthorizationUri().getRawQuery().contains("dpop_jkt="));
		}
	}

	@Test void metadataIsStrictOnlyWhenEnabled() {
		String issuer = "https://idp.example";
		for (String value : List.of("null", "[]", "[\"es256\"]", "[1]", "[\"ES256\",\"ES256\",\"future\"]")) {
			String document = "{\"issuer\":\"" + issuer + "\",\"token_endpoint\":\"" + issuer
					+ "/token\",\"dpop_signing_alg_values_supported\":" + value + "}";
			var metadata = assertInstanceOf(AuthorizationServerMetadataParseResult.Succeeded.class,
					AuthorizationServerMetadata.fromJsonResult(issuer, document)).getMetadata();
			if (value.contains("future")) {
				metadata.requireDpopSupport();
				assertEquals(Set.of("ES256", "future"), metadata.getDpopSigningAlgValuesSupported().orElseThrow());
			} else {
				boolean malformed = value.equals("null") || value.equals("[1]");
				assertEquals(malformed, metadata.getDpopSigningAlgValuesSupported().isEmpty());
				assertEquals(malformed ? OAuthException.Reason.METADATA_INVALID : OAuthException.Reason.DPOP_UNSUPPORTED,
						assertThrows(OAuthValidationException.class, metadata::requireDpopSupport).getReason());
			}
		}
	}

	@Test void pendingStoreAndCookieKeepTheOriginalKeyAcrossModeChanges() throws Exception {
		try (var server = TestHttpsServer.start()) {
			respond(server, "/token", 200, SUCCESS);
			var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("flow")).clock(CLOCK).build();
			var enabled = builder(server).redirectUri(CALLBACK).dpopKeySealer(sealer).build();
			var disabled = builder(server).requireDpop(false).redirectUri(CALLBACK).build();
			assertThrows(IllegalStateException.class, () -> builder(server).redirectUri(CALLBACK).build());
			int sends = 0;
			for (boolean storeMode : List.of(true, false)) {
				for (boolean legacy : List.of(true, false)) {
					for (boolean turnOff : List.of(true, false)) {
						var begin = (legacy ? disabled : enabled).beginAuthorization();
						var pending = begin.getPendingAuthorization();
						String text = PendingAuthorizationCodec.encode(pending, null);
						assertTrue(text.contains(legacy ? "\"v\":1" : "\"v\":3"));
						assertEquals(!legacy, text.contains("\"dpop_key\""));
						assertThrows(OAuthValidationException.class, () -> PendingAuthorizationCodec.decode(
								text.replace(legacy ? "\"v\":1" : "\"v\":3", legacy ? "\"v\":3" : "\"v\":1")));
						var parsed = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
								AuthorizationResponse.fromQueryStringResult("code=TEST-ONLY-code&state=" + pending.state()));
						PendingAuthorizationSource source;
						if (storeMode) {
							var binding = BrowserBinding.fresh();
							var store = InMemoryPendingAuthorizationStore.builder().clock(CLOCK).build();
							assertNotNull(pending.saveToResult(store, binding));
							source = PendingAuthorizationSource.fromStore(store, binding);
						} else {
							String sealed = pending.toSealedForm(sealer, "ctx");
							assertTrue(sealed.length() <= 3800);
							source = PendingAuthorizationSource.fromSealedForm(sealed, sealer, "ctx");
						}
						var result = (turnOff ? disabled : enabled).completeAuthorizationResult(parsed.getResponse(), source, CALLBACK);
						if (turnOff && !legacy) {
							assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_INVALID,
									assertInstanceOf(AuthorizationCompletionResult.Rejected.class, result).getReason());
						} else {
							var token = assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, result).getTokens().getAccessToken();
							assertEquals(!turnOff, token.getDpopKey().isPresent());
							if (!legacy) assertTrue(begin.getAuthorizationUri().getRawQuery().contains(
									"dpop_jkt=" + token.getDpopKey().orElseThrow().getThumbprint()));
							sends++;
						}
						assertEquals(sends, server.getHitCount("/token"));
					}
				}
			}
		}
	}

	@Test void upgradeRequiresExactlyAPublicUnboundRefresh() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var opts = TokenRequestOptions.builder().allowDpopUpgrade(true).build();
			var plain = RefreshToken.fromValue("TEST-ONLY");
			var bound = RefreshToken.fromValue("TEST-ONLY", DpopKey.generate(new java.security.SecureRandom()));
			var confidential = builder(server).build();
			var publicClient = builder(server).clientAuthentication(ClientAuthentication.noneInstance()).build();
			var disabled = builder(server).requireDpop(false).clientAuthentication(ClientAuthentication.noneInstance()).build();
			var assertion = SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), "TEST-ONLY-subject");
			assertThrows(IllegalArgumentException.class, () -> confidential.refreshResult(plain, opts));
			assertThrows(IllegalArgumentException.class, () -> publicClient.refreshResult(bound, opts));
			assertThrows(IllegalArgumentException.class, () -> disabled.refreshResult(plain, opts));
			assertThrows(IllegalArgumentException.class, () -> confidential.requestJwtBearerResult(assertion, opts));
			assertThrows(IllegalArgumentException.class, () -> confidential.requestTokenExchangeResult(
					TokenExchangeRequest.withSubjectToken(assertion).build(), opts));
			assertThrows(IllegalArgumentException.class, () -> confidential.requestClientCredentialsResult(opts));
			assertThrows(IllegalArgumentException.class, () -> publicClient.beginDeviceAuthorizationResult(opts));
			for (String path : List.of("/token", "/device", "/push")) assertEquals(0, server.getHitCount(path));
		}
	}

	@Test void presentedGrantsAndCachedMachineTokensKeepTheirOwnKeys() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = builder(server).build();
			var subject = SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), "TEST-ONLY-subject");
			String exchange = SUCCESS.replace("{", "{\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\",");
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(response(200, SUCCESS, "a"), response(200, exchange, "b"),
					response(200, SUCCESS.replace("{", "{\"expires_in\":600,"), "c"))));
			var first = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestJwtBearerResult(subject, noOptions()))
					.getTokens().getAccessToken();
			var second = assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class, client.requestTokenExchangeResult(
					TokenExchangeRequest.withSubjectToken(subject).build(), noOptions())).getTokens().getAccessToken();
			var source = ClientCredentialsTokenSource.withClient(client).build();
			var third = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
			assertSame(third, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
			int i = 0;
			var keys = new java.util.HashSet<String>();
			for (var token : List.of(first, second, third)) {
				String thumbprint = token.getDpopKey().orElseThrow().getThumbprint();
				assertTrue(keys.add(thumbprint));
				assertEquals(thumbprint, JwtProcessor.verifyWithEmbeddedKey(proof(server, i++), POLICY).findKey().orElseThrow().thumbprintSha256());
			}
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test void onlyOneNewNonceOnAnEnabled400CanRepeatTokenOrPar() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var sealer = StateSealer.withActiveKey(TestSealers.fixedKey("login")).clock(CLOCK).build();
			for (boolean par : List.of(true, false)) {
				String path = par ? "/push" : "/token";
				for (String mode : List.of("status", "multiple", "unchanged", "disabled", "mixed")) {
					var client = builder(server).requireDpop(!mode.equals("disabled")).redirectUri(CALLBACK)
							.dpopKeySealer(mode.equals("disabled") ? null : sealer).requirePushedAuthorizationRequests(par).build();
					var refusal = TestHttpsServer.Response.withStatus(mode.equals("status") ? 401 : 400)
							.header("Content-Type", "application/json").header("DPoP-Nonce", "n").body(mode.equals("mixed") ? "{\"error\":\"use_dpop_nonce\",\"issued_token_type\":null}" : REFUSAL);
					if (mode.equals("multiple")) refusal.header("DPoP-Nonce", "m");
					server.script(path, TestHttpsServer.Script.fromResponse(refusal.build()));
					int start = server.getHitCount(path);
					if (par) assertThrows(OAuthErrorResponseException.class, client::beginAuthorization);
					else assertInstanceOf(OAuthTokenRequestResult.Rejected.class, client.requestClientCredentialsResult(noOptions()));
					assertEquals(start + (mode.equals("unchanged") ? 2 : 1), server.getHitCount(path), mode);
				}
			}
		}
	}

	@Test void aDifferentInnerSealerRefusesBothPendingShapesBeforeRedemption() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var first = StateSealer.withActiveKey(TestSealers.fixedKey("flow")).clock(CLOCK).build();
			var wrong = StateSealer.withActiveKey(TestSealers.fixedKey("other")).clock(CLOCK).build();
			var issuing = builder(server).redirectUri(CALLBACK).dpopKeySealer(first).build();
			var receiving = builder(server).redirectUri(CALLBACK).dpopKeySealer(wrong).build();
			for (boolean storeMode : List.of(true, false)) {
				var pending = issuing.beginAuthorization().getPendingAuthorization();
				var parsed = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(
						"code=TEST-ONLY-code&state=" + pending.state()));
				PendingAuthorizationSource source;
				if (storeMode) {
					var binding = BrowserBinding.fresh();
					var store = InMemoryPendingAuthorizationStore.builder().clock(CLOCK).build();
					assertNotNull(pending.saveToResult(store, binding));
					source = PendingAuthorizationSource.fromStore(store, binding);
				} else source = PendingAuthorizationSource.fromSealedForm(pending.toSealedForm(first, "ctx"), first, "ctx");
				assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_INVALID, assertInstanceOf(AuthorizationCompletionResult.Rejected.class,
						receiving.completeAuthorizationResult(parsed.getResponse(), source, CALLBACK)).getReason());
			}
			assertEquals(0, server.getHitCount("/token"));
		}
	}
}
