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

import com.revetsec.jose.JwsAlgorithm;
import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import static com.revetsec.oauth.ResourceChallengeParseResult.Reason.*;
import static org.junit.jupiter.api.Assertions.*;

final class ResourceDiscoveryTests {
	private static final @NonNull URI API = URI.create("https://api.example/team/%2F/?x=1");
	private static final @NonNull URI HINT = URI.create("https://metadata.example/doc");
	private static final @NonNull String ID = "\"resource\":\"" + API + "\"";

	private static @NonNull List<@NonNull ResourceChallenge> read(@NonNull String @NonNull ... fields) {
		return assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(List.of(fields))).getChallenges();
	}

	@Test void challengesKeepSeparateParameters() {
		var bearer = BearerChallenge.builder().realm("realm, \"test\"").resourceMetadata(HINT).scopes(List.of("view")).build();
		var dpop = DpopChallenge.withAlgorithms(Set.of(JwsAlgorithm.ES256)).error(DpopError.INVALID_TOKEN).build();
		var values = read("Negotiate dG9rZW4=, " + bearer.getHeaderValue(), "Basic realm=\"Other\", " + dpop.getHeaderValue());
		assertEquals(2, values.size());
		assertEquals(ResourceChallenge.Scheme.BEARER, values.get(0).getScheme());
		assertEquals(HINT, values.get(0).getResourceMetadata().orElseThrow());
		assertEquals(List.of("view"), values.get(0).getScopes());
		assertTrue(values.get(0).getError().isEmpty());
		assertTrue(values.get(0).getDpopAlgorithms().isEmpty());
		assertEquals(ResourceChallenge.Scheme.DPOP, values.get(1).getScheme());
		assertEquals("invalid_token", values.get(1).getError().orElseThrow());
		assertTrue(values.get(1).getResourceMetadata().isEmpty());
		assertEquals(Set.of("ES256"), values.get(1).getDpopAlgorithms().orElseThrow());
		assertThrows(UnsupportedOperationException.class, values::clear);
		assertTrue(read().isEmpty());
		assertTrue(read("Basic realm=\"DPoP error=use_dpop_nonce\"").isEmpty());
		assertEquals(2, read("Bearer", "DPoP").size());
		var mixed = read("dPoP ALGS = \"New ES256\", eRRoR=use_dpop_nonce, Bearer scope=Read");
		assertEquals(Set.of("New","ES256"), mixed.get(0).getDpopAlgorithms().orElseThrow());
		assertEquals(List.of("Read"), mixed.get(1).getScopes());
		assertFalse(mixed.get(0).toString().contains("New"));
		assertEquals(2, read("Bearer resource_metadata=\"https://a.example\", DPoP resource_metadata=\"https://b.example\"").size());
	}

	@Test void optionalWhitespaceAndExtensionsRemainInteroperable() {
		var list = read("  Negotiate -Z0=  , Bearer   scope = \"! ~\" ,  !tag  =  value , DPoP  ");
		assertEquals(2, list.size());
		assertEquals(List.of("!", "~"), list.get(0).getScopes());
		assertEquals(ResourceChallenge.Scheme.DPOP, list.get(1).getScheme());
		var local = URI.create("http://127.0.0.1:9012/doc");
		String field = DpopChallenge.withAlgorithms(Set.of(JwsAlgorithm.ES256)).allowInsecureLoopback(true)
				.resourceMetadata(local).build().getHeaderValue();
		var options = ResourceDiscoveryOptions.builder().allowInsecureLoopback(true).build();
		var parsed = assertInstanceOf(ResourceChallengeParseResult.Succeeded.class,
				ResourceChallenge.fromHeaderValuesResult(List.of(field), options));
		assertEquals(local, parsed.getChallenges().get(0).getResourceMetadata().orElseThrow());
		assertInstanceOf(ResourceChallengeParseResult.Rejected.class, ResourceChallenge.fromHeaderValuesResult(List.of(field)));
	}

	@Test void exactDocumentByteBudgetIncludesMultibyteExtensions() {
		String body = "{" + ID + ",\"dpop_signing_alg_values_supported\":[\"!~\"],\"other\":\"ø\"}";
		assertEquals(Set.of("!~"), document(body + " ".repeat(262144 - body.length() - 1)).getDpopSigningAlgValuesSupported().orElseThrow());
		assertEquals(ProtectedResourceDocumentParseResult.Reason.LIMIT_EXCEEDED, refused(body + " ".repeat(262144 - body.length())));
		String plain = "{" + ID + "}";
		assertEquals(API, document(plain + " ".repeat(262144 - plain.length())).getResource());
		assertEquals(ProtectedResourceDocumentParseResult.Reason.DOCUMENT_MALFORMED, refused("{\"resource\":\"relative\"}"));
	}

	@Test void malformedFieldsReturnNoPartialResult() {
		for (String field : List.of("", " ", ",,,", "Bearer realm", "Bearer scope==", "Bearer realm=\"",
				"DPoP error=\"a\\", "Bearer realm=\"a\nb\"", "Bearer x=z,\rFoo", "DPoP error=a, ERROR=b", "Bearer scope=\" \"",
				"Bearer realm=\"x\" junk", "DPoP algs=\"\"", "Bearer resource_metadata=\"/relative\"",
				"Bearer resource_metadata=\"https://a.example/#x\"", "Basic realm=X, realm=Y", "Bearer error=\"a\\\"b\"",
				"DPoP error=\"\"", "DPoP realm=\"\u007f\"", "Bearer scope=\"a  b\"", "Foo /=== abc")) {
			assertEquals(CHALLENGE_MALFORMED, assertInstanceOf(ResourceChallengeParseResult.Rejected.class,
					ResourceChallenge.fromHeaderValuesResult(List.of("Bearer", field))).getReason(), field);
		}
	}

	@Test void headerBoundsIncludeIgnoredSchemesAndAllFields() {
		String big = "Bearer x=" + "x".repeat(8192 - "Bearer x=".length());
		assertEquals(1, read(big).size());
		String many = String.join(", ", Collections.nCopies(32, "Bearer"));
		assertEquals(32, read(many).size());
		String params = "Bearer " + String.join(",", IntStream.range(0,32).mapToObj(i -> "p" + i + "=v").toList());
		assertEquals(1, read(params).size());
		assertEquals(32, read(Collections.nCopies(32, "DPoP").toArray(String[]::new)).size());
		for (List<String> values : List.of(List.of(big,"Basic"), List.of(big+"x"), List.of(many+",Basic"),
				List.of(params+",p32=v"), Collections.nCopies(33, "Basic"))) {
			assertEquals(LIMIT_EXCEEDED, assertInstanceOf(ResourceChallengeParseResult.Rejected.class,
					ResourceChallenge.fromHeaderValuesResult(values)).getReason());
		}
	}

	@Test void exactResourceIdentityAndPresence() {
		var publisher = ProtectedResourceMetadata.withResource(API).authorizationServers(List.of("https://issuer.example"))
				.scopesSupported(List.of("read","write")).build();
		assertEquals("https://api.example/.well-known/oauth-protected-resource/team/%2F?x=1", publisher.getWellKnownUri().toString());
		var doc = document(publisher.toJson());
		assertEquals(API,doc.getResource());
		assertEquals(List.of("https://issuer.example"),doc.getAuthorizationServers());
		assertEquals(List.of("read","write"),doc.getScopesSupported());
		assertEquals(List.of("header"),doc.getBearerMethodsSupported().orElseThrow());
		assertFalse(doc.isDpopBoundAccessTokensRequired());
		assertTrue(doc.getDpopSigningAlgValuesSupported().isEmpty());
		var minimal = document("{"+ID+"}");
		assertTrue(minimal.getBearerMethodsSupported().isEmpty());
		assertTrue(minimal.getScopesSupported().isEmpty());
		assertTrue(minimal.getAuthorizationServers().isEmpty());
		var required = document("{"+ID+",\"dpop_bound_access_tokens_required\":true,\"bearer_methods_supported\":[],"
				+ "\"dpop_signing_alg_values_supported\":[\"Future\",\"Future\",\"ES256\"],\"signed_metadata\":\"ignored\"}");
		assertEquals(List.of(),required.getBearerMethodsSupported().orElseThrow());
		assertTrue(required.isDpopBoundAccessTokensRequired());
		assertEquals(Set.of("Future","ES256"),required.getDpopSigningAlgValuesSupported().orElseThrow());
		assertFalse(required.toString().contains("api.example"));
		for (String other : List.of("https://API.example/team/%2F/?x=1","https://api.example/team/%2f/?x=1",
				"https://api.example:443/team/%2F/?x=1","https://api.example/team/%2F?x=1")) {
			assertEquals(ProtectedResourceDocumentParseResult.Reason.RESOURCE_MISMATCH, refused("{\"resource\":\""+other+"\"}"));
		}
	}

	private static @NonNull ProtectedResourceDocument document(@NonNull String json) {
		return assertInstanceOf(ProtectedResourceDocumentParseResult.Succeeded.class,
				ProtectedResourceDocument.fromJsonResult(API,json)).getDocument();
	}

	private static ProtectedResourceDocumentParseResult.@NonNull Reason refused(@NonNull String json) {
		return assertInstanceOf(ProtectedResourceDocumentParseResult.Rejected.class,
				ProtectedResourceDocument.fromJsonResult(API,json)).getReason();
	}

	@Test void invalidAndOversizedDocumentsAreDistinct() {
		for (String member : List.of(ID, "\"scopes_supported\":null","\"authorization_servers\":[\"https://op.example/x?q\"]",
				"\"authorization_servers\":[\"https://u@op.example\"]","\"scopes_supported\":[\"a\",\"a\"]",
				"\"scopes_supported\":[\"a b\"]","\"bearer_methods_supported\":[null]",
				"\"dpop_signing_alg_values_supported\":[]","\"dpop_bound_access_tokens_required\":\"true\"",
				"\"extension\":{\"k\":1,\"k\":2}","\"authorization_servers\":[]","\"scopes_supported\":false",
				"\"dpop_signing_alg_values_supported\":[\"a b\"]","\"bearer_methods_supported\":[\"\"]")) {
			assertEquals(ProtectedResourceDocumentParseResult.Reason.DOCUMENT_MALFORMED, refused("{"+ID+","+member+"}"));
		}
		for (String value : List.of("{}", "[]", "null", "\ud800", "{\"resource\":true}"))
			assertEquals(ProtectedResourceDocumentParseResult.Reason.DOCUMENT_MALFORMED,refused(value));
		for (String value : List.of("x".repeat(262145), "ø".repeat(131073), "[".repeat(40)+"]".repeat(40)))
			assertEquals(ProtectedResourceDocumentParseResult.Reason.LIMIT_EXCEEDED,refused(value));
	}

	@Test void loopbackRequiresExplicitPermissionOnEachOperation() {
		URI local = URI.create("http://127.0.0.1:9000/demo");
		var builder = ResourceDiscoveryOptions.builder().allowInsecureLoopback(true);
		var options = builder.build();
		assertFalse(builder.allowInsecureLoopback(null).build().isInsecureLoopbackAllowed());
		String json = "{\"resource\":\""+local+"\"}";
		assertThrows(IllegalArgumentException.class, () -> ProtectedResourceDocument.fromJsonResult(local,json));
		assertInstanceOf(ProtectedResourceDocumentParseResult.Succeeded.class, ProtectedResourceDocument.fromJsonResult(local,json,options));
		var fields = List.of("Bearer resource_metadata=\""+local+"\"");
		assertInstanceOf(ResourceChallengeParseResult.Rejected.class, ResourceChallenge.fromHeaderValuesResult(fields));
		assertInstanceOf(ResourceChallengeParseResult.Succeeded.class, ResourceChallenge.fromHeaderValuesResult(fields,options));
	}

	@Test void emptyListMembersRespectTheWireBudget() {
		for (String field : List.of("Bearer,", ",Bearer", " , , Bearer , , ")) assertEquals(1, read(field).size());
		assertEquals(2, read("Bearer realm=\"a,b\", , scope=read, ,DPoP,").size());
		assertEquals(ResourceChallengeParseResult.Reason.LIMIT_EXCEEDED, assertInstanceOf(ResourceChallengeParseResult.Rejected.class,
				ResourceChallenge.fromHeaderValuesResult(List.of(",".repeat(8192) + "Bearer"))).getReason());
	}

	@Test void twoAdvertisedIssuersDoNotSelectOneAndFalseIsExplicit() {
		var parsed = document("{" + ID + ",\"authorization_servers\":[\"https://a.example\",\"https://b.example\"],"
				+ "\"dpop_bound_access_tokens_required\":false}");
		assertEquals(List.of("https://a.example", "https://b.example"), parsed.getAuthorizationServers());
		assertFalse(parsed.isDpopBoundAccessTokensRequired());
	}
}
