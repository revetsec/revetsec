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

import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** One client's signed assertion. Every part can be changed, so that a test can build the wrong one that it needs. */
final class ClientAssertionFixture {
	static final @NonNull String TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
	/** The key that the client published, and a key that it did not. */
	static final TestJwk.@NonNull Fixture KEY = TestJwk.Fixture.IDP_SIGNING_EC_P256, OTHER_KEY = TestJwk.Fixture.NEGATIVE_UNCONFIGURED_EC_P256;
	private final @NonNull Map<@NonNull String, @NonNull JsonValue> claims = new LinkedHashMap<>();
	private TestJws.@NonNull Algorithm algorithm = TestJws.Algorithm.ES256;
	private TestJwk.@NonNull Fixture key = KEY;
	private @Nullable String type = "JWT";
	private @NonNull String keyId = "client-key";
	private ClientAssertionFixture(@NonNull String clientId, @NonNull String issuer, @NonNull Instant now) {
		claim("iss", clientId).claim("sub", clientId).claim("aud", issuer).claim("jti", "1").claim("iat", now.getEpochSecond()).claim("exp", now.getEpochSecond() + 90);
	}
	static @NonNull ClientAssertionFixture from(@NonNull String clientId, @NonNull String issuer, @NonNull Instant now) {
		return new ClientAssertionFixture(clientId, issuer, now);
	}
	@NonNull ClientAssertionFixture claim(@NonNull String name, @NonNull String value) { return claim(name, JsonString.fromValue(value)); }
	@NonNull ClientAssertionFixture claim(@NonNull String name, long value) { return claim(name, JsonNumber.fromValue(value)); }
	/** Null leaves the claim out. */
	@NonNull ClientAssertionFixture claim(@NonNull String name, @Nullable JsonValue value) {
		if (value == null) this.claims.remove(name); else this.claims.put(name, value);
		return this;
	}
	@NonNull ClientAssertionFixture jti(@NonNull String value) { return claim("jti", value); }
	@NonNull ClientAssertionFixture expires(@NonNull Instant value) { return claim("exp", value.getEpochSecond()); }
	@NonNull ClientAssertionFixture type(@Nullable String value) { this.type = value; return this; }
	@NonNull ClientAssertionFixture key(TestJwk.@NonNull Fixture value, TestJws.@NonNull Algorithm signature) { this.key = value; this.algorithm = signature; return this; }
	@NonNull ClientAssertionFixture keyId(@NonNull String value) { this.keyId = value; return this; }
	@NonNull JsonObject claims() { JsonObject.Builder builder = JsonObject.builder(); this.claims.forEach(builder::put); return builder.build(); }
	private TestJws.@NonNull Builder header() {
		TestJws.Builder token = TestJws.withAlgorithm(this.algorithm).kid(this.keyId);
		return this.type == null ? token : token.typ(this.type);
	}
	@NonNull String signed() { return header().payload(claims().toJson()).sign(this.key.getPrivateKey()); }
	TestJws.@NonNull Builder unsigned() { return header().payload(claims().toJson()); }
	/** The published key set, as JSON. */
	static @NonNull String keySet(TestJwk.@NonNull Fixture key, @NonNull String keyId) { return TestJwk.keySet(List.of(TestJwk.withFixture(key).kid(keyId).toJson())); }
	static @NonNull String keySet() { return keySet(KEY, "client-key"); }
	static @NonNull StaticJwksSource keys() { return keys(keySet()); }
	static @NonNull StaticJwksSource keys(@NonNull String json) {
		return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(json)).getJwks());
	}
}
