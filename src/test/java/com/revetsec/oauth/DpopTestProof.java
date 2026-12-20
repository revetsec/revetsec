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

import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonValue;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A DPoP proof for tests, signed by the JDK. It starts out valid for one request, and a test changes one part of it.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class DpopTestProof {
	static final String BASE = "https://api.example.com";
	static final String PATH = "/reports/7";
	static final KeyPair KEY = TestJwk.Fixture.IDP_SIGNING_EC_P256.getKeyPair();
	static final KeyPair OTHER_KEY = TestJwk.Fixture.NEGATIVE_UNCONFIGURED_EC_P256.getKeyPair();

	private final TestJws.@NonNull Algorithm algorithm;
	private final @NonNull KeyPair key;
	private final @NonNull Map<@NonNull String, @NonNull String> header = new LinkedHashMap<>();
	private final @NonNull Map<@NonNull String, @NonNull String> claims = new LinkedHashMap<>();

	private DpopTestProof(TestJws.@NonNull Algorithm algorithm, @NonNull KeyPair key, @NonNull String token) {
		this.algorithm = algorithm;
		this.key = key;
		this.header.put("typ", "\"dpop+jwt\"");
		this.header.put("alg", JsonText.string(algorithm.getWireValue()));
		this.header.put("jwk", TestJwk.withKeyPair(key).toJson());
		this.claims.put("jti", "\"TEST-ONLY-proof\"");
		this.claims.put("htm", "\"GET\"");
		this.claims.put("htu", JsonText.string(BASE + PATH));
		this.claims.put("iat", Long.toString(Phase2Fixtures.NOW.getEpochSecond()));
		this.claims.put("ath", JsonText.string(sha256(token)));
	}

	static @NonNull DpopTestProof forToken(@NonNull String token) { return new DpopTestProof(TestJws.Algorithm.ES256, KEY, token); }
	static @NonNull DpopTestProof forToken(@NonNull String token, TestJws.@NonNull Algorithm algorithm, @NonNull KeyPair key) {
		return new DpopTestProof(algorithm, key, token);
	}

	/** Sets a header member to raw JSON, or removes it. */
	@NonNull DpopTestProof header(@NonNull String name, @Nullable String json) { return set(this.header, name, json); }
	/** Sets a claim to raw JSON, or removes it. */
	@NonNull DpopTestProof claim(@NonNull String name, @Nullable String json) { return set(this.claims, name, json); }
	@NonNull DpopTestProof id(@NonNull String value) { return claim("jti", JsonText.string(value)); }
	@NonNull DpopTestProof issuedAt(@NonNull Instant value) { return claim("iat", Long.toString(value.getEpochSecond())); }

	private @NonNull DpopTestProof set(@NonNull Map<@NonNull String, @NonNull String> members, @NonNull String name, @Nullable String json) {
		if (json == null) members.remove(name); else members.put(name, json);
		return this;
	}

	TestJws.@NonNull Builder unsigned() {
		return TestJws.withAlgorithm(this.algorithm).header(JsonText.object(new ArrayList<>(this.header.entrySet())))
				.payload(JsonText.object(new ArrayList<>(this.claims.entrySet())));
	}
	@NonNull String sign() { return unsigned().sign(this.key.getPrivate()); }

	/** An access token's cnf claim for a thumbprint. */
	static @NonNull String confirmation(@NonNull String thumbprint) { return "{\"jkt\":" + JsonText.string(thumbprint) + "}"; }

	static @NonNull String thumbprint(@NonNull KeyPair key) { return thumbprint(TestJwk.withKeyPair(key).toJson()); }

	/** The RFC 7638 thumbprint, from the members each key type requires, in lexicographic order. */
	static @NonNull String thumbprint(@NonNull String jwk) {
		JsonObject members = json(jwk);
		List<String> names = members.getMembers().containsKey("pub") ? List.of("alg", "kty", "pub") : List.of("crv", "e", "kty", "n", "x", "y");
		List<Map.Entry<String, String>> required = new ArrayList<>();
		for (String name : names) {
			JsonValue value = members.getMembers().get(name);
			if (value != null) required.add(Map.entry(name, value.toJson()));
		}
		return sha256(JsonText.object(required));
	}

	static @NonNull JsonObject json(@NonNull String text) {
		try {
			return (JsonObject) JsonCodec.parse(text.getBytes(StandardCharsets.UTF_8), JsonLimits.jose(65_536));
		} catch (JsonParseException impossible) {
			throw new AssertionError(impossible);
		}
	}

	static @NonNull String sha256(@NonNull String text) {
		try {
			return TestJws.base64Url(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException impossible) {
			throw new AssertionError(impossible);
		}
	}
}
