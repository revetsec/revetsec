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

import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.math.BigInteger;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Independent checks for this fixture's ES256 client profile. No key lookup or external transport. */
final class TestProofs {
	private final @Nullable String nonce;
	private final @Nullable String resourceNonce;
	private final Map<String, Instant> accepted = new HashMap<>();

	TestProofs(boolean challenge) {
		this.nonce = challenge ? UUID.randomUUID().toString() : null;
		this.resourceNonce = challenge ? UUID.randomUUID().toString() : null;
	}

	static final class Challenge extends Exception {
		private static final long serialVersionUID = 1L;
		final String nonce;
		Challenge(@NonNull String nonce) { this.nonce = nonce; }
	}

	private static byte @NonNull [] decode(@NonNull String value) {
		byte[] bytes = Base64.getUrlDecoder().decode(value);
		if (!value.equals(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))) throw new IllegalArgumentException();
		return bytes;
	}

	private static @NonNull String text(@NonNull JsonObject object, @NonNull String name) {
		return ((JsonString) object.find(name).orElseThrow()).getValue();
	}

	private static @NonNull JsonObject json(@NonNull String part) throws Exception {
		return JsonReader.readObject(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(decode(part))).toString());
	}

	private static @NonNull String digest(@NonNull String ascii) throws Exception {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(ascii.getBytes(StandardCharsets.US_ASCII)));
	}

	@NonNull String check(@NonNull HttpRequest request, @Nullable String token, @NonNull Instant now) throws Challenge {
		try {
			var fields = request.headers().allValues("DPoP");
			if (fields.size() != 1 || fields.get(0).length() > 8192) throw new IllegalArgumentException();
			String[] parts = fields.get(0).split("\\.", -1);
			if (parts.length != 3) throw new IllegalArgumentException();
			JsonObject header = json(parts[0]);
			if (!header.getMembers().keySet().equals(Set.of("typ", "alg", "jwk"))
					|| !text(header, "typ").equals("dpop+jwt") || !text(header, "alg").equals("ES256")) throw new IllegalArgumentException();
			var jwk = (JsonObject) header.find("jwk").orElseThrow();
			if (!jwk.getMembers().keySet().equals(Set.of("kty", "crv", "x", "y"))
					|| !text(jwk, "kty").equals("EC") || !text(jwk, "crv").equals("P-256")) throw new IllegalArgumentException();
			byte[] x = decode(text(jwk, "x")), y = decode(text(jwk, "y"));
			if (x.length != 32 || y.length != 32) throw new IllegalArgumentException();
			var params = AlgorithmParameters.getInstance("EC");
			params.init(new ECGenParameterSpec("secp256r1"));
			var spec = new ECPublicKeySpec(new ECPoint(new BigInteger(1, x), new BigInteger(1, y)), params.getParameterSpec(ECParameterSpec.class));
			var signature = Signature.getInstance("SHA256withECDSAinP1363Format");
			signature.initVerify(KeyFactory.getInstance("EC").generatePublic(spec));
			signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
			if (!signature.verify(decode(parts[2]))) throw new IllegalArgumentException();
			String key = digest("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + text(jwk, "x") + "\",\"y\":\"" + text(jwk, "y") + "\"}");
			JsonObject claims = json(parts[1]);
			String id = text(claims, "jti");
			Instant issued = Instant.ofEpochSecond(((JsonNumber) claims.find("iat").orElseThrow()).getLongValueExact().orElseThrow());
			if (id.isBlank() || id.length() > 256 || Duration.between(issued, now).abs().compareTo(Duration.ofSeconds(60)) > 0
					|| !text(claims, "htm").equals(request.method())
					|| !text(claims, "htu").equals(request.uri().toASCIIString().split("\\?", 2)[0])) throw new IllegalArgumentException();
			if (token == null ? claims.find("ath").isPresent() : !text(claims, "ath").equals(digest(token))) throw new IllegalArgumentException();
			String needed = token == null ? this.nonce : this.resourceNonce;
			if (needed != null && (claims.find("nonce").isEmpty() || !needed.equals(text(claims, "nonce")))) throw new Challenge(needed);
			synchronized (this.accepted) {
				this.accepted.values().removeIf(now::isAfter);
				if (this.accepted.size() >= FakeOidcProvider.MAXIMUM_GRANTS || this.accepted.putIfAbsent(key + ":" + id, issued.plusSeconds(60)) != null)
					throw new IllegalArgumentException();
			}
			return key;
		} catch (Challenge challenge) { throw challenge; }
		catch (Exception invalid) { throw new IllegalArgumentException("Invalid test proof."); }
	}
}
