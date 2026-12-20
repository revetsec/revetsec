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

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;

import javax.annotation.concurrent.ThreadSafe;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The DPoP inputs a client controls (RFC 9449 sections 4.3 and 7.1; INV-O13): the two request headers, a proof's header
 * and claims, and its {@code htu}. The P-256 key is made once in each JVM and signs both the access token and the proofs,
 * so a seed names them with a placeholder: {@code @TOKEN@}, {@code @PROOF@}, {@code @JWK@}, {@code @X@}, {@code @Y@} or
 * {@code @ATH@}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class DpopProofFuzzTests {
	private static final String ISSUER = "https://issuer.example";
	private static final String BASE = "https://api.example.com";
	private static final String PATH = "/reports/7";
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final KeyPair KEY = key();
	private static final String X = coordinate(((ECPublicKey) KEY.getPublic()).getW().getAffineX());
	private static final String Y = coordinate(((ECPublicKey) KEY.getPublic()).getW().getAffineY());
	private static final String JWK = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + X + "\",\"y\":\"" + Y + "\"}";
	private static final String PROOF_HEADER = "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + JWK + "}";
	private static final String TOKEN = sign("{\"typ\":\"at+jwt\",\"alg\":\"ES256\"}", "{\"iss\":\"" + ISSUER + "\",\"aud\":\"api\",\"sub\":\"s\","
			+ "\"client_id\":\"c\",\"jti\":\"t\",\"iat\":" + NOW.getEpochSecond() + ",\"exp\":" + (NOW.getEpochSecond() + 300)
			+ ",\"cnf\":{\"jkt\":\"" + hash("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + X + "\",\"y\":\"" + Y + "\"}") + "\"}}");
	private static final String ATH = hash(TOKEN);
	private static final String PROOF = sign(PROOF_HEADER, "{\"jti\":\"p\",\"htm\":\"GET\",\"htu\":\"" + BASE + PATH + "\",\"iat\":" + NOW.getEpochSecond()
			+ ",\"ath\":\"" + ATH + "\"}");
	private static final JwtAccessTokenValidator TOKENS = JwtAccessTokenValidator.withIssuer(ISSUER).expectedAudiences(Set.of("api"))
			.allowedAlgorithms(Set.of(JwsAlgorithm.ES256)).jwksSource(keys()).clock(Clock.fixed(NOW, ZoneOffset.UTC)).build();

	private static final Pattern DPOP_SCHEME = Pattern.compile("(?is)dpop(?![!#$%&'*+.^_`|~0-9A-Za-z-]).*");
	private static final Pattern CREDENTIAL = Pattern.compile("[Dd][Pp][Oo][Pp] {1,60}([A-Za-z0-9._~+/-]+=*)");
	private static final Pattern API_URI = Pattern.compile("(?s)(?i:https://api\\.example\\.com)(?::443)?((?:/[^?#]*)?)(?:[?#].*)?");
	private static final Pattern RAW_PATH = Pattern.compile("(?:[!-~&&[^?#%]]|%[0-9A-Fa-f]{2})*");
	private static final Pattern ESCAPE = Pattern.compile("%([0-9A-Fa-f]{2})");

	/** INV-O13: two header values are accepted only as the one bound token with its own proof, and never by exception. */
	@FuzzTest(maxDuration = "5m")
	public void headerValuesAreAcceptedOnlyAsTheBoundTokenAndItsProof(byte @NonNull [] input) {
		String[] values = lines(input);
		DpopAccessTokenResult result = validator().validateResult("GET", PATH, List.of(values[0]), List.of(values[1]));
		Matcher credential = CREDENTIAL.matcher(values[0]);
		boolean bound = credential.matches() && credential.group(1).equals(TOKEN);
		Assertions.assertEquals(!DPOP_SCHEME.matcher(values[0]).matches(), result instanceof DpopAccessTokenResult.NotPresented, "scheme");
		// Only the holder of the key can make another proof that verifies.
		Assertions.assertEquals(bound && values[1].equals(PROOF), result instanceof DpopAccessTokenResult.Succeeded, "acceptance");
		if (result instanceof DpopAccessTokenResult.Rejected rejected)
			Assertions.assertEquals(credential.matches() ? DpopError.INVALID_DPOP_PROOF : DpopError.INVALID_REQUEST, rejected.getError());
	}

	/** INV-O13: a correctly signed proof passes exactly when its claims fit the request, and only with a sound header. */
	@FuzzTest(maxDuration = "5m")
	public void signedProofsPassOnlyWithAFittingHeaderAndClaims(byte @NonNull [] input) {
		String[] values = lines(input);
		String header = values[0], claims = values[1];
		String proof = sign(header, claims);
		DpopAccessTokenValidator validator = validator();
		DpopAccessTokenResult result = validator.validateResult("GET", PATH, List.of("DPoP " + TOKEN), List.of(proof));
		boolean accepted = result instanceof DpopAccessTokenResult.Succeeded;
		if (accepted) Assertions.assertTrue(soundHeader(object(header)), "accepted header");
		else Assertions.assertEquals(DpopError.INVALID_DPOP_PROOF, Assertions.assertInstanceOf(DpopAccessTokenResult.Rejected.class, result).getError());
		boolean fitting = proof.length() <= 8_192 && fittingClaims(object(claims));
		if (accepted) Assertions.assertTrue(fitting, "accepted claims");
		if (header.equals(PROOF_HEADER)) Assertions.assertEquals(fitting, accepted, "claims decide");
		if (accepted) Assertions.assertEquals(AccessTokenValidationException.Reason.PROOF_REPLAYED, Assertions.assertInstanceOf(
				DpopAccessTokenResult.Rejected.class, validator.validateResult("GET", PATH, List.of("DPoP " + TOKEN), List.of(proof))).getReason());
	}

	/** INV-O13 (RFC 9449 section 4.3): htu matches a raw request path exactly when both spell the same URI. */
	@FuzzTest(maxDuration = "5m")
	public void targetUrisMatchOnlyEquivalentSpellings(byte @NonNull [] input) {
		String[] values = lines(input);
		DpopTargetUri target = DpopTargetUri.fromPublicBaseUri(URI.create(BASE), false);
		Assertions.assertEquals(sameTarget(values[0], values[1]), target.matches(values[0], values[1]));
		Assertions.assertEquals(sameTarget(values[0], BASE + values[0]), target.matches(values[0], BASE + values[0]));
	}

	private static boolean soundHeader(@Nullable JsonObject header) {
		if (header == null) return false;
		Map<String, JsonValue> members = header.getMembers();
		if (!"ES256".equals(text(members.get("alg"))) || !(members.get("jwk") instanceof JsonObject key)) return false;
		String type = text(members.get("typ"));
		if (type == null || !Set.of("dpop+jwt", "application/dpop+jwt").contains(type.toLowerCase(Locale.ROOT))) return false;
		for (String refused : List.of("crit", "b64", "zip", "cty")) if (members.containsKey(refused)) return false;
		Map<String, JsonValue> jwk = key.getMembers();
		for (String refused : List.of("d", "p", "q", "dp", "dq", "qi", "oth", "k", "x5c", "x5u", "jku")) if (jwk.containsKey(refused)) return false;
		if (jwk.containsKey("alg") && !"ES256".equals(text(jwk.get("alg")))) return false;
		if (jwk.containsKey("use") && !"sig".equals(text(jwk.get("use")))) return false;
		if (jwk.containsKey("key_ops") && !(jwk.get("key_ops") instanceof JsonArray operations
				&& operations.getElements().stream().anyMatch(operation -> "verify".equals(text(operation))))) return false;
		return "EC".equals(text(jwk.get("kty"))) && "P-256".equals(text(jwk.get("crv"))) && X.equals(text(jwk.get("x"))) && Y.equals(text(jwk.get("y")));
	}

	private static boolean fittingClaims(@Nullable JsonObject claims) {
		if (claims == null) return false;
		Map<String, JsonValue> members = claims.getMembers();
		String id = text(members.get("jti")), uri = text(members.get("htu"));
		if (id == null || id.isEmpty() || id.length() > 256 || uri == null || !sameTarget(PATH, uri)) return false;
		if (!"GET".equals(text(members.get("htm"))) || !ATH.equals(text(members.get("ath")))) return false;
		if (!(members.get("iat") instanceof JsonNumber issued)) return false;
		BigDecimal age = issued.getValue();
		// Compare before rounding, so that no huge exponent is expanded.
		if (age.compareTo(BigDecimal.valueOf(NOW.getEpochSecond() - 61)) < 0 || age.compareTo(BigDecimal.valueOf(NOW.getEpochSecond() + 61)) > 0) return false;
		return age.setScale(9, RoundingMode.FLOOR).subtract(BigDecimal.valueOf(NOW.getEpochSecond())).abs().compareTo(BigDecimal.valueOf(60)) <= 0;
	}

	private static boolean sameTarget(@NonNull String rawPath, @NonNull String htu) {
		Matcher uri = API_URI.matcher(htu);
		if (!rawPath.startsWith("/") || !uri.matches()) return false;
		String requested = comparable(rawPath), proven = comparable(uri.group(1).isEmpty() ? "/" : uri.group(1));
		return requested != null && requested.equals(proven);
	}

	private static @Nullable String comparable(@NonNull String path) {
		if (!RAW_PATH.matcher(path).matches()) return null;
		String result = ESCAPE.matcher(path).replaceAll(escape -> {
			String character = String.valueOf((char) Integer.parseInt(escape.group(1), 16));
			return character.matches("[A-Za-z0-9._~-]") ? character : escape.group().toUpperCase(Locale.ROOT);
		});
		return Arrays.stream(result.split("/", -1)).anyMatch(segment -> segment.matches("\\.\\.?")) ? null : result;
	}

	private static @Nullable String text(@Nullable JsonValue value) { return value instanceof JsonString string ? string.getValue() : null; }

	private static @Nullable JsonObject object(@NonNull String text) {
		try {
			return JsonCodec.parse(text.getBytes(StandardCharsets.UTF_8), JsonLimits.jose(8_192)) instanceof JsonObject object ? object : null;
		} catch (JsonParseException malformed) {
			return null;
		}
	}

	/** The first line and the rest, as Latin-1 text, with the placeholders filled in. */
	private static @NonNull String @NonNull [] lines(byte @NonNull [] input) {
		String text = new String(input, StandardCharsets.ISO_8859_1).replace("@TOKEN@", TOKEN).replace("@PROOF@", PROOF).replace("@JWK@", JWK)
				.replace("@X@", X).replace("@Y@", Y).replace("@ATH@", ATH);
		int end = text.indexOf('\n');
		return end < 0 ? new String[]{text, ""} : new String[]{text.substring(0, end), text.substring(end + 1)};
	}

	private static @NonNull DpopAccessTokenValidator validator() {
		return DpopAccessTokenValidator.withAccessTokenValidator(TOKENS).publicBaseUri(URI.create(BASE)).replayCache(InMemoryDpopReplayCache.fromLimit(2)).build();
	}

	private static @NonNull String sign(@NonNull String header, @NonNull String payload) {
		try {
			String input = encode(header.getBytes(StandardCharsets.UTF_8)) + "." + encode(payload.getBytes(StandardCharsets.UTF_8));
			Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format");
			signer.initSign(KEY.getPrivate());
			signer.update(input.getBytes(StandardCharsets.US_ASCII));
			return input + "." + encode(signer.sign());
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException(failure);
		}
	}

	private static @NonNull String hash(@NonNull String text) {
		try {
			return encode(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.US_ASCII)));
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException(failure);
		}
	}

	private static @NonNull String encode(byte @NonNull [] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }

	private static @NonNull String coordinate(@NonNull BigInteger value) {
		byte[] bytes = value.toByteArray(), result = new byte[32];
		int length = Math.min(bytes.length, 32);
		System.arraycopy(bytes, bytes.length - length, result, 32 - length, length);
		return encode(result);
	}

	private static @NonNull KeyPair key() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			return generator.generateKeyPair();
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException(failure);
		}
	}

	private static @NonNull StaticJwksSource keys() {
		return StaticJwksSource.fromJwks(((JwksParseResult.Succeeded) Jwks.fromJsonResult("{\"keys\":[" + JWK + "]}")).getJwks());
	}
}
