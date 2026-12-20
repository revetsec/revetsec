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

import com.revetsec.internal.Limits;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.jose.CompactJws;
import com.revetsec.internal.jose.CompactJwsParser;
import com.revetsec.internal.jose.JoseFailure;
import com.revetsec.internal.jose.JwtClaimsReader;
import com.revetsec.internal.jose.RegisteredClaims;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.oauth.OAuthClock;
import java.time.Instant;
import java.util.List;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;

/**
 * A client assertion that a platform issued to this workload. It is requested once for each POST, after the endpoint
 * checks shared with signed assertions, and is neither cached nor repeated. The local checks have no key to verify the
 * assertion with: they can only refuse to send it, and the authorization server decides whether it is genuine.
 * Its issuer and subject are not checked, because they name the platform and the workload, not this client.
 */
@Immutable
record SuppliedClientAssertion(@NonNull String value, @NonNull Instant expires) implements ClientAssertion {
	static @NonNull SuppliedClientAssertion prepare(@NonNull ClientAuthentication authentication,
			@NonNull ResourceServerMetadata target, @NonNull OAuthEndpoint role, OAuthClient.@NonNull ResourceSettings settings,
			@NonNull Deadline deadline) {
		ClientAssertionPreparation.checkActive(deadline);
		// The advertised signing algorithms describe registered clients' own keys, so they say nothing about a platform's.
		ClientAssertionPreparation.requireEndpoint(target, role, settings);
		ClientAssertionPreparation.checkActive(deadline);
		String value;
		try {
			value = authentication.assertionProvider().getClientAssertion(deadline.remaining());
		} catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable unavailable) {
			ClientAssertionPreparation.checkActive(deadline);
			throw failure(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE);
		}
		ClientAssertionPreparation.checkActive(deadline);
		if (value == null) throw failure(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE);

		RegisteredClaims claims = claims(value);
		Instant expires = claims.expiresAt();
		if (expires == null) throw failure(OAuthException.Reason.CLIENT_ASSERTION_MALFORMED);
		if (!claims.audiences().equals(List.of(authentication.suppliedAssertionAudience())))
			throw failure(OAuthException.Reason.CLIENT_ASSERTION_AUDIENCE_MISMATCH);
		SuppliedClientAssertion assertion = new SuppliedClientAssertion(value, expires);
		ClientAssertionPreparation.checkReady(assertion, settings.clock(), deadline);
		return assertion;
	}

	private static @NonNull RegisteredClaims claims(@NonNull String value) {
		int limit = Limits.SUPPLIED_CLIENT_ASSERTION_SIZE.getDefaultIntValue();
		try {
			CompactJws parsed = CompactJwsParser.parse(value, limit);
			if (parsed.getSignature().length == 0) throw failure(OAuthException.Reason.CLIENT_ASSERTION_MALFORMED);
			return JwtClaimsReader.read(parsed.getPayload(), JsonLimits.jose(limit));
		} catch (JoseFailure malformed) {
			throw failure(OAuthException.Reason.CLIENT_ASSERTION_MALFORMED);
		}
	}

	@Override public void requireFresh(@NonNull Instant now) {
		if (!now.isBefore(this.expires)) throw failure(OAuthException.Reason.CLIENT_ASSERTION_EXPIRED);
	}

	private static @NonNull OAuthConfigurationException failure(OAuthException.@NonNull Reason reason) {
		return OAuthConfigurationException.fromSuppliedAssertion(reason);
	}

	@Override public @NonNull String toString() { return "SuppliedClientAssertion{assertion=<redacted>}"; }
}
