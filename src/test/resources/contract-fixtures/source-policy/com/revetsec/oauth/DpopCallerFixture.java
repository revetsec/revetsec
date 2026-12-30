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

import com.revetsec.internal.jose.JwtClaimsPolicy;
import com.revetsec.internal.jose.JwtProcessor;
import com.revetsec.internal.jose.JwtValidationAccess;

import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Seeded violations of the three DPoP rules (INV-O13), in the package of the exempt files, because each exemption is the
 * file's. In controls(), the bearer form of each operation is not reported.
 */
final class DpopCallerFixture {
	void seeded(JwtAccessTokenValidator jwt, TokenIntrospectionClient introspection, IntrospectionResponse response,
			JwtValidationAccess.Operations operations, JwtClaimsPolicy policy) {
		DpopBoundAccessToken signed = jwt.validateDpopBound(operations);
		Function<IntrospectionResponse, DpopBoundAccessToken> opaque = introspection::validateDpopBound;
		String released = signed.requireBoundTo("not the proof's key");
		String compact = operations.validateDpopBound("token");
		JwtClaimsPolicy weaker = policy.forDpopBinding();
		Supplier<DpopBoundAccessToken> unchecked = response::validateDpopBound;
		String selfSigned = JwtProcessor.verifyWithEmbeddedKey("token");
		Function<String, String> verifier = JwtProcessor::verifyWithEmbeddedKey;
		String retained = operations.validateIssuerStatus("token");
		Function<com.revetsec.internal.oauth.OidcTransactionAccess.Operations, String> proof = a -> a.validateIssuerProof("token");
		Function<String, String> release = DpopAccessTokenValidator::validateForIssuer;
	}

	void controls(JwtAccessTokenValidator jwt, IntrospectionResponse response, JwtValidationAccess.Operations operations,
			JwtClaimsPolicy policy) {
		String signed = jwt.validate(operations);
		String opaque = response.validate();
		String compact = operations.validatePrepared("token");
		JwtClaimsPolicy revocation = policy.forIssuerRevocation();
		String prepared = JwtProcessor.prepare("token");
	}
}
