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

import com.revetsec.internal.jose.JwtValidationAccess;

/**
 * The control for dpop-bound-token-caller (INV-O13): the one file that may handle a token whose cnf nobody has compared.
 */
final class DpopAccessTokenValidator {
	static String validateForIssuer(String compact) { return compact; }
	String validate(JwtAccessTokenValidator jwt, TokenIntrospectionClient introspection, JwtValidationAccess.Operations operations) {
		return jwt.validateDpopBound(operations).requireBoundTo("a")
				+ introspection.validateDpopBound(new IntrospectionResponse()).requireBoundTo("b");
	}
}
