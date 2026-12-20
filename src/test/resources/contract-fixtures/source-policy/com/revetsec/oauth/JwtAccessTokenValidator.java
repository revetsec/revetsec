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
 * A control for dpop-confirmation-release (INV-O13): this validator may ask for a token whose cnf nobody has compared.
 * Its own method is what dpop-bound-token-caller finds.
 */
final class JwtAccessTokenValidator {
	DpopBoundAccessToken validateDpopBound(JwtValidationAccess.Operations operations) {
		operations.validateDpopBound("token");
		return new DpopBoundAccessToken();
	}

	String validate(JwtValidationAccess.Operations operations) {
		return operations.validatePrepared("token");
	}
}
