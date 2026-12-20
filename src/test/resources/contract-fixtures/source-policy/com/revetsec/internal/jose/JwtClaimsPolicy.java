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

package com.revetsec.internal.jose;

/**
 * Stands in for the real policy, so that dpop-confirmation-release (INV-O13) has a method to find.
 */
public final class JwtClaimsPolicy {
	public JwtClaimsPolicy forDpopBinding() {
		return this;
	}

	public JwtClaimsPolicy forIssuerRevocation() {
		return this;
	}
}
