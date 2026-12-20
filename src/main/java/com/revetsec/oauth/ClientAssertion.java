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

import java.time.Instant;
import org.jspecify.annotations.NonNull;

/** One assertion ready to send. A signed and a supplied assertion report an expiry by submission differently. */
sealed interface ClientAssertion permits ClientAssertionPreparation.Prepared, SuppliedClientAssertion {
	@NonNull String value();
	/** Checks the assertion's time again, immediately before the request that carries it is submitted. */
	void requireFresh(@NonNull Instant now);
}
