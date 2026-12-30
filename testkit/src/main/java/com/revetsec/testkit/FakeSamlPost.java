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

import com.google.errorprone.annotations.CheckReturnValue;
import javax.annotation.concurrent.Immutable;
import org.jspecify.annotations.NonNull;
import java.net.URI;

/** An unsent HTTP POST for the configured ACS. The form may contain personal information.
 * @since 1.3.0
 */
@Immutable
public final class FakeSamlPost {
	private final @NonNull URI destination;
	private final byte @NonNull [] body;
	FakeSamlPost(@NonNull URI destination, byte @NonNull [] body) {
		this.destination = destination;
		this.body = body.clone();
	}

	/** Returns the configured assertion consumer service URL.
	 * @return the configured assertion consumer service URL
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull URI getDestination() { return this.destination; }

	/** Returns the HTTP form content type.
	 * @return the HTTP form content type
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull String getContentType() { return "application/x-www-form-urlencoded"; }

	/** Returns a defensive copy of the form containing test personal data.
	 * @return a defensive copy of the form containing test personal data
	 * @since 1.3.0
	 */
	@CheckReturnValue public byte @NonNull [] toHttpBodyWithPersonalData() { return this.body.clone(); }

	/** Returns a fixed description without input values.
	 * @return redacted description
	 * @since 1.3.0
	 */
	@Override public final @NonNull String toString() { return "FakeSamlPost{<redacted>}"; }
}
