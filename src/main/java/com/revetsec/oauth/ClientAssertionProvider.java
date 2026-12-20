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

import com.google.errorprone.annotations.CheckReturnValue;
import java.nio.file.Path;
import java.time.Duration;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;

/**
 * Supplies a client assertion that a platform such as Kubernetes or GitHub Actions issued to this workload, for
 * {@link ClientAuthentication#fromClientAssertion}. Implementations must be thread-safe, because one client is shared
 * between threads.
 * <p>
 * An assertion is a credential: whoever holds it can act as this workload until it expires. Never log it.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public interface ClientAssertionProvider {
	/**
	 * Returns the current assertion. It is called once for each request that authenticates the client, on the thread of
	 * the caller, and never when a client is built or a cached token is returned.
	 * <p>
	 * Return within {@code remainingBudget} and respond to interruption. Revetsec cannot stop a late callback, but it
	 * discards the result. Any exception, or {@code null}, fails the request with
	 * {@link OAuthException.Reason#CLIENT_ASSERTION_UNAVAILABLE}. Its message and cause are dropped because they may
	 * contain the assertion, so report the cause here if you need it.
	 *
	 * @param remainingBudget the positive time left in the operation that needs the assertion
	 * @return the signed JWT in compact form, exactly as the platform issued it
	 * @since 1.2.0
	 */
	@NonNull String getClientAssertion(@NonNull Duration remainingBudget);

	/**
	 * Reads the assertion from a file, such as a Kubernetes projected service account token. The file is read again for
	 * each request, so a token that the platform replaces is picked up by itself. Creating the provider reads nothing.
	 * <p>
	 * The path must name a regular file of at most 64 KiB, directly or through symbolic links. One line ending at the end
	 * of the file is removed. A missing, unreadable or empty file fails the request with
	 * {@link OAuthException.Reason#CLIENT_ASSERTION_UNAVAILABLE}, and a later request reads it again.
	 * <p>
	 * Protect the file like a private key: who can write it chooses the identity this client presents. A process that
	 * writes it must write a new file and rename it over the old one, because a token that is only partly written is
	 * refused as {@link OAuthException.Reason#CLIENT_ASSERTION_MALFORMED}.
	 *
	 * @param path the token file
	 * @return a thread-safe provider
	 * @since 1.2.0
	 */
	@CheckReturnValue
	static @NonNull ClientAssertionProvider fromFile(@NonNull Path path) { return new ClientAssertionFile(path); }
}
