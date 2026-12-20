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
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;

import static java.util.Objects.requireNonNull;

/** Reads a platform's token file again for each request. No failure names the path. */
@ThreadSafe
final class ClientAssertionFile implements ClientAssertionProvider {
	private final @NonNull Path path;

	ClientAssertionFile(@NonNull Path path) { this.path = requireNonNull(path); }

	@Override public @NonNull String getClientAssertion(@NonNull Duration remainingBudget) {
		requireNonNull(remainingBudget);
		int limit = Limits.SUPPLIED_CLIENT_ASSERTION_SIZE.getDefaultIntValue();
		byte[] bytes;
		try {
			// Links are followed, because Kubernetes replaces a token by switching one. Opening a FIFO could block forever.
			if (!Files.isRegularFile(this.path)) throw unavailable();
			try (InputStream input = Files.newInputStream(this.path)) { bytes = input.readNBytes(limit + 1); }
		} catch (IOException | SecurityException unreadable) { throw unavailable(); }
		try {
			if (bytes.length > limit) throw unavailable();
			for (byte value : bytes)
				if (value < 0) throw unavailable();
			int length = bytes.length;
			if (length > 0 && bytes[length - 1] == '\n') length -= length > 1 && bytes[length - 2] == '\r' ? 2 : 1;
			// A writer may empty the file before it writes the next token, so nothing there yet is not a wrong token.
			if (length == 0) throw unavailable();
			return new String(bytes, 0, length, StandardCharsets.US_ASCII);
		} finally { Arrays.fill(bytes, (byte) 0); }
	}

	private static @NonNull OAuthConfigurationException unavailable() {
		return OAuthConfigurationException.fromSuppliedAssertion(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE);
	}

	@Override public @NonNull String toString() { return "ClientAssertionFile{path=<redacted>}"; }
}
