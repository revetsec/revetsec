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

import com.revetsec.testing.TestHttpsServer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static com.revetsec.oauth.WorkloadFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

/** The file source for a supplied client assertion: rotation, trimming, bounds and failures that name no path. */
final class ClientAssertionProviderFileTests {
	private static final Duration BUDGET = Duration.ofSeconds(1);

	@Test void aReplacedFileIsUsedByTheNextRequest(@TempDir @NonNull Path directory) throws Exception {
		Path file = directory.resolve("token");
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(file);
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, TOKENS);
			OAuthClient client = client(metadata(server).build(), ClientAuthentication.fromClientAssertion(provider, AUDIENCE)).build();
			for (int second : List.of(1, 2)) {
				String current = assertion(NOW.plusSeconds(second));
				Files.writeString(file, current + "\n");
				assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(noOptions()));
				assertEquals(List.of(current), form(server, "/token").getValues("client_assertion"));
			}
		}
	}

	// Kubernetes writes each token to a new directory, then moves a link. The path the application knows never changes.
	@Test void aSwitchedLinkIsFollowed(@TempDir @NonNull Path directory) throws Exception {
		for (String version : List.of("first", "second")) {
			Files.createDirectory(directory.resolve(version));
			Files.writeString(directory.resolve(version).resolve("token"), version);
		}
		Path data = directory.resolve("..data");
		Files.createSymbolicLink(data, Path.of("first"));
		Files.createSymbolicLink(directory.resolve("token"), Path.of("..data", "token"));
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(directory.resolve("token"));
		assertEquals("first", provider.getClientAssertion(BUDGET));
		Path replacement = Files.createSymbolicLink(directory.resolve("..data_tmp"), Path.of("second"));
		Files.move(replacement, data, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
		assertEquals("second", provider.getClientAssertion(BUDGET));
	}

	@Test void exactlyOneFinalLineEndingIsRemoved(@TempDir @NonNull Path directory) throws Exception {
		Path file = directory.resolve("token");
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(file);
		Map<String, String> cases = new LinkedHashMap<>();
		cases.put("a.b.c", "a.b.c");
		cases.put("a.b.c\n", "a.b.c");
		cases.put("a.b.c\r\n", "a.b.c");
		cases.put("a.b.c\n\n", "a.b.c\n");
		cases.put("a.b.c\r", "a.b.c\r");
		cases.put("\na.b.c", "\na.b.c");
		cases.put(" a.b.c ", " a.b.c ");
		cases.put("\n\n", "\n");
		for (Map.Entry<String, String> entry : cases.entrySet()) {
			Files.writeString(file, entry.getKey());
			assertEquals(entry.getValue(), provider.getClientAssertion(BUDGET));
		}
	}

	// A writer that empties the file and then fills it passes through these states, so they must not look like a wrong token.
	@Test void anEmptyFileIsUnavailableUntilTheTokenIsWritten(@TempDir @NonNull Path directory) throws Exception {
		Path file = directory.resolve("TEST-ONLY-token");
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(file);
		for (String empty : List.of("", "\n", "\r\n")) {
			Files.writeString(file, empty);
			assertUnavailable(provider, file);
		}
		Files.writeString(file, "a.b.c\n");
		assertEquals("a.b.c", provider.getClientAssertion(BUDGET));
	}

	@Test void theSizeLimitIsExact(@TempDir @NonNull Path directory) throws Exception {
		Path file = directory.resolve("token");
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(file);
		Files.writeString(file, "x".repeat(65_536));
		assertEquals(65_536, provider.getClientAssertion(BUDGET).length());
		Files.writeString(file, "x".repeat(65_537));
		assertUnavailable(provider, file);
	}

	@Test void anUnreadableFileFailsWithoutNamingIt(@TempDir @NonNull Path directory) throws Exception {
		Path missing = directory.resolve("TEST-ONLY-missing");
		assertUnavailable(ClientAssertionProvider.fromFile(missing), missing);
		assertUnavailable(ClientAssertionProvider.fromFile(directory), directory);
		Path binary = directory.resolve("binary");
		Files.write(binary, "a.b.\u00e9".getBytes(StandardCharsets.UTF_8));
		assertUnavailable(ClientAssertionProvider.fromFile(binary), binary);
	}

	// Opening a pipe that nobody writes to never returns, whatever the remaining budget is.
	@Test void aPipeIsRefusedWithoutBeingOpened(@TempDir @NonNull Path directory) throws Exception {
		Path command = Path.of("/usr/bin/mkfifo");
		if (!Files.isExecutable(command)) return;
		Path pipe = directory.resolve("TEST-ONLY-pipe");
		assertEquals(0, new ProcessBuilder(command.toString(), pipe.toString()).start().waitFor());
		assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertUnavailable(ClientAssertionProvider.fromFile(pipe), pipe));
	}

	@SuppressWarnings("NullAway") // Deliberately violates required-null contracts.
	@Test void creatingAProviderReadsNothingAndItsTextNamesNoFile(@TempDir @NonNull Path directory) throws Exception {
		Path file = directory.resolve("token");
		ClientAssertionProvider provider = ClientAssertionProvider.fromFile(file);
		Files.writeString(file, "later");
		assertEquals("later", provider.getClientAssertion(BUDGET));
		assertEquals("ClientAssertionFile{path=<redacted>}", provider.toString());
		assertThrows(NullPointerException.class, () -> ClientAssertionProvider.fromFile(null));
		assertThrows(NullPointerException.class, () -> provider.getClientAssertion(null));
	}

	private static void assertUnavailable(@NonNull ClientAssertionProvider provider, @NonNull Path path) {
		OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class, () -> provider.getClientAssertion(BUDGET));
		assertEquals(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE, failure.getReason());
		assertNull(failure.getCause());
		assertEquals(0, failure.getSuppressed().length);
		assertFalse(failure.toString().contains(path.getFileName().toString()));
	}
}
