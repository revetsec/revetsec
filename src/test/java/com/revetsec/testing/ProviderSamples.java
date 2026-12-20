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
package com.revetsec.testing;

import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The provider samples under {@code src/test/resources/provider-samples/}: small message shapes that real providers
 * send, with synthetic hosts, identifiers and keys. {@code manifest.jsonl} has one line for each sample file and says
 * what Revetsec must do with it. {@code docs/provider-samples.md} describes the files and how to add one.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class ProviderSamples {
	/**
	 * The time of every test that reads a sample: 1797422400 as a JSON Web Token time.
	 */
	public static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-16T12:00:00Z"), ZoneOffset.UTC);

	/**
	 * The outcome of a sample that Revetsec must accept. Any other outcome starts with {@value #REFUSED}.
	 */
	public static final String ACCEPTED = "accepted";

	/**
	 * The start of the outcome of a sample that Revetsec must refuse. The reason follows.
	 */
	public static final String REFUSED = "refused: ";

	/**
	 * The groups, one directory each. Each has one test, which drives the API that reads its kind of message.
	 */
	static final List<String> GROUPS = List.of("access-tokens", "device-polling", "discovery", "id-tokens", "key-sets",
			"saml", "scim", "token-responses", "webauthn");

	private static final String MANIFEST = "manifest.jsonl";
	private static final List<String> COLUMNS =
			List.of("file", "provider", "quirk", "source", "seen", "evidence", "expected");
	private static final Pattern SAMPLE_FILE = Pattern.compile("[a-z0-9-]+/[a-z0-9-]+\\.json");
	private static final Pattern HOST = Pattern.compile("(?:https?://|@)([A-Za-z0-9.-]+)");
	private static final Pattern EXAMPLE_HOST = Pattern.compile("(?:[a-z0-9-]+\\.)*example(?:\\.(?:com|net|org))?");
	// A schema name that Microsoft Entra ID sends, which happens to be a URL. Nothing fetches it.
	private static final String ENTRA_GROUP_SCHEMA = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
	private static final JsonLimits LIMITS = JsonLimits.protocolDocument(1_048_576);

	private ProviderSamples() {
		// Static helpers only.
	}

	/**
	 * Feeds one sample to the API under test.
	 */
	@FunctionalInterface
	public interface Check {
		/**
		 * Drives the API and checks what the sample itself expects.
		 *
		 * @param sample the sample file's content
		 * @return {@link #ACCEPTED}, or {@link #REFUSED} followed by the reason
		 * @throws Exception if the check fails
		 */
		@NonNull String run(@NonNull SampleObject sample) throws Exception;
	}

	/**
	 * The tests of a group: one for its manifest lines and files, then one for each sample.
	 *
	 * @param group the group's directory
	 * @param check how the group's samples are used
	 * @return the tests, in manifest order
	 */
	public static @NonNull Stream<@NonNull DynamicTest> tests(@NonNull String group, @NonNull Check check) {
		requireNonNull(check);
		Path root = root();
		List<DynamicTest> tests = new ArrayList<>();
		tests.add(DynamicTest.dynamicTest("manifest and files agree", () -> assertEquals(List.of(), problems(root))));
		for (Map<String, String> line : manifest(root)) {
			String file = line.getOrDefault("file", "");
			if (file.startsWith(requireNonNull(group) + "/"))
				tests.add(DynamicTest.dynamicTest(file + ": " + line.get("quirk"), () -> {
					SampleObject sample = new SampleObject(file, parse(Files.readString(root.resolve(file))));
					assertEquals(line.get("expected"), check.run(sample), line.get("provider"));
					assertEquals(List.of(), sample.getUnreadMembers(), "members that the test did not use");
				}));
		}
		return tests.stream();
	}

	/**
	 * Every way in which a sample directory breaks the rules: a file without a manifest line or a line without a file,
	 * an incomplete line, and a host name that is not reserved for examples.
	 */
	static @NonNull List<@NonNull String> problems(@NonNull Path root) throws IOException {
		List<String> problems = new ArrayList<>();
		Set<String> listed = new TreeSet<>();
		String previous = "";
		for (Map<String, String> line : manifest(root)) {
			String file = line.getOrDefault("file", "");
			if (!List.copyOf(line.keySet()).equals(COLUMNS))
				problems.add(file + ": the members must be " + COLUMNS);
			if (!listed.add(file))
				problems.add(file + ": listed twice");
			else if (file.compareTo(previous) < 0)
				problems.add(file + ": the lines must be in file order");
			previous = file;
			if (!SAMPLE_FILE.matcher(file).matches() || !GROUPS.contains(file.substring(0, file.indexOf('/'))))
				problems.add(file + ": not a .json file in one of the directories " + GROUPS);
			if (line.getOrDefault("provider", "").isBlank() || line.getOrDefault("quirk", "").isBlank())
				problems.add(file + ": the provider and the quirk must not be empty");
			if (!line.getOrDefault("source", "").startsWith("https://"))
				problems.add(file + ": the source must be a public https URL");
			if (!isDate(line.getOrDefault("seen", "")))
				problems.add(file + ": seen must be a date such as 2026-12-16");
			if (!Set.of("live", "documented").contains(line.getOrDefault("evidence", "")))
				problems.add(file + ": evidence must be live or documented");
			String expected = line.getOrDefault("expected", "");
			if (!expected.equals(ACCEPTED) && !(expected.startsWith(REFUSED) && expected.length() > REFUSED.length()))
				problems.add(file + ": expected must be \"" + ACCEPTED + "\" or \"" + REFUSED + "\" and a reason");
		}

		Set<String> present = new TreeSet<>();
		try (Stream<Path> paths = Files.walk(root)) {
			for (Path path : paths.filter(Files::isRegularFile).toList())
				present.add(root.relativize(path).toString().replace('\\', '/'));
		}
		present.remove(MANIFEST);
		for (String file : present) {
			if (!listed.contains(file))
				problems.add(file + ": no manifest line");
			Matcher host = HOST.matcher(Files.readString(root.resolve(file)).replace(ENTRA_GROUP_SCHEMA, ""));
			while (host.find())
				if (!EXAMPLE_HOST.matcher(host.group(1)).matches())
					problems.add(file + ": " + host.group(1) + " is not a host name reserved for examples");
		}
		for (String file : listed)
			if (!present.contains(file))
				problems.add(file + ": no such file");
		return problems;
	}

	private static @NonNull List<@NonNull Map<@NonNull String, @NonNull String>> manifest(@NonNull Path root) {
		List<Map<String, String>> lines = new ArrayList<>();
		try {
			for (String line : Files.readAllLines(root.resolve(MANIFEST), StandardCharsets.UTF_8)) {
				Map<String, String> values = new LinkedHashMap<>();
				parse(line).getMembers().forEach((name, value) -> values.put(name, ((JsonString) value).getValue()));
				lines.add(values);
			}
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		return lines;
	}

	static @NonNull JsonObject parse(@NonNull String text) {
		try {
			return (JsonObject) JsonCodec.parse(text.getBytes(StandardCharsets.UTF_8), LIMITS);
		} catch (JsonParseException e) {
			throw new IllegalStateException("Not a JSON object: " + text, e);
		}
	}

	private static boolean isDate(@NonNull String text) {
		try {
			LocalDate.parse(text);
			return true;
		} catch (DateTimeException e) {
			return false;
		}
	}

	/**
	 * The sample directory of the checkout that these classes were built from, so a build copy of a deleted file
	 * cannot hide a problem.
	 */
	private static @NonNull Path root() {
		try {
			Path testClasses = Path.of(ProviderSamples.class.getProtectionDomain().getCodeSource().getLocation().toURI());
			// target/test-classes, then target, then the module.
			Path source = testClasses.resolve("../../src/test/resources/provider-samples").normalize();
			if (Files.isDirectory(source))
				return source;
			return Path.of(requireNonNull(ProviderSamples.class.getResource("/provider-samples")).toURI());
		} catch (URISyntaxException e) {
			throw new IllegalStateException(e);
		}
	}
}
