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

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests of {@link ProviderSamples} on a small directory of its own: every mistake in a sample or in the manifest is
 * reported.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSamplesTests {
	private static final String LINE = "{\"file\": \"discovery/sample.json\", \"provider\": \"Sample\", \"quirk\": \"None\", "
			+ "\"source\": \"https://provider.test/docs\", \"seen\": \"2026-12-16\", \"evidence\": \"live\", "
			+ "\"expected\": \"accepted\"}";
	private static final String SAMPLE = "{\"issuer\": \"https://idp.example\", \"email\": \"sample@example.com\"}";

	@TempDir
	private Path root;

	@Test
	void aSampleWithACompleteManifestLineHasNoProblem() throws IOException {
		assertEquals(List.of(), problems(SAMPLE, LINE));
	}

	@Test
	void aFileWithoutAManifestLineIsReported() throws IOException {
		Files.createDirectories(this.root.resolve("scim"));
		Files.writeString(this.root.resolve("scim/new.json"), "{}");
		assertEquals(List.of("scim/new.json: no manifest line"), problems(SAMPLE, LINE));
	}

	@Test
	void aManifestLineWithoutAFileIsReported() throws IOException {
		assertEquals(List.of("scim/gone.json: no such file"),
				problems(SAMPLE, LINE, LINE.replace("discovery/sample.json", "scim/gone.json")));
	}

	@Test
	void linesOutOfOrderOrRepeatedAreReported() throws IOException {
		assertEquals(List.of("discovery/sample.json: listed twice"), problems(SAMPLE, LINE, LINE));
		assertEquals(List.of("discovery/sample.json: the lines must be in file order", "scim/gone.json: no such file"),
				problems(SAMPLE, LINE.replace("discovery/sample.json", "scim/gone.json"), LINE));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> anInvalidManifestMemberIsReported() {
		String file = "discovery/sample.json: ";
		String outcome = "expected must be \"accepted\" or \"refused: \" and a reason";
		return Stream.of(
				List.of("\"None\"", "\" \"", file + "the provider and the quirk must not be empty"),
				List.of("https://provider.test/docs", "notes.txt", file + "the source must be a public https URL"),
				List.of("2026-12-16", "2026-13-16", file + "seen must be a date such as 2026-12-16"),
				List.of("\"live\"", "\"guessed\"", file + "evidence must be live or documented"),
				List.of("\"accepted\"", "\"refused: \"", file + outcome),
				List.of("\"accepted\"", "\"ACCEPTED\"", file + outcome)
		).map(change -> DynamicTest.dynamicTest(change.get(1), () -> assertEquals(List.of(change.get(2)),
				problems(SAMPLE, LINE.replace(change.get(0), change.get(1))))));
	}

	@Test
	void aMissingOrAdditionalManifestMemberIsReported() throws IOException {
		String problem = "discovery/sample.json: the members must be [file, provider, quirk, source, seen, evidence, expected]";
		assertEquals(List.of(problem, "discovery/sample.json: evidence must be live or documented"),
				problems(SAMPLE, LINE.replace("\"evidence\": \"live\", ", "")));
		assertEquals(List.of(problem), problems(SAMPLE, LINE.replace("\"file\"", "\"comment\": \"\", \"file\"")));
	}

	@Test
	void aSampleOutsideTheGroupDirectoriesIsReported() throws IOException {
		Files.createDirectories(this.root.resolve("other"));
		Files.writeString(this.root.resolve("other/sample.json"), "{}");
		assertEquals(List.of("other/sample.json: not a .json file in one of the directories " + ProviderSamples.GROUPS),
				problems(SAMPLE, LINE, LINE.replace("discovery/sample.json", "other/sample.json")));
	}

	@Test
	void aRealHostNameInASampleIsReported() throws IOException {
		assertEquals(List.of("discovery/sample.json: login.provider.test is not a host name reserved for examples",
						"discovery/sample.json: example.com.provider.test is not a host name reserved for examples"),
				problems("{\"issuer\": \"https://login.provider.test\", \"email\": \"sample@example.com.provider.test\"}", LINE));
	}

	@Test
	void aMemberThatNoTestReadsIsReported() {
		SampleObject sample = new SampleObject("sample", ProviderSamples.parse(
				"{\"used\": \"a\", \"forgotten\": \"b\", \"inner\": {\"used\": \"c\", \"forgotten\": \"d\"}}"));
		sample.getText("used");
		sample.getObject("inner").getText("used");
		assertEquals(List.of("sample.forgotten", "sample.inner.forgotten"), sample.getUnreadMembers());
		assertThrows(IllegalStateException.class, () -> sample.getText("missing"));
	}

	private @NonNull List<@NonNull String> problems(@NonNull String sample, @NonNull String @NonNull ... lines)
			throws IOException {
		Files.createDirectories(this.root.resolve("discovery"));
		Files.writeString(this.root.resolve("discovery/sample.json"), sample);
		Files.write(this.root.resolve("manifest.jsonl"), List.of(lines));
		return ProviderSamples.problems(this.root);
	}
}
