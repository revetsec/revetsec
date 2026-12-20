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
package com.revetsec.oauth.server;

import com.revetsec.json.JsonObject;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.assertion;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.proof;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.INVALID_GRANT;
import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.REFRESH_REUSE;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CONSUMED_ASSERTION;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.GRANT;
import static org.junit.jupiter.api.Assertions.*;

/**
 * An assertion that authenticates a client works once. These tests check the rule that every endpoint inherits from the store
 * coordinator.
 */
final class OAuthOneUseAssertionTests {
	private final @NonNull OAuthIssuerEngineFixture issuer = new OAuthIssuerEngineFixture();
	OAuthOneUseAssertionTests() { }
	private static byte @NonNull [] bytes(@NonNull String text) { return text.getBytes(StandardCharsets.UTF_8); }
	private static void fails(OAuthServerAdmissionFailure.@NonNull Reason reason, @NonNull Executable call) {
		assertEquals(reason, assertThrows(OAuthServerAdmissionFailure.class, call).reason());
	}
	private static @NonNull OAuthOneUseAssertion named(OAuthOneUseAssertion.@NonNull Purpose purpose, @NonNull String @NonNull ... parts) {
		byte[][] identity = new byte[parts.length][]; for (int i = 0; i < parts.length; i++) identity[i] = bytes(parts[i]);
		return OAuthOneUseAssertion.fromIdentity(purpose, NOW.plusSeconds(90), NOW.plusSeconds(100), identity);
	}

	@Test void addressCoversThePurposeAndTheLengthOfEachPart() {
		var client = OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION; var identity = OAuthOneUseAssertion.Purpose.IDENTITY_ASSERTION;
		// SHA-256 over the label and each part, each after its length in four bytes, calculated outside this library.
		assertEquals("arGq0jZSA4C4Rb4ELESdmO7dFrb81uR3ZfKyVsoKhBM", named(client, "client", "jti").id());
		assertEquals("9Q6pGnEYasFU8PZ4ioOyIavucOoU3u1k_n03wFOfYVo", named(identity, "client", "jti").id());
		assertEquals(6, Set.of(named(client, "client", "jti").id(), named(identity, "client", "jti").id(), named(client, "clientj", "ti").id(),
				named(client, "jti", "client").id(), named(client, "client", "jti", "").id(), named(client, "clientjti").id()).size());
		assertThrows(IllegalArgumentException.class, () -> named(client));
		// The proof must outlive the assertion, or the assertion would work again at its very end.
		for (Instant retain : List.of(NOW, NOW.minusSeconds(1)))
			assertThrows(IllegalArgumentException.class, () -> OAuthOneUseAssertion.fromIdentity(client, NOW, retain, bytes("client")));
		assertEquals("OAuthOneUseAssertion{<redacted>}", named(client, "client").toString());
	}
	@Test void proofOfUseIsWrittenWithTheGrantAndNamesNobody() {
		String assertion = assertion(1); OAuthOneUseAssertion used = proof(assertion);
		this.issuer.redeem(this.issuer.code(), assertion);
		OAuthStoreTransaction commit = java.util.Objects.requireNonNull(this.issuer.store.lastTransaction);
		assertEquals(5, commit.getMutations().size()); // Code, grant, access token, refresh token and the proof.
		OAuthStoreEntry proof = this.issuer.entries(CONSUMED_ASSERTION).get(0);
		assertTrue(commit.getConditions().stream().anyMatch(condition -> condition.getKey().equals(proof.getKey()) && condition.getExpectedVersion().isEmpty()));
		assertTrue(proof.getKey().getStorageKey().endsWith(":" + used.id())); assertEquals(used.retain(), proof.getRetainUntil());
		assertEquals(Map.of("schema", "1", "id", '"' + used.id() + '"', "purpose", "\"client_authentication\"", "expires", Long.toString(used.expires().getEpochSecond()),
				"retain", Long.toString(used.retain().getEpochSecond())), members(IssuerTestRecords.open(this.issuer.codec, proof, this.issuer.clock)));
	}
	private static @NonNull Map<@NonNull String, @NonNull String> members(@NonNull JsonObject json) {
		Map<String, String> members = new java.util.HashMap<>(); json.getMembers().forEach((name, value) -> members.put(name, value.toJson())); return members;
	}
	@Test void capturedCodeRequestSentTwiceLeavesTheGrantAlone() {
		String code = this.issuer.code(); JsonObject tokens = this.issuer.redeem(code, assertion(1));
		Map<OAuthStoreKey, OAuthStoreEntry> before = this.issuer.snapshot(); int commits = this.issuer.store.commits;
		fails(INVALID_CLIENT, () -> this.issuer.redeem(code, assertion(1)));
		assertEquals(before, this.issuer.snapshot()); assertEquals(commits, this.issuer.store.commits);
		this.issuer.validate(text(tokens, "access_token"));
		// The client itself, with a new assertion, still ends the grant when it sends a used code again.
		fails(INVALID_GRANT, () -> this.issuer.redeem(code, assertion(2)));
		assertEquals("REVOKED", this.issuer.record(GRANT).text("status")); assertEquals(2, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void capturedRefreshRequestSentTwiceLeavesTheGrantAlone() {
		String first = text(this.issuer.redeem(this.issuer.code(), assertion(1)), "refresh_token");
		String second = text(this.issuer.rotate(first, assertion(2)), "refresh_token");
		assertEquals(5, java.util.Objects.requireNonNull(this.issuer.store.lastTransaction).getMutations().size());
		Map<OAuthStoreKey, OAuthStoreEntry> before = this.issuer.snapshot(); int commits = this.issuer.store.commits;
		fails(INVALID_CLIENT, () -> this.issuer.rotate(first, assertion(2)));
		assertEquals(before, this.issuer.snapshot()); assertEquals(commits, this.issuer.store.commits);
		this.issuer.rotate(second, assertion(3));
		// Reuse of a spent refresh token with a fresh assertion is still detected, and that answer uses its assertion up too.
		fails(REFRESH_REUSE, () -> this.issuer.rotate(first, assertion(4)));
		assertEquals("REVOKED", this.issuer.record(GRANT).text("status")); assertEquals(4, this.issuer.entries(CONSUMED_ASSERTION).size());
		fails(INVALID_CLIENT, () -> this.issuer.rotate(first, assertion(4)));
	}
	@Test void capturedRevocationRequestCannotBeSentAgain() {
		String token = text(this.issuer.redeem(this.issuer.code(), null), "access_token");
		this.issuer.revoke(token, assertion(1)); assertEquals("REVOKED", this.issuer.record(GRANT).text("status"));
		Map<OAuthStoreKey, OAuthStoreEntry> before = this.issuer.snapshot();
		fails(INVALID_CLIENT, () -> this.issuer.revoke(token, assertion(1))); assertEquals(before, this.issuer.snapshot());
	}
	@Test void capturedClientCredentialsRequestCannotBeSentAgain() {
		this.issuer.machine(); String token = text(this.issuer.issue(assertion(1)), "access_token");
		OAuthStoreTransaction commit = java.util.Objects.requireNonNull(this.issuer.store.lastTransaction);
		assertEquals(Set.of(CLIENT_ACCESS_TOKEN, CONSUMED_ASSERTION), Set.copyOf(commit.getMutations().stream().map(mutation -> mutation.getKey().getKind()).toList()));
		Map<OAuthStoreKey, OAuthStoreEntry> before = this.issuer.snapshot(); int commits = this.issuer.store.commits;
		fails(INVALID_CLIENT, () -> this.issuer.issue(assertion(1)));
		assertEquals(before, this.issuer.snapshot()); assertEquals(commits, this.issuer.store.commits);
		// A conflict starts over with the same assertion, and two requests that race with it have one winner.
		this.issuer.store.conflicts = 2; this.issuer.issue(assertion(2)); assertEquals(2, this.issuer.entries(CLIENT_ACCESS_TOKEN).size());
		this.issuer.store.beforeCommit = () -> this.issuer.issue(assertion(3)); fails(INVALID_CLIENT, () -> this.issuer.issue(assertion(3)));
		assertEquals(3, this.issuer.entries(CLIENT_ACCESS_TOKEN).size()); assertEquals(3, this.issuer.entries(CONSUMED_ASSERTION).size());
		// Ending a token uses its assertion up in the same way.
		this.issuer.revoke(token, assertion(4)); fails(INVALID_CLIENT, () -> this.issuer.revoke(token, assertion(4)));
		assertEquals(4, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void oneAssertionCannotServeTwoDifferentRequests() {
		String refresh = text(this.issuer.redeem(this.issuer.code(), assertion(1)), "refresh_token");
		fails(INVALID_CLIENT, () -> this.issuer.rotate(refresh, assertion(1)));
		fails(INVALID_CLIENT, () -> this.issuer.revoke(refresh, assertion(1)));
		assertEquals("ACTIVE", this.issuer.record(GRANT).text("status"));
	}
	@Test void assertionThatEndedByTheStoreClockIsRefusedBeforeAnythingIsRead() {
		String code = this.issuer.code();
		this.issuer.store.authorityNow = NOW.plusSeconds(80); this.issuer.redeem(this.issuer.code(), assertion(1));
		this.issuer.store.authorityNow = NOW.plusSeconds(90).minusNanos(1);
		this.issuer.coordinator.begin(OAuthIssuerEngineFixture.deadline(), proof(assertion(2)));
		this.issuer.store.authorityNow = NOW.plusSeconds(90); int reads = this.issuer.store.reads;
		fails(INVALID_CLIENT, () -> this.issuer.redeem(code, assertion(2)));
		assertEquals(reads + 2, this.issuer.store.reads); // The issuer record and the proof.
		assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void lateRevocationDoesNotUseAnExpiredAssertionOrEndTheGrant() {
		String token = text(this.issuer.redeem(this.issuer.code(), null), "access_token");
		this.issuer.store.beforeCommit = () -> this.issuer.store.authorityNow = NOW.plusSeconds(90);
		fails(INVALID_CLIENT, () -> this.issuer.revoke(token, assertion(1)));
		assertEquals("ACTIVE", this.issuer.record(GRANT).text("status"));
		assertTrue(this.issuer.entries(CONSUMED_ASSERTION).isEmpty());
	}
	/** The assertion must be valid at the commit, which uses it up. A withheld result would make the client repeat a spent refresh token. */
	@Test void aResultThatWasCommittedInTimeIsReleasedAlthoughTheAssertionEndsNow() {
		Instant end = NOW.plusSeconds(90); String code = this.issuer.code(), spare = text(this.issuer.redeem(this.issuer.code(), null), "access_token");
		Runnable endsAfterCommit = () -> this.issuer.store.afterCommit = () -> this.issuer.store.authorityNow = this.issuer.store.authorityNow.plusNanos(2);
		this.issuer.store.authorityNow = end.minusNanos(1); endsAfterCommit.run();
		String refresh = text(this.issuer.redeem(code, assertion(1)), "refresh_token"); assertEquals(end.plusNanos(1), this.issuer.store.authorityNow);
		for (int i = 2; i < 5; i++) {
			Instant next = end.plusSeconds(i);
			String assertion = ClientAssertionFixture.from("client", ISSUER, NOW).jti("late-" + i).expires(next).signed();
			this.issuer.store.authorityNow = next.minusNanos(1); endsAfterCommit.run();
			switch (i) {
				case 2 -> refresh = text(this.issuer.rotate(refresh, assertion), "refresh_token");
				case 3 -> this.issuer.revoke(spare, assertion);
				default -> { this.issuer.machine(); text(this.issuer.issue(assertion), "access_token"); }
			}
			assertEquals(next.plusNanos(1), this.issuer.store.authorityNow);
			assertEquals(next.plusSeconds(60 + 60), this.issuer.entries(CONSUMED_ASSERTION).get(i - 1).getRetainUntil());
		}
	}
	/** The client learns which of the two ended. */
	@Test void aCodeThatEndsBeforeTheAssertionIsNotAFailureOfTheClient() {
		Instant end = NOW.plusSeconds(120); String code = this.issuer.code();
		String assertion = ClientAssertionFixture.from("client", ISSUER, NOW).expires(NOW.plusSeconds(300)).signed();
		this.issuer.store.authorityNow = end.minusNanos(1); this.issuer.store.beforeCommit = () -> this.issuer.store.authorityNow = end; var before = this.issuer.snapshot();
		assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_GRANT, assertThrows(OAuthServerAdmissionFailure.class, () -> this.issuer.redeem(code, assertion)).reason());
		assertEquals(before, this.issuer.snapshot());
	}
	/** The assertion does not replace the other ends of a result. Here the code ends first. */
	@Test void aResultIsStillWithheldIfItsCodeEndsBeforeRelease() {
		Instant end = NOW.plusSeconds(120); String code = this.issuer.code();
		String assertion = ClientAssertionFixture.from("client", ISSUER, NOW).expires(NOW.plusSeconds(300)).signed();
		this.issuer.store.authorityNow = end.minusNanos(1); this.issuer.store.afterCommit = () -> this.issuer.store.authorityNow = end;
		assertEquals(OAuthStoreFailure.Reason.COMMIT_CONFIRMED_NOT_ADMITTED, assertThrows(OAuthStoreFailure.class, () -> this.issuer.redeem(code, assertion)).reason());
		assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void requestThatChangesNothingDoesNotUseTheAssertionUp() {
		String token = text(this.issuer.redeem(this.issuer.code(), null), "access_token");
		int commits = this.issuer.store.commits;
		this.issuer.revoke("rsr1_" + "A".repeat(43), assertion(1)); // No such token: the store only confirms that.
		assertEquals(commits + 1, this.issuer.store.commits);
		assertEquals(0, this.issuer.entries(CONSUMED_ASSERTION).size());
		this.issuer.revoke(token, assertion(1)); assertEquals("REVOKED", this.issuer.record(GRANT).text("status"));
		assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void conflictRetriesWithTheSameAssertionAndWritesOneProof() {
		String code = this.issuer.code(); this.issuer.store.conflicts = 2;
		this.issuer.redeem(code, assertion(1)); assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
	@Test void twoRequestsWithOneAssertionHaveOneWinner() {
		String code = this.issuer.code();
		this.issuer.store.beforeCommit = () -> this.issuer.redeem(code, assertion(1));
		fails(INVALID_CLIENT, () -> this.issuer.redeem(code, assertion(1)));
		assertEquals("ACTIVE", this.issuer.record(GRANT).text("status")); assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size());
	}
}
