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

import com.revetsec.internal.Limits;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.LIMITS;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.REDIRECT;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.deadline;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CODE;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.CONSUMED_ASSERTION;
import static com.revetsec.oauth.server.OAuthStoreKey.Kind.GRANT;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.*;

/** The records that a grant without an authorization code, a machine token and a used assertion leave in the store. */
final class OAuthIssuanceRecordTests {
	private static final @NonNull String ID = "A".repeat(43), OTHER = "B".repeat(42) + "A", EPOCH = "C".repeat(42) + "A";
	private static final @NonNull OAuthStoreFence ISSUER = OAuthStoreFence.initialIssuer(EPOCH, Instant.EPOCH), SUBJECT = OAuthStoreFence.initialSubject(OTHER);
	private static final long SECONDS = NOW.getEpochSecond();
	private final @NonNull OAuthIssuerEngineFixture issuer = new OAuthIssuerEngineFixture();
	OAuthIssuanceRecordTests() { }
	private static @NonNull OAuthAuthorizationRecord used(OAuthOneUseAssertion.@NonNull Purpose purpose) {
		return OAuthAuthorizationRecord.consumedAssertion(ID, purpose, NOW.plusSeconds(60), NOW.plusSeconds(70), LIMITS, 255);
	}
	private static @NonNull OAuthAuthorizationRecord machineToken(@NonNull Duration lifetime) {
		return OAuthAuthorizationRecord.clientAccess(ID, "client", OTHER, RESOURCE, Set.of("write", "read"), ISSUER, NOW,
				NOW.plus(lifetime), NOW.plus(lifetime).plusSeconds(100), LIMITS, 255);
	}
	private static @NonNull OAuthAuthorizationRecord exchanged() {
		return OAuthAuthorizationRecord.grantFromAssertion(ID, OTHER, "subject", "client", OTHER, RESOURCE, Set.of("read"), ISSUER, SUBJECT,
				NOW.plusSeconds(300), NOW.plusSeconds(700), Duration.ofMinutes(5), LIMITS, 255);
	}
	private static @NonNull JsonObject json(@NonNull OAuthAuthorizationRecord record) { return OAuthStoreRecordCodecV2.parse(record.toPayload(), 65536); }
	private static @NonNull JsonObject with(@NonNull JsonObject json, @NonNull String name, @Nullable JsonValue value) {
		Map<String, JsonValue> members = new LinkedHashMap<>(json.getMembers());
		if (value == null) members.remove(name); else members.put(name, value);
		return JsonObject.fromMembers(members);
	}
	private static @NonNull OAuthAuthorizationRecord decode(OAuthStoreKey.@NonNull Kind kind, @NonNull JsonObject json) {
		return OAuthAuthorizationRecord.decode(kind, ID, json, LIMITS, 255);
	}

	@Test void storedFormsAreExact() {
		assertEquals("{\"schema\":1,\"id\":\"" + ID + "\",\"purpose\":\"identity_assertion\",\"expires\":" + (SECONDS + 60) + ",\"retain\":" + (SECONDS + 70) + "}",
				used(OAuthOneUseAssertion.Purpose.IDENTITY_ASSERTION).toPayload());
		assertEquals("{\"schema\":1,\"id\":\"" + ID + "\",\"status\":\"ISSUED\",\"expires\":" + (SECONDS + 5400) + ",\"issuerIncarnation\":\"" + EPOCH
				+ "\",\"issuerEpoch\":0,\"clientId\":\"client\",\"clientHash\":\"" + OTHER + "\",\"resource\":\"" + RESOURCE
				+ "\",\"scopes\":[\"read\",\"write\"],\"issued\":" + SECONDS + ",\"retain\":" + (SECONDS + 5500) + "}", machineToken(Duration.ofMinutes(90)).toPayload());
		assertEquals("{\"schema\":1,\"id\":\"" + ID + "\",\"status\":\"ACTIVE\",\"expires\":" + (SECONDS + 300) + ",\"issuerIncarnation\":\"" + EPOCH
				+ "\",\"issuerEpoch\":0,\"subjectIncarnation\":\"" + OTHER + "\",\"subjectEpoch\":0,\"origin\":\"identity_assertion\",\"originId\":\"" + OTHER
				+ "\",\"redirect\":null,\"subject\":\"subject\",\"clientId\":\"client\",\"clientHash\":\"" + OTHER + "\",\"resource\":\"" + RESOURCE
				+ "\",\"scopes\":[\"read\"],\"refresh\":false,\"horizon\":" + (SECONDS + 700)
				+ ",\"maximumAccessSeconds\":300,\"maximumAccessNanos\":0,\"refreshId\":null}", exchanged().toPayload());
	}
	@Test void recordsAreKeptToTheirOwnEndAndSealedLikeEveryOther() {
		for (OAuthAuthorizationRecord record : List.of(used(OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION), machineToken(Duration.ofMinutes(90)), exchanged())) {
			OAuthStoreKey.Kind kind = record.toPayload().contains("purpose") ? CONSUMED_ASSERTION : record.toPayload().contains("origin") ? GRANT : CLIENT_ACCESS_TOKEN;
			OAuthStoreKey key = this.issuer.codec.key(kind, ID);
			OAuthStoreEntry entry = this.issuer.codec.sealAdmitted(key, record.retention(), NOW, record.toPayload());
			assertEquals(record.retention(), entry.getRetainUntil());
			assertEquals(record.toPayload(), this.issuer.codec.openAdmitted(entry, this.issuer.clock).payload().toJson());
			// One kind never opens at the address of another, and no record outlives its own retention.
			assertThrows(IllegalArgumentException.class, () -> this.issuer.codec.openAdmitted(OAuthStoreEntry.fromStoredForm(
					this.issuer.codec.key(CODE, ID), entry.getVersion(), entry.getRetainUntil(), entry.toSealedForm()), this.issuer.clock));
			assertThrows(IllegalArgumentException.class, () -> this.issuer.codec.sealAdmitted(key, record.retention().plusSeconds(1), NOW, record.toPayload()));
			assertThrows(IllegalArgumentException.class, () -> this.issuer.codec.sealAdmitted(key, OAuthStoreFormat.PERMANENT, NOW, record.toPayload()));
		}
		assertEquals(NOW.plusSeconds(70), used(OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION).retention());
		assertEquals(NOW.plusSeconds(5500), machineToken(Duration.ofMinutes(90)).retention());
		// The store must not have taken a token from before it was issued.
		OAuthAuthorizationRecord token = machineToken(Duration.ofMinutes(90));
		assertThrows(IllegalArgumentException.class, () -> this.issuer.codec.sealAdmitted(this.issuer.codec.key(CLIENT_ACCESS_TOKEN, ID), token.retention(), NOW.minusSeconds(1), token.toPayload()));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyMemberOfAUsedAssertionIsChecked() {
		return refused(CONSUMED_ASSERTION, used(OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION), List.of(
				Map.entry("schema", JsonNumber.fromValue(2L)), Map.entry("id", JsonString.fromValue(OTHER)), Map.entry("purpose", JsonString.fromValue("other")),
				Map.entry("retain", JsonNumber.fromValue(SECONDS + 60)), Map.entry("expires", JsonNumber.fromValue(SECONDS + 70)),
				Map.entry("status", JsonString.fromValue("USED")), Map.entry("clientId", JsonString.fromValue("client"))));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyMemberOfAMachineTokenIsChecked() {
		return refused(CLIENT_ACCESS_TOKEN, machineToken(Duration.ofMinutes(90)), List.of(
				Map.entry("schema", JsonNumber.fromValue(2L)), Map.entry("id", JsonString.fromValue(OTHER)), Map.entry("status", JsonString.fromValue("ACTIVE")),
				Map.entry("issuerIncarnation", JsonString.fromValue("x")), Map.entry("issuerEpoch", JsonNumber.fromValue(-1L)),
				Map.entry("clientId", JsonString.fromValue("")), Map.entry("clientHash", JsonString.fromValue("x")), Map.entry("resource", JsonString.fromValue("relative")),
				Map.entry("scopes", com.revetsec.json.JsonArray.fromElements(List.of())), Map.entry("issued", JsonNumber.fromValue(SECONDS + 5400)),
				Map.entry("retain", JsonNumber.fromValue(SECONDS + 5399)), Map.entry("subject", JsonString.fromValue("client")), Map.entry("grantId", JsonString.fromValue(OTHER)),
				Map.entry("expires", JsonNumber.fromValue(SECONDS + 5500 + 21600))));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aGrantCarriesExactlyWhatItsOriginAllows() {
		Stream<DynamicTest> assertion = refused(GRANT, exchanged(), List.of(Map.entry("origin", JsonString.fromValue("authorization_code")),
				Map.entry("origin", JsonString.fromValue("client_credentials")), Map.entry("redirect", JsonString.fromValue(REDIRECT)),
				Map.entry("originId", JsonString.fromValue("x")), Map.entry("status", JsonString.fromValue("PENDING")), Map.entry("codeId", JsonString.fromValue(OTHER))));
		JsonObject refreshing = with(with(json(exchanged()), "refresh", JsonBoolean.fromValue(true)), "refreshId", JsonString.fromValue(OTHER));
		JsonObject pending = json(exchanged());
		for (String issued : List.of("horizon", "maximumAccessSeconds", "maximumAccessNanos", "refreshId")) pending = with(pending, issued, null);
		JsonObject waiting = with(pending, "status", JsonString.fromValue("PENDING"));
		JsonObject browser = with(with(json(exchanged()), "origin", JsonString.fromValue("authorization_code")), "redirect", JsonString.fromValue(REDIRECT));
		return Stream.of(assertion, Stream.of(
				DynamicTest.dynamicTest("an exchanged assertion never gives a refresh token", () -> assertThrows(IllegalArgumentException.class, () -> decode(GRANT, refreshing))),
				DynamicTest.dynamicTest("an exchanged assertion never waits for a code", () -> assertThrows(IllegalArgumentException.class, () -> decode(GRANT, waiting))),
				DynamicTest.dynamicTest("a browser grant needs its redirect URI", () -> {
					assertEquals(REDIRECT, decode(GRANT, browser).text("redirect"));
					for (JsonValue redirect : List.of(JsonNull.defaultInstance(), JsonString.fromValue("https://client.example/cb#fragment"), JsonString.fromValue("cb")))
						assertThrows(IllegalArgumentException.class, () -> decode(GRANT, with(browser, "redirect", redirect)));
				}))).flatMap(tests -> tests);
	}
	private static @NonNull Stream<@NonNull DynamicTest> refused(OAuthStoreKey.@NonNull Kind kind, @NonNull OAuthAuthorizationRecord valid,
			@NonNull List<Map.@NonNull Entry<@NonNull String, ? extends @NonNull JsonValue>> changes) {
		JsonObject original = json(valid); decode(kind, original);
		Stream<DynamicTest> missing = original.getMembers().keySet().stream().map(name -> DynamicTest.dynamicTest("without " + name,
				() -> assertThrows(IllegalArgumentException.class, () -> decode(kind, with(original, name, null)))));
		return Stream.concat(missing, changes.stream().map(change -> DynamicTest.dynamicTest(change.getKey() + " " + change.getValue().toJson(),
				() -> assertThrows(IllegalArgumentException.class, () -> decode(kind, with(original, change.getKey(), change.getValue()))))));
	}
	@Test void onlyAnIssuedMachineTokenCanEndAndItNeverComesBack() {
		OAuthAuthorizationRecord token = machineToken(Duration.ofMinutes(90)), revoked = token.terminated(LIMITS, 255);
		assertEquals("REVOKED", revoked.text("status")); assertEquals(token.retention(), revoked.retention());
		assertEquals(with(json(token), "status", JsonString.fromValue("REVOKED")).getMembers(), json(revoked).getMembers());
		assertThrows(IllegalArgumentException.class, () -> revoked.terminated(LIMITS, 255));
		assertThrows(IllegalArgumentException.class, () -> used(OAuthOneUseAssertion.Purpose.CLIENT_AUTHENTICATION).terminated(LIMITS, 255));
		assertThrows(IllegalArgumentException.class, () -> token.refreshUsed("B".repeat(42) + "A", Instant.EPOCH, LIMITS, 255));
	}
	@Test void machineTokenLifetimeHasItsOwnRangeAndTheSameMargin() {
		Duration shortest = Limits.AS_CLIENT_ACCESS_TOKEN_LIFETIME.getFloorDuration(), longest = Limits.AS_CLIENT_ACCESS_TOKEN_LIFETIME.getCapDuration();
		assertEquals(List.of(Duration.ofMinutes(5), Duration.ofMinutes(90), Duration.ofHours(6)), List.of(shortest, Limits.AS_CLIENT_ACCESS_TOKEN_LIFETIME.getDefaultDuration(), longest));
		Duration skew = Duration.ofSeconds(30), total = Duration.ofSeconds(10), cache = Duration.ofSeconds(60);
		for (Duration lifetime : List.of(shortest, longest)) {
			OAuthGrantRetention retention = OAuthGrantRetention.forClientTokens(lifetime, skew, total, cache);
			assertEquals(NOW.plusSeconds(100), retention.accessRetention(NOW)); assertEquals(lifetime, retention.maximumAccessLifetime());
			machineToken(lifetime);
		}
		for (Duration lifetime : List.of(shortest.minusNanos(1), longest.plusNanos(1)))
			assertThrows(IllegalArgumentException.class, () -> OAuthGrantRetention.forClientTokens(lifetime, skew, total, cache));
		assertThrows(IllegalArgumentException.class, () -> machineToken(longest.plusSeconds(1)));
		// The range of user tokens is as narrow as before.
		assertThrows(IllegalArgumentException.class, () -> new OAuthGrantRetention(Duration.ofMinutes(15).plusNanos(1), skew, total, cache));
	}
	@Test void aGrantIsBoundToTheOneCredentialThatBeganIt() {
		OAuthAuthorizationRecord exchanged = exchanged();
		assertTrue(exchanged.beganWith(OAuthAuthorizationRecord.Origin.IDENTITY_ASSERTION, OTHER));
		assertFalse(exchanged.beganWith(OAuthAuthorizationRecord.Origin.AUTHORIZATION_CODE, OTHER));
		assertFalse(exchanged.beganWith(OAuthAuthorizationRecord.Origin.IDENTITY_ASSERTION, ID));
	}
	/** A grant that no authorization code began works at every place that reads grants: validation, revocation and its end. */
	@Test void exchangedGrantServesItsTokenUntilItIsRevoked() {
		OAuthOneUseAssertion assertion = OAuthOneUseAssertion.fromIdentity(OAuthOneUseAssertion.Purpose.IDENTITY_ASSERTION, NOW.plusSeconds(60), NOW.plusSeconds(70), "jti".getBytes(StandardCharsets.UTF_8));
		OAuthStoreCoordinator.Session session = this.issuer.coordinator.begin(deadline(), assertion);
		String grantId = this.issuer.codec.freshVersion(), jti = this.issuer.codec.freshVersion(); Set<String> scopes = Set.of("read");
		String clientHash = OAuthServerClientSelection.registered(this.issuer.client).clientHash(); Instant expires = NOW.plusSeconds(300), horizon = NOW.plusSeconds(700);
		OAuthAuthorizationRecord grant = OAuthAuthorizationRecord.grantFromAssertion(grantId, assertion.id(), "subject", "client", clientHash, RESOURCE, scopes,
				session.issuer(), session.subject("subject"), expires, horizon, Duration.ofMinutes(5), LIMITS, 255);
		OAuthAuthorizationRecord access = OAuthAuthorizationRecord.access(jti, grant, NOW, expires, NOW.plusSeconds(400), LIMITS, 255);
		OAuthStoreKey grantKey = this.issuer.codec.key(GRANT, grantId), accessKey = this.issuer.codec.key(OAuthStoreKey.Kind.ACCESS_TOKEN, jti);
		assertTrue(session.read(grantKey).isEmpty() && session.read(accessKey).isEmpty());
		String token = text(OAuthStoreRecordCodecV2.parse(new String(this.issuer.encoder.prepare(grant, jti, NOW, expires, scopes, null, deadline(), session).body(), StandardCharsets.UTF_8), 65536), "access_token");
		assertEquals(OAuthStoreCommitStatus.COMMITTED, session.commit(List.of(
				OAuthStoreTransaction.Mutation.fromPut(session.seal(grantKey, grant.retention(), grant.toPayload())),
				OAuthStoreTransaction.Mutation.fromPut(session.seal(accessKey, access.retention(), access.toPayload())))));
		assertEquals(1, this.issuer.entries(CONSUMED_ASSERTION).size()); assertEquals(0, this.issuer.entries(CODE).size());
		this.issuer.validate(token);
		this.issuer.revoke(token, null); assertEquals("REVOKED", this.issuer.record(GRANT).text("status"));
		assertThrows(OAuthServerAdmissionFailure.class, () -> this.issuer.validate(token));
	}
	@Test void refreshNeedsNoRowOfTheAuthorizationCode() {
		String token = text(this.issuer.redeem(this.issuer.code(), null), "refresh_token");
		assertEquals(REDIRECT, this.issuer.record(GRANT).text("redirect"));
		this.issuer.store.rows.remove(this.issuer.entries(CODE).get(0).getKey());
		this.issuer.rotate(token, null);
	}
	/** The grant holds the redirect URI, so a request is refused at its start when the grant could never be stored. */
	@Test void grantThatCannotFitIsRefusedBeforeTheUserIsAsked() {
		this.issuer.coordinator.establishNewSubject("s", deadline());
		int fits = 1000, tooLong = 2700;
		while (tooLong - fits > 1) {
			int length = (fits + tooLong) / 2; String redirect = redirect(length);
			try { this.issuer.begin(redirect); fits = length; }
			catch (OAuthServerAdmissionFailure refused) { assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_REQUEST, refused.reason()); tooLong = length; }
		}
		int commits = this.issuer.store.commits; String refused = redirect(tooLong);
		assertThrows(OAuthServerAdmissionFailure.class, () -> this.issuer.begin(refused)); assertEquals(commits, this.issuer.store.commits);
		// With the shortest user ID, everything after the longest accepted redirect URI works.
		String longest = redirect(fits);
		JsonObject tokens = this.issuer.redeem(OAuthIssuerEngineFixture.codeRequest(this.issuer.code(longest, "s"), longest));
		this.issuer.rotate(text(tokens, "refresh_token"), null); this.issuer.validate(text(tokens, "access_token"));
	}
	private @NonNull String redirect(int length) {
		String uri = "https://client.example/" + "p".repeat(length - 23);
		this.issuer.client = OAuthIssuerEngineFixture.client(null).redirectUris(List.of(URI.create(uri))).build(); return uri;
	}
	private void scopes(int length) {
		this.issuer.offered = Map.of(RESOURCE, IntStream.range(0, 20).mapToObj(number -> "s".repeat(length) + (char) ('a' + number)).collect(Collectors.toSet()));
		this.issuer.client = OAuthIssuerEngineFixture.client(null).allowedScopesByResource(this.issuer.offered).build();
	}
	/** The user ID is known only at the approval. A code that the client gets can always be used, and what it gives can be revoked. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> approvalIsRefusedWhenItsGrantCouldNotBeStored() {
		return Stream.of(36, 255).flatMap(user -> Stream.of("redirect URI", "scopes").map(longPart -> DynamicTest.dynamicTest(longPart + " with a user ID of " + user, () ->
				new OAuthIssuanceRecordTests().longestApprovalWorksAndTheNextIsRefused("u".repeat(user), longPart.equals("scopes")))));
	}
	private void longestApprovalWorksAndTheNextIsRefused(@NonNull String user, boolean longScopes) {
		this.issuer.store.authorityNow = NOW.plusNanos(999_999_999); this.issuer.coordinator.establishNewSubject(user, deadline());
		int fits = longScopes ? 10 : 1000, tooLong = longScopes ? 100 : 2700;
		while (tooLong - fits > 1) {
			int length = (fits + tooLong) / 2;
			try { this.issuer.code(prepare(length, longScopes), user); fits = length; }
			catch (OAuthServerAdmissionFailure refused) { assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_REQUEST, refused.reason()); tooLong = length; }
		}
		// The refusal leaves the interaction as it was, so the user can still approve less.
		String longer = prepare(tooLong, longScopes), interaction = this.issuer.begin(longer); Set<String> asked = requireNonNull(this.issuer.offered.get(RESOURCE));
		var before = this.issuer.snapshot(); int commits = this.issuer.store.commits;
		assertThrows(OAuthServerAdmissionFailure.class, () -> this.issuer.approve(interaction, user, asked));
		assertEquals(before, this.issuer.snapshot()); assertEquals(commits, this.issuer.store.commits);
		works(longer, this.issuer.approve(interaction, user, asked.stream().sorted().limit(1).collect(Collectors.toSet())));
		String longest = prepare(fits, longScopes); works(longest, this.issuer.code(longest, user));
	}
	private @NonNull String prepare(int length, boolean longScopes) {
		if (!longScopes) return redirect(length);
		scopes(length); return REDIRECT;
	}
	private void works(@NonNull String redirect, @NonNull String code) {
		JsonObject first = this.issuer.redeem(OAuthIssuerEngineFixture.codeRequest(code, redirect)), second = this.issuer.rotate(text(first, "refresh_token"), null);
		String access = text(second, "access_token"); this.issuer.validate(access); this.issuer.revoke(access, null);
		assertThrows(OAuthServerAdmissionFailure.class, () -> this.issuer.validate(access));
	}
	/** A grant is stored again when its code is used and when it is revoked. An approval is measured by the longest of these forms. */
	@Test void acceptedApprovalFitsInEveryFormThatItsGrantTakesLater() {
		Duration lifetime = Limits.AS_ACCESS_TOKEN_LIFETIME.getCapDuration().minusNanos(1); Instant expires = NOW.plusSeconds(86400), horizon = expires.plusSeconds(1000);
		int length = 1000; while (accepted(waiting(length + 1))) length++;
		for (int tried : List.of(length, length + 1)) {
			OAuthAuthorizationRecord active = waiting(tried).activated(expires, horizon, lifetime, Set.of("read"), OTHER, LIMITS, 255), revoked = active.terminated(LIMITS, 255);
			seal(waiting(tried)); seal(active);
			if (tried == length) seal(revoked); else assertThrows(IllegalArgumentException.class, () -> seal(revoked));
		}
	}
	private static @NonNull OAuthAuthorizationRecord waiting(int redirect) {
		JsonObject grant = json(exchanged());
		for (String later : List.of("horizon", "maximumAccessSeconds", "maximumAccessNanos", "refreshId")) grant = with(grant, later, null);
		grant = with(with(grant, "status", JsonString.fromValue("PENDING")), "origin", JsonString.fromValue("authorization_code"));
		return decode(GRANT, with(with(grant, "redirect", JsonString.fromValue("https://client.example/" + "p".repeat(redirect - 23))), "refresh", JsonBoolean.fromValue(true)));
	}
	private boolean accepted(@NonNull OAuthAuthorizationRecord waiting) {
		try { this.issuer.codec.requireGrantCapacity(waiting); return true; } catch (IllegalArgumentException tooLong) { return false; }
	}
	private void seal(@NonNull OAuthAuthorizationRecord grant) {
		this.issuer.codec.sealAdmitted(this.issuer.codec.key(GRANT, ID), grant.retention(), grant.expires().minusNanos(1), grant.toPayload());
	}
}
