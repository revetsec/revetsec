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

import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;
import static org.junit.jupiter.api.Assertions.*;

final class OAuthProofRecordTests {
	private static final String THUMBPRINT = "A".repeat(43);

	private static @NonNull OAuthAuthorizationRecord decode(OAuthStoreKey.@NonNull Kind kind, @NonNull JsonObject payload) {
		return OAuthAuthorizationRecord.decode(kind, text(payload, "id"), payload, LIMITS, 1024);
	}

	@Test void onlyExplicitInnerSchemasCarryABinding() {
		var fixture = new OAuthIssuerEngineFixture();
		var interaction = fixture.begin(REDIRECT);
		var code = fixture.approve(interaction, "subject", Set.of("read"));
		var tokens = fixture.redeem(code, assertion(1));
		var kinds = new java.util.HashSet<OAuthStoreKey.Kind>();
		for (var entry : fixture.snapshot().values()) {
			var kind = entry.getKey().getKind();
			if (kind == OAuthStoreKey.Kind.SUBJECT_STATE || kind == OAuthStoreKey.Kind.ISSUER_STATE) continue;
			var original = IssuerTestRecords.open(fixture.codec, entry, fixture.clock);
			var record = decode(kind, original);
			assertNull(record.binding());
			kinds.add(kind);
			if (kind == OAuthStoreKey.Kind.REFRESH_TOKEN || kind == OAuthStoreKey.Kind.CONSUMED_ASSERTION) {
				assertThrows(IllegalArgumentException.class, () -> record.boundTo(THUMBPRINT, LIMITS, 1024));
				continue;
			}
			var bound = record.boundTo(THUMBPRINT, LIMITS, 1024);
			assertEquals(THUMBPRINT, bound.binding());
			assertEquals(2L, bound.number("schema"));
			String field = switch (kind) {
				case CODE, INTERACTION -> "codeJkt";
				case GRANT -> "refreshJkt";
				default -> "accessJkt";
			};
			assertEquals(THUMBPRINT, bound.text(field));
			if (kind == OAuthStoreKey.Kind.GRANT) {
				var rotated = bound.rotated("B".repeat(42) + "A", LIMITS, 1024);
				assertEquals(THUMBPRINT, rotated.terminated(LIMITS, 1024).binding());
				fixture.codec.requireGrantCapacity(rotated);
			}
			Map<String, JsonValue> fields = new LinkedHashMap<>(original.getMembers());
			fields.put("schema", JsonNumber.fromValue(2L));
			assertThrows(IllegalArgumentException.class, () -> decode(kind, JsonObject.fromMembers(fields)));
			fields.put(field, JsonString.fromValue("Z".repeat(43)));
			assertThrows(IllegalArgumentException.class, () -> decode(kind, JsonObject.fromMembers(fields)));
			fields.put(field, JsonString.fromValue(THUMBPRINT));
			assertEquals(THUMBPRINT, decode(kind, JsonObject.fromMembers(fields)).binding());
			fields.put("schema", JsonNumber.fromValue(1L));
			assertThrows(IllegalArgumentException.class, () -> decode(kind, JsonObject.fromMembers(fields)));
		}
		assertTrue(kinds.containsAll(Set.of(OAuthStoreKey.Kind.CODE, OAuthStoreKey.Kind.GRANT,
				OAuthStoreKey.Kind.REFRESH_TOKEN, OAuthStoreKey.Kind.INTERACTION, OAuthStoreKey.Kind.ACCESS_TOKEN)));
		assertNotNull(tokens);
	}

	@Test void machineBindingSurvivesRevocation() {
		var fixture = new OAuthIssuerEngineFixture();
		fixture.machine();
		fixture.issue(null);
		var entry = fixture.snapshot().values().stream()
				.filter(row -> row.getKey().getKind() == OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN).findFirst().orElseThrow();
		var issued = decode(entry.getKey().getKind(), IssuerTestRecords.open(fixture.codec, entry, fixture.clock))
				.boundTo(THUMBPRINT, LIMITS, 1024);
		assertEquals(THUMBPRINT, issued.terminated(LIMITS, 1024).binding());
		fixture.codec.requireClientTokenCapacity(issued);
	}
}
