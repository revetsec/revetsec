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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;

/** Generate real unbound rows with only the released library on the driver classpath. */
final class Capture {
	private static void snapshot(OAuthIssuerEngineFixture fixture, String name) throws Exception {
		int index = 0;
		for (var entry : fixture.snapshot().values()) {
			var row = IssuerTestRecords.open(fixture.codec, entry, fixture.clock);
			String file = name + "-" + entry.getKey().getKind() + "-" + index++ + ".json";
			Files.writeString(Path.of("fixtures", file), row.toJson());
		}
	}

	public static void main(String[] args) throws Exception {
		var fixture = new OAuthIssuerEngineFixture();
		var interaction = fixture.begin(REDIRECT);
		snapshot(fixture, "begin");
		var code = fixture.approve(interaction, "subject", Set.of("read"));
		snapshot(fixture, "approve");
		var tokens = fixture.redeem(code, assertion(1));
		snapshot(fixture, "active");
		var next = fixture.rotate(text(tokens, "refresh_token"), assertion(2));
		snapshot(fixture, "rotated");
		fixture.revoke(text(next, "refresh_token"), assertion(3));
		snapshot(fixture, "revoked");

		var machine = new OAuthIssuerEngineFixture();
		machine.machine();
		machine.issue(null);
		snapshot(machine, "machine");
	}
}
