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
import java.util.Arrays;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;

/** The same driver runs with separate classpaths. Only the current writer can bind. */
final class Records {
	public static void main(String[] args) throws Exception {
		boolean writing = args[0].equals("write");
		int ordinary = 0, bound = 0;
		try (var files = Files.list(Path.of(writing ? "fixtures" : "reverse"))) {
			for (Path path : files.toList()) {
				String file = path.getFileName().toString();
				var kind = Arrays.stream(OAuthStoreKey.Kind.values()).filter(k -> file.contains("-" + k + "-"))
						.findFirst().orElse(null);
				if (kind == null || kind == OAuthStoreKey.Kind.ISSUER_STATE || kind == OAuthStoreKey.Kind.SUBJECT_STATE) continue;
				String payload = Files.readString(path);
				var json = OAuthStoreRecordCodecV2.parse(payload, 16384);
				if (file.startsWith("bound-")) {
					try {
						OAuthAuthorizationRecord.decode(kind, text(json, "id"), json, LIMITS, 1024);
						throw new AssertionError("Old decoder accepted " + kind);
					} catch (IllegalArgumentException expected) { bound++; }
					continue;
				}
				var record = OAuthAuthorizationRecord.decode(kind, text(json, "id"), json, LIMITS, 1024);
				if (!record.toPayload().equals(payload)) throw new AssertionError("Encoding changed for " + kind);
				ordinary++;
				if (!writing) continue;
				Files.writeString(Path.of("reverse", "ordinary-" + file), record.toPayload());
				if (kind == OAuthStoreKey.Kind.REFRESH_TOKEN || kind == OAuthStoreKey.Kind.CONSUMED_ASSERTION ||
						(kind == OAuthStoreKey.Kind.GRANT && (!record.refresh() || record.text("status").equals("PENDING")))) continue;
				var method = OAuthAuthorizationRecord.class.getDeclaredMethod("boundTo", String.class, OAuthServerIngressLimits.class, int.class);
				var next = (OAuthAuthorizationRecord) method.invoke(record, "A".repeat(43), LIMITS, 1024);
				Files.writeString(Path.of("reverse", "bound-" + file), next.toPayload());
				bound++;
			}
		}
		System.out.printf("%s ordinary=%d bound=%d%n", args[0], ordinary, bound);
		if (ordinary != 30 || bound != 18) throw new AssertionError("Unexpected record coverage");
	}
}
