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

package example.lifecycle;

import org.jspecify.annotations.NonNull;
import com.revetsec.oauth.server.OAuthIssuerCallerResult;
import example.lifecycle.AccountAuthority.Account;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import static example.lifecycle.LifecycleDirectory.BASE;

/** Run locally with a fresh, isolated issuer. Never print user data, issuer handles or credentials.
 * @since 1.3.0
 */
@javax.annotation.concurrent.ThreadSafe
public final class LifecycleDemo {
	private LifecycleDemo() {}
	/** Exercises a disposable local directory and cleans up its grants.
	 * @since 1.3.0
	 */
	public static void main(@NonNull String @NonNull [] args) throws Exception {
		var clock = Clock.systemUTC();
		try (var issuer = new LocalIssuer(clock)) {
			var authority = new AccountAuthority(clock, issuer.server);
			var directory = new LifecycleDirectory(issuer.server, authority, clock);
			var type = List.of("application/scim+json");
			var user = "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"sync-a\",\"active\":true}";
			var provisioner = List.of(issuer.machine("sync-a"));
			for (var auth : List.of(provisioner, List.of(issuer.machine("sync-b")))) {
				var reply = directory.dispatch(auth, "POST", BASE.resolve("Users"), Map.of("Content-Type", type), user.getBytes(StandardCharsets.UTF_8));
				if (reply.getStatusCode() != 201) throw new IllegalStateException("Creation refused " + reply.getStatusCode());
			}
			var account = new Account("north", "u-1");
			var ticket = authority.beginLogin(account);
			var access = issuer.grant("north").getAccessToken();
			if (!(issuer.online(access) instanceof OAuthIssuerCallerResult.User caller)
					|| !caller.getAccessToken().getSubject().orElseThrow().equals("north/u-1")
					|| !authority.publishLogin(ticket, "first", caller)) throw new IllegalStateException("Login refused");
			for (boolean active : List.of(false, true)) {
				var patch = "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],"
						+ "\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":" + active + "}]}";
				var headers = Map.of("If-Match", List.of(authority.user(account).document().getVersion().orElseThrow()), "Content-Type", type);
				var result = directory.dispatch(provisioner, "PATCH", BASE.resolve("Users/u-1"), headers, patch.getBytes(StandardCharsets.UTF_8));
				if (result.getStatusCode() != 200 || authority.admitted("first")) throw new IllegalStateException("Lifecycle transition refused");
				if (!active) authority.cleanup();
			}
			if (issuer.online(access) instanceof OAuthIssuerCallerResult.User || !authority.clean(account))
				throw new IllegalStateException("Incomplete cleanup");
			System.out.println("Two tenants provisioned. Suspension, exact grant revocation and reactivation passed. A fresh login is required.");
		}
	}
}
