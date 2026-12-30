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

package example.assurance;

import com.revetsec.BrowserBinding;
import com.revetsec.oauth.*;
import com.revetsec.oidc.OidcClient;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.jspecify.annotations.NonNull;
import static org.junit.jupiter.api.Assertions.*;

/** Test bridge. Only the integration profile compiles this fixture. */
public final class ActionEvidence {
	private ActionEvidence() {}

	@FunctionalInterface public interface Browser {
		@NonNull AuthorizationResponse answer(@NonNull URI begin) throws Exception;
	}

	public static void check(@NonNull OidcClient client, @NonNull JwtAccessTokenValidator validator,
			@NonNull String issuer, @NonNull String clientId, @NonNull URI callback, @NonNull URI resource,
			@NonNull String subject, @NonNull AccessToken old, @NonNull AccessToken other, @NonNull Browser browser) throws Exception {
		var action = new ActionApproval.Action("example", subject, 1, "browser", "view statement");
		var binding = BrowserBinding.fresh();
		var gate = new ActionApproval(action, Clock.systemUTC(), resource, callback, issuer, clientId, validator,
				client, binding, List.of(ActionApproval.INTERACTIVE), Duration.ZERO, InMemoryPendingAuthorizationStore.builder().build());
		var fields = List.of(gate.challenge(action, old).orElseThrow());
		var begin = gate.begin(action, resource, 401, fields).orElseThrow();
		var fresh = gate.callback(action, binding, browser.answer(begin)).orElseThrow();
		assertFalse(gate.confirm(action, old));
		assertFalse(gate.confirm(action, other));
		assertTrue(gate.confirm(action, fresh));
		assertFalse(gate.confirm(action, fresh));
		assertTrue(gate.performed());
	}
}
