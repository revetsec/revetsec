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

import com.revetsec.StateSealer;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestSealers;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

final class DpopKeyTests {
	@Test void sealRotateExpireAndSeparatePurposes() {
		var clock = TestClock.fromInstant(Instant.ofEpochSecond(1800000000));
		var original = TestSealers.fixedKey("first");
		var sealer = StateSealer.withActiveKey(original).clock(clock).build();
		var other = StateSealer.withActiveKey(TestSealers.fixedKey("other")).clock(clock).build();
		var rotated = StateSealer.withActiveKey(TestSealers.fixedKey("new")).verificationKeys(List.of(original)).clock(clock).build();
		var key = DpopKey.generate(new SecureRandom());
		Duration lifetime = Duration.ofSeconds(30);
		assertThrows(IllegalArgumentException.class, () -> key.toSealedForm(sealer, "", lifetime));
		String sealed = key.toSealedForm(sealer, "one", lifetime);
		assertFalse(sealed.contains(key.getThumbprint()));
		assertFalse(key.toString().contains(key.getThumbprint()));
		var restored = assertInstanceOf(DpopKeyParseResult.Succeeded.class, DpopKey.fromSealedFormResult(sealed, rotated, "one"));
		assertEquals(key.getThumbprint(), restored.getKey().getThumbprint());
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.fromSealedFormResult(sealed, sealer, "two"));
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.fromSealedFormResult(sealed, other, "one"));
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.fromSealedFormResult(sealed + "X", sealer, "one"));
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.openPending(sealed, sealer, "one"));
		String login = key.sealPending(sealer, "state", lifetime);
		assertInstanceOf(DpopKeyParseResult.Succeeded.class, DpopKey.openPending(login, sealer, "state"));
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.openPending(login, sealer, "another"));
		assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.fromSealedFormResult(login, sealer, "login:state"));
		clock.advance(lifetime);
		var rejection = assertInstanceOf(DpopKeyParseResult.Rejected.class, DpopKey.fromSealedFormResult(sealed, sealer, "one"));
		assertEquals(OAuthException.Reason.DPOP_KEY_INVALID, rejection.getReason());
	}
}
