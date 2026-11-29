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

package example.stores;

import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnStore;
import com.revetsec.conformance.store.WebAuthnStoreConformanceTests;
import java.time.Instant;
import org.jspecify.annotations.NonNull;

class PasskeyStoreTests extends WebAuthnStoreConformanceTests {
    @Override protected @NonNull WebAuthnStore newStore() {
        return newStoreWithEntryLimit(16);
    }

    @Override protected @NonNull WebAuthnStore newStoreWithEntryLimit(@NonNull Integer maximumEntries) {
        return InMemoryWebAuthnStore.fromLimits(maximumEntries, 10_000L);
    }

    @Override protected void advanceAuthorityPast(@NonNull WebAuthnStore store, @NonNull Instant exclusiveEnd)
            throws InterruptedException {
        Thread.sleep(1);
    }
}
