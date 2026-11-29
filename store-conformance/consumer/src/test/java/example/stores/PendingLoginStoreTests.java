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

import com.revetsec.conformance.store.PendingAuthorizationStoreConformanceTests;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.PendingAuthorizationStore;
import org.jspecify.annotations.NonNull;

import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;

final class PendingLoginStoreTests extends PendingAuthorizationStoreConformanceTests {
    private Instant now = Instant.parse("2026-01-01T00:00:00Z");

    @Override protected @NonNull PendingAuthorizationStore newStore(@NonNull Integer maximumLiveEntries) {
        InstantSource source = () -> now;
        return InMemoryPendingAuthorizationStore.builder().clock(source.withZone(ZoneOffset.UTC))
                .maximumLiveEntries(maximumLiveEntries).build();
    }

    @Override protected @NonNull Instant storeTime() { return now; }
    @Override protected void advanceStoreTimeTo(@NonNull Instant instant) { now = instant; }
}
