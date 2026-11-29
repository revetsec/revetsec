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

import com.revetsec.totp.InMemoryTotpStore;
import com.revetsec.totp.TotpStore;
import com.revetsec.totp.TotpStoreCommitResult;
import com.revetsec.conformance.store.TotpStoreConformanceTests;
import org.jspecify.annotations.NonNull;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class TotpStoreTests extends TotpStoreConformanceTests {
    @Override protected @NonNull TotpStore newStore() {
        return newStoreWithEntryLimit(16);
    }

    @Override protected @NonNull TotpStore newStoreWithEntryLimit(@NonNull Integer maximumEntries) {
        return InMemoryTotpStore.withNamespace(NAMESPACE, FIRST_EPOCH).maximumEntries(maximumEntries).build();
    }

    @Override protected void provisionSecondEpoch(@NonNull TotpStore store) {
        assertEquals(TotpStoreCommitResult.COMMITTED,
                ((InMemoryTotpStore) store).provisionRecoveryEpoch(SECOND_EPOCH, BUDGET));
    }
}
