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

package example.pending;

import com.revetsec.StoreTimeObservation;
import com.revetsec.webauthn.WebAuthnStore;
import com.revetsec.conformance.store.WebAuthnStoreConformanceTests;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;

/** Runs the packaged contract against the PostgreSQL recipe, with one new schema per test. */
final class PostgresqlWebAuthnContractTests extends WebAuthnStoreConformanceTests {
    private final ContractDatabase database = new ContractDatabase();
    private final @NonNull AtomicReference<@NonNull Instant> authorityTime = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));

    @Override protected @NonNull WebAuthnStore newStore() {
        return newStoreWithEntryLimit(4096);
    }

    @Override protected @NonNull WebAuthnStore newStoreWithEntryLimit(@NonNull Integer maximumEntries) {
        String physical = WebAuthnFixtureAuthority.physical(NAMESPACE);
        var admission = WebAuthnFixtureAuthority.admission(NAMESPACE);
        String clock = WebAuthnFixtureAuthority.clockGeneration(NAMESPACE);
        String allocation = WebAuthnFixtureAuthority.identity("allocation");
        try {
            database.create("/webauthn-schema.sql");
        } catch (SQLException | IOException e) {
            throw new AssertionError("Could not prepare a fresh PostgreSQL schema", e);
        }
        try (Connection connection = database.open(BUDGET)) {
            try (var row = connection.prepareStatement(
                    "INSERT INTO webauthn_store_namespace VALUES (?, ?, ?, ?, ?, 0, ?, 2, ?, true)")) {
                row.setString(1, NAMESPACE);
                row.setString(2, physical);
                row.setString(3, admission.getAuthorityId());
                row.setString(4, admission.getRecoveryGeneration());
                row.setString(5, clock);
                row.setString(6, allocation);
                row.setInt(7, maximumEntries);
                row.executeUpdate();
            }
            // Reserve one slot for the namespace root even in the single-entry capacity test.
            try (var quotas = connection.prepareStatement(
                    "INSERT INTO webauthn_store_escrow SELECT 'WEBAUTHN', ?, bucket, ?, "
                    + "? + CASE WHEN bucket < ? THEN 1 ELSE 0 END + CASE WHEN bucket = ? THEN 1 ELSE 0 END, "
                    + "0, 0, 0 FROM generate_series(0,255) AS bucket")) {
                quotas.setString(1, physical);
                quotas.setString(2, allocation);
                quotas.setInt(3, (maximumEntries - 1) / 256);
                quotas.setInt(4, (maximumEntries - 1) % 256);
                quotas.setInt(5, WebAuthnPgCapacity.bucket(ROOT.getStorageKey()));
                quotas.executeUpdate();
            }
        } catch (SQLException e) {
            throw new AssertionError("Could not prepare a fresh PostgreSQL store", e);
        }
        return new PostgresqlWebAuthnStore(NAMESPACE, physical, database::open, maximumEntries,
                (scope, remaining) -> StoreTimeObservation.Healthy.fromObservation(
                        admission, clock, authorityTime.get(), Duration.ZERO));
    }

    @Override protected void advanceAuthorityPast(@NonNull WebAuthnStore store, @NonNull Instant exclusiveEnd) {
        authorityTime.set(exclusiveEnd.plusNanos(1));
    }

    @AfterEach void dropOwnedSchema() throws SQLException { database.close(); }
}
