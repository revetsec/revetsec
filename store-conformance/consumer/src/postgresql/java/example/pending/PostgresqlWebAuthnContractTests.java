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
import com.revetsec.StoreAdmission;
import com.revetsec.webauthn.WebAuthnStore;
import com.revetsec.conformance.store.WebAuthnControlledStoreConformanceTests;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;

/** Runs the packaged contract against the PostgreSQL recipe, with one new schema per test. */
final class PostgresqlWebAuthnContractTests extends WebAuthnControlledStoreConformanceTests {
    private final ContractDatabase database = new ContractDatabase();
    private volatile @NonNull Instant authorityTime = Instant.parse("2026-01-01T00:00:00Z");
    private volatile @NonNull StoreAdmission admission = WebAuthnFixtureAuthority.admission(NAMESPACE);
    private volatile @NonNull String clock = WebAuthnFixtureAuthority.clockGeneration(NAMESPACE);
    private volatile boolean healthy = true;

    @Override protected @NonNull WebAuthnStore newStore() {
        return newStoreWithEntryLimit(4096);
    }

    @Override protected @NonNull WebAuthnStore newStoreWithEntryLimit(@NonNull Integer maximumEntries) {
        String physical = WebAuthnFixtureAuthority.physical(NAMESPACE);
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
                (scope, remaining) -> healthy ? StoreTimeObservation.Healthy.fromObservation(
                        admission, clock, authorityTime, Duration.ZERO) : StoreTimeObservation.Unavailable.fromAdmission(admission));
    }

    @Override protected void advanceAuthorityPast(@NonNull WebAuthnStore store, @NonNull Instant exclusiveEnd) {
        authorityTime = exclusiveEnd.plusNanos(1);
    }

    @Override protected void setAuthorityTime(@NonNull WebAuthnStore store, @NonNull Instant time) {
        authorityTime = time;
    }

    @Override protected void setAuthorityHealthy(@NonNull WebAuthnStore store, @NonNull Boolean value) {
        healthy = value;
    }

    @Override protected void rotateClockGeneration(@NonNull WebAuthnStore store) {
        installGenerations(admission, WebAuthnFixtureAuthority.identity(UUID.randomUUID().toString()));
    }

    @Override protected void rotateRecoveryGeneration(@NonNull WebAuthnStore store) {
        installGenerations(StoreAdmission.fromIdentifiers(admission.getAuthorityId(),
                WebAuthnFixtureAuthority.identity(UUID.randomUUID().toString())), clock);
    }

    private void installGenerations(@NonNull StoreAdmission nextAdmission, @NonNull String nextClock) {
        try (var connection = database.open(BUDGET);
                var statement = connection.prepareStatement(
                        "UPDATE webauthn_store_namespace SET recovery_generation = ?, clock_generation = ? WHERE namespace = ?")) {
            statement.setString(1, nextAdmission.getRecoveryGeneration());
            statement.setString(2, nextClock);
            statement.setString(3, NAMESPACE);
            org.junit.jupiter.api.Assertions.assertEquals(1, statement.executeUpdate());
            admission = nextAdmission;
            clock = nextClock;
        } catch (SQLException e) {
            throw new AssertionError("Could not rotate the fixture generations", e);
        }
    }

    @AfterEach void dropOwnedSchema() throws SQLException { database.close(); }
}
