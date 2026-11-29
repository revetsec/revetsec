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

import com.revetsec.conformance.store.PendingAuthorizationStoreConformanceTests;
import com.revetsec.oauth.PendingAuthorizationStore;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class PostgresqlPendingContractTests extends PendingAuthorizationStoreConformanceTests {
    private static final Duration BUDGET = Duration.ofSeconds(5);
    private final ContractDatabase database = new ContractDatabase();

    @Override protected @NonNull PendingAuthorizationStore newStore(@NonNull Integer maximumLiveEntries) throws Exception {
        database.create("/schema.sql");
        try (var connection = database.open(BUDGET); var statement = connection.createStatement()) {
            statement.executeUpdate("INSERT INTO pending_authorization_clock VALUES ('contract', 0, 0)");
        }
        return new PostgresqlPendingAuthorizationStore("contract", database::open, maximumLiveEntries, 8192, 65536);
    }

    @Override protected @NonNull Instant storeTime() throws SQLException {
        try (var connection = database.open(BUDGET); var statement = connection.createStatement();
                var row = statement.executeQuery("SELECT clock_timestamp()")) {
            row.next();
            return row.getTimestamp(1).toInstant();
        }
    }

    @Override protected void advanceStoreTimeTo(@NonNull Instant instant) throws SQLException {
        try (var connection = database.open(BUDGET); var statement = connection.prepareStatement(
                "UPDATE pending_authorization_clock SET observed_seconds=?, observed_nanos=? WHERE namespace='contract'")) {
            statement.setLong(1, instant.getEpochSecond());
            statement.setInt(2, instant.getNano());
            assertEquals(1, statement.executeUpdate());
        }
    }

    @AfterEach void dropOwnedSchema() throws SQLException { database.close(); }
}
