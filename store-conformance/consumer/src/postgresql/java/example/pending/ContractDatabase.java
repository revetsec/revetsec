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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Objects;
import java.util.Properties;
import java.util.UUID;
import org.jspecify.annotations.NonNull;

/** One disposable, independently provisioned schema per contract test. */
final class ContractDatabase implements AutoCloseable {
    private final String schema = "store_conformance_" + UUID.randomUUID().toString().replace("-", "");
    private boolean created;

    void create(@NonNull String resource) throws SQLException, IOException {
        try (var connection = open(Duration.ofSeconds(5));
                var ddl = connection.createStatement();
                var sql = Objects.requireNonNull(getClass().getResourceAsStream(resource))) {
            ddl.execute("CREATE SCHEMA " + schema);
            created = true;
            connection.setSchema(schema);
            ddl.execute(new String(sql.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Override public void close() throws SQLException {
        if (created) {
            try (var connection = open(Duration.ofSeconds(5)); var statement = connection.createStatement()) {
                statement.execute("DROP SCHEMA " + schema + " CASCADE");
            }
            created = false;
        }
    }

    @NonNull Connection open(@NonNull Duration budget) throws SQLException {
        String url = Objects.requireNonNull(System.getenv("REVETSEC_STORE_TEST_DB_URL"),
                "Set REVETSEC_STORE_TEST_DB_URL to the disposable PostgreSQL test database");
        Properties properties = new Properties();
        properties.setProperty("user", Objects.requireNonNull(System.getenv("REVETSEC_STORE_TEST_DB_USER")));
        properties.setProperty("password", Objects.requireNonNull(System.getenv("REVETSEC_STORE_TEST_DB_PASSWORD")));
        String seconds = Long.toString(Math.max(1, (budget.toMillis() + 999) / 1000));
        properties.setProperty("connectTimeout", seconds);
        properties.setProperty("socketTimeout", seconds);
        if (created) properties.setProperty("currentSchema", schema);
        return DriverManager.getConnection(url, properties);
    }
}
