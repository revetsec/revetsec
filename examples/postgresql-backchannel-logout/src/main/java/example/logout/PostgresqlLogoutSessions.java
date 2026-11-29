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
package example.logout;

import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import javax.sql.DataSource;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static java.util.Objects.requireNonNull;

/** Session admission and logout for one configured registration and exact issuer. */
@ThreadSafe
public final class PostgresqlLogoutSessions {
    private final @NonNull DataSource database;
    private final @NonNull String issuer;
    private final byte @NonNull [] scope;

    public PostgresqlLogoutSessions(@NonNull DataSource database, @NonNull String registration, @NonNull String issuer) {
        this.database = requireNonNull(database);
        this.issuer = requireNonNull(issuer);
        var utf8 = StandardCharsets.UTF_8.newEncoder();
        if (requireNonNull(registration).isBlank() || issuer.isBlank() || !utf8.canEncode(registration) || !utf8.canEncode(issuer))
            throw new IllegalArgumentException("A nonblank, well-formed registration and issuer are required.");
        // Length-prefix the registration so different pairs always have different digest inputs.
        byte[] name = registration.getBytes(StandardCharsets.UTF_8);
        var digest = sha256();
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(name.length).array());
        digest.update(name);
        scope = digest.digest(issuer.getBytes(StandardCharsets.UTF_8));
    }

    /** Capture this value in trusted pending state before sending the browser to the provider. */
    public long beginLogin() throws SQLException {
        try (var connection = database.getConnection(); var query = connection.prepareStatement(
                "SELECT generation FROM oidc_logout_scope WHERE scope_key = ?")) {
            query.setBytes(1, scope);
            try (var row = query.executeQuery()) { return row.next() ? row.getLong(1) : 0L; }
        }
    }

    /** Publish the session cookie only after the database admits the completed, verified login. */
    public boolean admitSession(@NonNull UUID localId, long loginGeneration, @NonNull OidcAuthentication authentication) {
        requireNonNull(authentication);
        return admitSession(localId, loginGeneration, authentication.getIssuer(), authentication.getSubject(),
                authentication.getSessionReference().getSessionId().orElse(null));
    }

    boolean admitSession(@NonNull UUID localId, long loginGeneration, @NonNull String verifiedIssuer,
            @NonNull String subject, @Nullable String sessionId) {
        requireNonNull(localId);
        if (loginGeneration < 0 || !issuer.equals(verifiedIssuer)) return false;
        return transaction((connection, current) -> {
            if (loginGeneration > current) return false;
            try (var insert = connection.prepareStatement("""
                    INSERT INTO oidc_app_session (local_session_id, scope_key, subject_id, provider_session_id)
                    SELECT ?, ?, ?, CAST(? AS bytea)
                    WHERE NOT EXISTS (
                      SELECT 1 FROM oidc_logout_delivery WHERE scope_key = ? AND generation > ?
                        AND (subject_id IS NULL OR subject_id = ?)
                        AND (provider_session_id IS NULL OR provider_session_id = ?))
                    """)) {
                byte[] sub = subject.getBytes(StandardCharsets.UTF_8);
                byte[] sid = sessionId == null ? null : sessionId.getBytes(StandardCharsets.UTF_8);
                insert.setObject(1, localId);
                insert.setBytes(2, scope);
                insert.setBytes(3, sub);
                insert.setBytes(4, sid);
                insert.setBytes(5, scope);
                insert.setLong(6, loginGeneration);
                insert.setBytes(7, sub);
                insert.setBytes(8, sid);
                return insert.executeUpdate() == 1;
            }
        });
    }

    /** Acknowledge only a confirmed logout transaction or its earlier committed delivery. */
    public boolean endMatching(OidcBackChannelLogoutResult.@NonNull Verified logout) {
        requireNonNull(logout);
        if (!issuer.equals(logout.getIssuer())) return false;
        return transaction((connection, generation) -> {
            byte[] subject = logout.getSubject().map(value -> value.getBytes(StandardCharsets.UTF_8)).orElse(null);
            byte[] sid = logout.getSessionId().map(value -> value.getBytes(StandardCharsets.UTF_8)).orElse(null);
            try (var claim = connection.prepareStatement("""
                    INSERT INTO oidc_logout_delivery (scope_key, token_id_hash, generation, subject_id, provider_session_id)
                    VALUES (?, ?, ?, ?, ?) ON CONFLICT (scope_key, token_id_hash) DO NOTHING
                    """)) {
                claim.setBytes(1, scope);
                claim.setBytes(2, sha256().digest(logout.getTokenId().getBytes(StandardCharsets.UTF_8)));
                claim.setLong(3, Math.addExact(generation, 1L));
                claim.setBytes(4, subject);
                claim.setBytes(5, sid);
                if (claim.executeUpdate() == 0) return true;
            }
            try (var update = connection.prepareStatement("UPDATE oidc_logout_scope SET generation = generation + 1 WHERE scope_key = ?");
                 var delete = connection.prepareStatement("""
                         DELETE FROM oidc_app_session WHERE scope_key = ?
                           AND (CAST(? AS bytea) IS NULL OR subject_id = ?)
                           AND (CAST(? AS bytea) IS NULL OR provider_session_id = ?)
                         """)) {
                update.setBytes(1, scope);
                update.executeUpdate();
                delete.setBytes(1, scope);
                delete.setBytes(2, subject);
                delete.setBytes(3, subject);
                delete.setBytes(4, sid);
                delete.setBytes(5, sid);
                delete.executeUpdate();
                return true;
            }
        });
    }

    @FunctionalInterface
    private interface Work { boolean apply(@NonNull Connection connection, long generation) throws SQLException; }

    private boolean transaction(@NonNull Work work) {
        try (Connection c = database.getConnection()) {
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try {
                // The first admission or logout creates the permanent scope row. Every writer locks it.
                try (var ensure = c.prepareStatement("INSERT INTO oidc_logout_scope (scope_key) VALUES (?) ON CONFLICT DO NOTHING")) {
                    ensure.setBytes(1, scope);
                    ensure.executeUpdate();
                }
                long generation;
                try (var lock = c.prepareStatement("SELECT generation FROM oidc_logout_scope WHERE scope_key = ? FOR UPDATE")) {
                    lock.setBytes(1, scope);
                    try (var row = lock.executeQuery()) {
                        if (!row.next()) throw new SQLException("Missing logout scope");
                        generation = row.getLong(1);
                    }
                }
                boolean result = work.apply(c, generation);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException failure) {
                c.rollback();
                return false;
            }
        } catch (SQLException unavailable) {
            return false;
        }
    }

    private static @NonNull MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException unavailable) { throw new IllegalStateException("SHA-256 unavailable", unavailable); }
    }
}
