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

package com.revetsec.saml;

import com.google.errorprone.annotations.CheckReturnValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Installs successive application-approved metadata snapshots for one IdP connection.
 * Supply the original trusted acquisition time on each replacement. A snapshot expires at
 * the earlier of its metadata deadline and its acquisition time plus the local maximum age.
 * The application owns source authentication, approval and scheduling of retrievals.
 * Pass connections returned by this object to {@link SamlServiceProvider}. Its operations
 * check the snapshot both before processing and before releasing a successful result.
 *
 * @since 1.1.0
 */
@ThreadSafe
public final class SamlIdentityProviderRollover {
    private final @NonNull String connectionId;
    private final @NonNull String entityId;
    private final @NonNull Duration maximumAge;
    private final @NonNull Clock clock;
    private final @NonNull SamlRolloverPolicy policy;
    private final @NonNull ReentrantLock lock = new ReentrantLock();
    private @Nullable Instant clockFloor;
    private @Nullable Instant lastAcquisition;
    private @Nullable Instant expiresAt;
    private @Nullable Instant refreshAt;
    private @Nullable SamlIdentityProvider current;

    private SamlIdentityProviderRollover(@NonNull String connectionId, @NonNull String entityId,
            @NonNull Duration maximumAge, @NonNull Clock clock,
            @NonNull SamlRolloverPolicy policy) {
        this.connectionId = connectionId;
        this.entityId = entityId;
        this.maximumAge = maximumAge;
        this.clock = clock;
        this.policy = policy;
    }

    /**
     * Creates an empty connection with an acquisition-age limit. Lookups remain empty until
     * a fresh, approved descriptor for the exact entity is installed.
     * @param connectionId stable application-assigned account and replay namespace
     * @param entityId exact entity identifier from trusted configuration
     * @param maximumAcquisitionAge positive maximum age of an approved retrieval
     * @param clock trusted clock used for activation and operation admission
     * @return the empty rollover manager
     * @since 1.1.0
     */
    public static @NonNull SamlIdentityProviderRollover fromConnection(@NonNull String connectionId,
            @NonNull String entityId, @NonNull Duration maximumAcquisitionAge, @NonNull Clock clock) {
        return fromConnection(connectionId, entityId, maximumAcquisitionAge, clock, SamlRolloverPolicy.builder().build());
    }

    /**
     * Creates an empty manager with a fixed application policy for every installed connection.
     * The manager assigns the connection ID and obtains endpoints and signing keys from each
     * approved descriptor.
     * @param connectionId stable application-assigned account and replay namespace
     * @param entityId exact entity identifier from trusted configuration
     * @param maximumAcquisitionAge positive maximum age of an approved retrieval
     * @param clock trusted clock used for activation and operation admission
     * @param policy application policy such as required assertion signatures
     * @return the empty rollover manager
     * @since 1.1.0
     */
    public static @NonNull SamlIdentityProviderRollover fromConnection(@NonNull String connectionId,
            @NonNull String entityId, @NonNull Duration maximumAcquisitionAge, @NonNull Clock clock,
            @NonNull SamlRolloverPolicy policy) {
        if (!PendingSamlAuthenticationCodec.fitsText(Objects.requireNonNull(connectionId), 256)
                || !PendingSamlAuthenticationCodec.fitsText(Objects.requireNonNull(entityId), 2048)
                || Objects.requireNonNull(maximumAcquisitionAge).isNegative() || maximumAcquisitionAge.isZero())
            throw new IllegalArgumentException("Invalid SAML metadata rollover configuration");
        return new SamlIdentityProviderRollover(connectionId, entityId, maximumAcquisitionAge,
                Objects.requireNonNull(clock), Objects.requireNonNull(policy));
    }

    /**
     * Rebuilds and replaces the whole connection using the configured local policy.
     * The manager supplies its fixed connection ID. Equal or older acquisitions, future
     * acquisitions and snapshots already at their effective expiry are rejected.
     * A failed refresh preserves the previous snapshot until its own deadline.
     * A snapshot is installed without any endpoint that its metadata reports in
     * {@link SamlIdentityProviderMetadata#getDroppedEndpoints()}, so check that map before
     * replacing a connection whose logout must keep working.
     * @param metadata parsed metadata whose source and changes the application approved
     * @param acquiredAt original trusted retrieval time
     * @return the installation outcome
     * @since 1.1.0
     */
    @CheckReturnValue
    public @NonNull Update replaceApprovedMetadata(@NonNull SamlIdentityProviderMetadata metadata,
            @NonNull Instant acquiredAt) {
        Objects.requireNonNull(metadata);
        Objects.requireNonNull(acquiredAt);
        if (!entityId.equals(metadata.getEntityId())) return Update.REJECTED;
        SamlIdentityProvider candidate;
        try {
            candidate = policy.connection(metadata, connectionId, this);
        } catch (IllegalStateException invalid) {
            return Update.REJECTED;
        }
        Instant expiry;
        try { expiry = acquiredAt.plus(maximumAge); }
        catch (DateTimeException | ArithmeticException overflow) { expiry = Instant.MAX; }
        Instant metadataExpiry = metadata.getValidUntil().orElse(null);
        if (metadataExpiry != null && metadataExpiry.isBefore(expiry)) expiry = metadataExpiry;
        Instant cacheRefresh = metadata.getCacheRefreshAt(acquiredAt).orElse(expiry);
        lock.lock();
        try {
            Instant now = time();
            if (now == null) return Update.UNAVAILABLE;
            if (acquiredAt.isAfter(now) || !now.isBefore(expiry)
                    || (lastAcquisition != null && !acquiredAt.isAfter(lastAcquisition))) return Update.REJECTED;
            current = candidate;
            lastAcquisition = acquiredAt;
            expiresAt = expiry;
            refreshAt = cacheRefresh.isBefore(expiry) ? cacheRefresh : expiry;
            return Update.INSTALLED;
        } finally { lock.unlock(); }
    }

    /**
     * Returns the current admitted snapshot. An empty result means no connection can
     * currently be used, including when the trusted clock is unavailable or moved backward.
     * A cached snapshot also loses admission at replacement or expiry.
     * @return current managed connection
     * @since 1.1.0
     */
    public @NonNull Optional<@NonNull SamlIdentityProvider> getCurrent() {
        lock.lock();
        try {
            return Optional.ofNullable(admitted());
        } finally { lock.unlock(); }
    }

    /**
     * Returns the time by which the application should refresh the last installed snapshot.
     * It is the earliest of the advertised cache refresh, the metadata expiry and the local
     * acquisition-age deadline. A zero cache duration can make every refresh immediately due.
     * The application schedules and rate-limits retrievals. Use {@link #getCurrent()} for
     * connection admission, including while waiting to fetch again.
     * @return refresh time of the last approved installation, or empty before the first installation
     * @since 1.1.0
     */
    public @NonNull Optional<@NonNull Instant> getRefreshAt() {
        lock.lock();
        try {
            return Optional.ofNullable(refreshAt);
        } finally { lock.unlock(); }
    }

    @SuppressWarnings("ReferenceEquality")
    boolean isCurrent(@NonNull SamlIdentityProvider candidate) {
        lock.lock();
        try {
            return admitted() == candidate;
        } finally { lock.unlock(); }
    }

    private @Nullable SamlIdentityProvider admitted() {
        Instant now = time();
        return now != null && expiresAt != null && now.isBefore(expiresAt) ? current : null;
    }

    // Lock held. Never lower the floor, including after observing expiry.
    private @Nullable Instant time() {
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException unavailable) { return null; }
        if (now == null || (clockFloor != null && now.isBefore(clockFloor))) return null;
        clockFloor = now;
        return now;
    }

    /**
     * Describes the manager without identifying its provider or trust configuration.
     * @return redacted description
     * @since 1.1.0
     */
    @Override public @NonNull String toString() { return "SamlIdentityProviderRollover{<redacted>}"; }

    /**
     * Outcome of a replacement attempt.
     * @since 1.1.0
     */
    @Immutable
    public enum Update {
        /** The new metadata is active. */ INSTALLED,
        /** The metadata, connection configuration or acquisition time was inadmissible. */ REJECTED,
        /** The trusted clock was unavailable or moved backward. */ UNAVAILABLE
    }
}
