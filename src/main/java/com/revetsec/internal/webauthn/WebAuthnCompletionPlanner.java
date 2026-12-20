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

package com.revetsec.internal.webauthn;

import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnStoreEntry;
import com.revetsec.webauthn.WebAuthnStoreKey;
import com.revetsec.webauthn.WebAuthnStoreSnapshot;
import com.revetsec.webauthn.WebAuthnStoreWrite;
import com.revetsec.webauthn.WebAuthnSettings;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import com.revetsec.StoreTimeObservation;
import com.revetsec.internal.StoreTimeAccess;
import java.time.ZoneOffset;

import javax.annotation.concurrent.Immutable;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Two-read registration and authentication transaction planner. The first read supplies the
 * sealed challenge and lets the bounded browser parser discover a credential/account key. The
 * expanded read must include the same ceremony and clock again; every acceptance predicate and
 * mutation then participates in one store write. A plan is not a verification proof. Callers
 * must obtain a timely confirmed commit and satisfy the external recovery admission gate.
 */
final class WebAuthnCompletionPlanner {
    private final @NonNull String namespace;
    private final @NonNull String relyingPartyId;
    private final @NonNull WebAuthnCeremonyRecordCodec ceremonies;
    private final @NonNull WebAuthnCredentialRecordCodec credentials;
    private final @NonNull WebAuthnCredentialIndex indexes;
    private final @NonNull WebAuthnAccountFence fences;
    private final @NonNull WebAuthnNamespaceClock namespaceClock;
    private final @NonNull WebAuthnSettings settings;

    WebAuthnCompletionPlanner(@NonNull String namespace, @NonNull String relyingPartyId,
            @NonNull WebAuthnRecordCodec records) {
        this(namespace, relyingPartyId, records, WebAuthnSettings.builder().build());
    }

    WebAuthnCompletionPlanner(@NonNull String namespace, @NonNull String relyingPartyId,
            @NonNull WebAuthnRecordCodec records, @NonNull WebAuthnSettings settings) {
        this.namespace = requireNonNull(namespace);
        this.relyingPartyId = requireNonNull(relyingPartyId);
        requireNonNull(records);
        this.ceremonies = new WebAuthnCeremonyRecordCodec(namespace, relyingPartyId, records);
        this.credentials = new WebAuthnCredentialRecordCodec(namespace, relyingPartyId, records);
        this.indexes = new WebAuthnCredentialIndex(namespace, relyingPartyId, records);
        this.fences = new WebAuthnAccountFence(namespace, relyingPartyId, records);
        this.namespaceClock = new WebAuthnNamespaceClock(namespace, relyingPartyId, records);
        this.settings = requireNonNull(settings);
    }

    @NonNull Set<@NonNull WebAuthnStoreKey> firstKeys(byte @NonNull [] ceremonyId) {
        return Set.of(WebAuthnStoreKey.forCeremony(this.namespace, this.relyingPartyId,
                requireNonNull(ceremonyId)), this.namespaceClock.key());
    }

    @NonNull RegistrationInspection inspectRegistration(
            @NonNull WebAuthnStoreSnapshot first, byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody,
            @NonNull Clock clock) throws WebAuthnRecordException, WebAuthnResponseException {
        clock = admittedClock(first);
        WebAuthnCeremonyState pending = firstPending(first, ceremonyId, browserBinding,
                WebAuthnCeremonyState.Kind.REGISTRATIONS, clock);
        byte[] handle = pending.expectedHandle();
        if (handle == null) throw new WebAuthnRecordException();
        WebAuthnResponseJson.Registration registration = response(pending)
                .parseRegistration(pending.kind(), responseBody, pending.challenge());
        Set<WebAuthnStoreKey> keys = completeKeys(ceremonyId, registration.data().credentialId(), handle);
        return new RegistrationInspection(pending, registration, keys);
    }

    /**
     * Accepts only a ceremony of exactly this kind, account and purpose, so each public completion method can return
     * only its own proof. A ceremony that belongs elsewhere is refused before its response is read and stays pending.
     * A second factor after a passkey sign-in also needs the ID of that passkey, which must still be registered, and
     * refuses it as the second factor.
     */
    @NonNull AuthenticationInspection inspectAuthentication(WebAuthnCeremonyState.@NonNull Kind kind,
            byte @Nullable [] expectedHandle, @Nullable String expectedPurpose, byte @Nullable [] firstFactorId,
            @NonNull WebAuthnStoreSnapshot first, byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody,
            @NonNull Clock clock) throws WebAuthnRecordException, WebAuthnResponseException {
        clock = admittedClock(first);
        if (kind.isRegistration()) throw new IllegalArgumentException("Not an assertion");
        if ((kind == WebAuthnCeremonyState.Kind.SECOND_FACTOR_AFTER_PASSKEY) != (firstFactorId != null))
            throw new IllegalArgumentException("Invalid first factor");
        WebAuthnCeremonyState pending = firstPending(first, ceremonyId, browserBinding, Set.of(kind), clock);
        byte[] pinned = pending.expectedHandle();
        if (!sameAccount(pinned, expectedHandle))
            throw new WebAuthnResponseException(WebAuthnRejectionReason.ACCOUNT_MISMATCH);
        if (!Objects.equals(pending.actionPurpose(), expectedPurpose))
            throw new WebAuthnResponseException(WebAuthnRejectionReason.CEREMONY_MISMATCH);
        WebAuthnResponseJson.Assertion assertion = response(pending)
                .parseAssertion(pending.kind(), responseBody, pending.challenge());
        byte[] asserted = assertion.userHandle();
        if (pinned != null && asserted != null && !MessageDigest.isEqual(pinned, asserted))
            throw new WebAuthnResponseException(WebAuthnRejectionReason.ACCOUNT_MISMATCH);
        if (firstFactorId != null && MessageDigest.isEqual(firstFactorId, assertion.credentialId()))
            throw new WebAuthnResponseException(WebAuthnRejectionReason.CREDENTIAL_IS_FIRST_FACTOR);
        byte[] handle = pinned != null ? pinned : asserted;
        if (handle == null) throw new WebAuthnResponseException();
        Set<WebAuthnStoreKey> keys = completeKeys(ceremonyId, assertion.credentialId(), handle);
        return new AuthenticationInspection(pending, assertion, handle, firstFactorId, keys);
    }

    /** Two absent handles match: a discoverable sign-in pins no account. */
    private static boolean sameAccount(byte @Nullable [] pinned, byte @Nullable [] expected) {
        if (pinned == null || expected == null) return pinned == null && expected == null;
        return MessageDigest.isEqual(pinned, expected);
    }

    @NonNull Preparation prepareRegistration(@NonNull RegistrationInspection inspected,
            @NonNull WebAuthnStoreSnapshot expanded, @NonNull Clock clock)
            throws WebAuthnRecordException, WebAuthnResponseException {
        requireNonNull(inspected);
        requireNonNull(expanded);
        requireNonNull(clock);
        if (!expanded.getEntries().keySet().equals(inspected.keys))
            throw new IllegalArgumentException("Incomplete WebAuthn registration read");
        clock = admittedClock(expanded);
        Instant observedAt = clock.instant();
        WebAuthnCeremonyConsumption.Prepared consumed = recheck(inspected.pending, expanded,
                observedAt, clock);
        if (consumed == null) return Preparation.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        byte[] handle = inspected.pending.expectedHandle();
        if (handle == null) throw new WebAuthnRecordException();
        byte[] id = inspected.registration.data().credentialId();
        WebAuthnStoreKey credentialKey = WebAuthnStoreKey.forCredential(this.namespace,
                this.relyingPartyId, id);
        WebAuthnStoreKey indexKey = WebAuthnStoreKey.forAccountCredentialIndex(this.namespace,
                this.relyingPartyId, handle);
        WebAuthnStoreKey fenceKey = WebAuthnStoreKey.forAccountFence(this.namespace,
                this.relyingPartyId, handle);
        boolean newAccount = expanded.getEntry(fenceKey) instanceof WebAuthnStoreEntry.Absent;
        if (newAccount) {
            // An index without its permanent fence is inconsistent, not a new account.
            if (!(expanded.getEntry(indexKey) instanceof WebAuthnStoreEntry.Absent))
                throw new WebAuthnRecordException();
        } else {
            WebAuthnRejectionReason refusal = fenceRefusal(expanded, fenceKey, clock);
            if (refusal != null) return Preparation.rejected(refusal);
        }
        if (expanded.getEntry(credentialKey) instanceof WebAuthnStoreEntry.Present present) {
            this.credentials.decodeRecord(credentialKey, present.getSealedBytes(), clock);
            return Preparation.rejected(WebAuthnRejectionReason.CREDENTIAL_ALREADY_REGISTERED);
        }
        WebAuthnStoreEntry indexEntry = expanded.getEntry(indexKey);
        WebAuthnCredentialIndex.State index = indexEntry instanceof WebAuthnStoreEntry.Present present
                ? this.indexes.decode(indexKey, present.getSealedBytes(), clock) : this.indexes.empty(handle);
        if (index.contains(id)) throw new WebAuthnRecordException();
        if (index.size() >= this.settings.getMaximumExcludedCredentials())
            return Preparation.rejected(WebAuthnRejectionReason.CREDENTIAL_LIMIT_REACHED);
        WebAuthnCredentialState credential;
        try {
            credential = WebAuthnCredentialState.fromRegistration(inspected.pending.kind(),
                    inspected.registration.data(), handle);
        } catch (WebAuthnCborException failure) {
            throw new WebAuthnResponseException(failure.reason());
        }
        var encodedCredential = this.credentials.encode(credential, observedAt);
        var encodedIndex = this.indexes.encode(index.withAdded(id, inspected.registration.transports()), observedAt);
        List<WebAuthnStoreWrite.Mutation> changes = new ArrayList<>(4);
        changes.add(consumed.mutation());
        changes.add(WebAuthnStoreWrite.Mutation.insert(encodedCredential.key(),
                encodedCredential.sealedBytes()));
        changes.add(indexEntry instanceof WebAuthnStoreEntry.Present
                ? WebAuthnStoreWrite.Mutation.replace(encodedIndex.key(), encodedIndex.sealedBytes())
                : WebAuthnStoreWrite.Mutation.insert(encodedIndex.key(), encodedIndex.sealedBytes()));
        if (newAccount) {
            var encodedFence = this.fences.encode(handle, true, observedAt);
            changes.add(WebAuthnStoreWrite.Mutation.insert(encodedFence.key(), encodedFence.sealedBytes()));
        }
        requireEstablishedRoot(expanded, observedAt, clock);
        return Preparation.candidate(WebAuthnStoreWrite.fromSnapshotAndMutations(expanded, changes, StoreTimeAccess.get().fromObservation((StoreTimeObservation.Healthy) expanded.getTimeObservation(), observedAt, inspected.expiresAt())), credential);
    }

    @NonNull Preparation prepareAuthentication(@NonNull AuthenticationInspection inspected,
            @NonNull WebAuthnStoreSnapshot expanded, @NonNull Clock clock)
            throws WebAuthnRecordException {
        requireNonNull(inspected);
        requireNonNull(expanded);
        requireNonNull(clock);
        if (!expanded.getEntries().keySet().equals(inspected.keys))
            throw new IllegalArgumentException("Incomplete WebAuthn authentication read");
        clock = admittedClock(expanded);
        Instant observedAt = clock.instant();
        WebAuthnCeremonyConsumption.Prepared consumed = recheck(inspected.pending, expanded,
                observedAt, clock);
        if (consumed == null) return Preparation.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        byte[] id = inspected.assertion.credentialId();
        byte[] handle = inspected.userHandle();
        WebAuthnStoreKey credentialKey = WebAuthnStoreKey.forCredential(this.namespace,
                this.relyingPartyId, id);
        WebAuthnStoreKey indexKey = WebAuthnStoreKey.forAccountCredentialIndex(this.namespace,
                this.relyingPartyId, handle);
        WebAuthnStoreKey fenceKey = WebAuthnStoreKey.forAccountFence(this.namespace,
                this.relyingPartyId, handle);
        WebAuthnRejectionReason refusal = fenceRefusal(expanded, fenceKey, clock);
        if (refusal != null) return Preparation.rejected(refusal);
        if (!(expanded.getEntry(credentialKey) instanceof WebAuthnStoreEntry.Present presentCredential))
            return Preparation.rejected(WebAuthnRejectionReason.CREDENTIAL_UNKNOWN);
        WebAuthnCredentialRecordCodec.Decoded decoded = this.credentials.decodeRecord(
                credentialKey, presentCredential.getSealedBytes(), clock);
        if (decoded.isRevoked()) return Preparation.rejected(WebAuthnRejectionReason.CREDENTIAL_REMOVED);
        WebAuthnCredentialState stored = decoded.activeState();
        if (stored == null) throw new WebAuthnRecordException();
        if (!MessageDigest.isEqual(decoded.userHandle(), handle))
            return Preparation.rejected(WebAuthnRejectionReason.ACCOUNT_MISMATCH);
        if (!(expanded.getEntry(indexKey) instanceof WebAuthnStoreEntry.Present presentIndex))
            throw new WebAuthnRecordException();
        WebAuthnCredentialIndex.State index = this.indexes.decode(indexKey,
                presentIndex.getSealedBytes(), clock);
        if (!index.contains(id)) throw new WebAuthnRecordException();
        if (inspected.firstFactorId != null && !index.contains(inspected.firstFactorId))
            return Preparation.rejected(WebAuthnRejectionReason.CREDENTIAL_REMOVED);
        var assessment = stored.assess(inspected.pending.kind(), inspected.assertion,
                inspected.pending.expectedHandle());
        if (assessment.status() == WebAuthnCredentialState.Assessment.Status.REJECTED)
            return Preparation.rejected(requireNonNull(assessment.reason()));
        if (assessment.status() == WebAuthnCredentialState.Assessment.Status.UNAVAILABLE)
            return Preparation.unavailable();
        WebAuthnCredentialState updated = assessment.candidate().orElseThrow();
        var encoded = this.credentials.encode(updated, observedAt);
        List<WebAuthnStoreWrite.Mutation> changes = new ArrayList<>(3);
        changes.add(consumed.mutation());
        changes.add(WebAuthnStoreWrite.Mutation.replace(encoded.key(), encoded.sealedBytes()));
        requireEstablishedRoot(expanded, observedAt, clock);
        return Preparation.candidate(WebAuthnStoreWrite.fromSnapshotAndMutations(expanded, changes, StoreTimeAccess.get().fromObservation((StoreTimeObservation.Healthy) expanded.getTimeObservation(), observedAt, inspected.expiresAt())), updated);
    }

    private @NonNull WebAuthnCeremonyState firstPending(@NonNull WebAuthnStoreSnapshot first,
            byte @NonNull [] ceremonyId, byte @NonNull [] browserBinding,
            @NonNull Set<WebAuthnCeremonyState.@NonNull Kind> acceptedKinds, @NonNull Clock clock)
            throws WebAuthnRecordException, WebAuthnResponseException {
        requireNonNull(first);
        requireNonNull(clock);
        WebAuthnStoreKey key = WebAuthnStoreKey.forCeremony(this.namespace,
                this.relyingPartyId, requireNonNull(ceremonyId));
        if (!first.getEntries().keySet().equals(firstKeys(ceremonyId)))
            throw new IllegalArgumentException("Invalid first WebAuthn read");
        var time = this.namespaceClock.prepare(first, clock.instant(), clock);
        if (!(first.getEntry(key) instanceof WebAuthnStoreEntry.Present))
            throw new WebAuthnResponseException(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        return WebAuthnCeremonyConsumption.prepare(first, this.ceremonies, key, ceremonyId,
                requireNonNull(browserBinding), acceptedKinds, time, clock).pending();
    }

    /** Returns null if the ceremony that passed the first read was completed, expired or replaced since then. */
    private WebAuthnCeremonyConsumption.@Nullable Prepared recheck(@NonNull WebAuthnCeremonyState first,
            @NonNull WebAuthnStoreSnapshot expanded, @NonNull Instant observedAt,
            @NonNull Clock clock) throws WebAuthnRecordException {
        WebAuthnStoreKey key = WebAuthnStoreKey.forCeremony(this.namespace,
                this.relyingPartyId, first.ceremonyId());
        var time = this.namespaceClock.prepare(expanded, observedAt, clock);
        WebAuthnCeremonyConsumption.Prepared candidate;
        try {
            candidate = WebAuthnCeremonyConsumption.prepare(expanded, this.ceremonies, key,
                    first.ceremonyId(), first.browserBinding(), Set.of(first.kind()), time, clock);
        } catch (WebAuthnResponseException noLongerPending) {
            return null;
        }
        return first.samePendingAs(candidate.pending()) ? candidate : null;
    }

    /** Returns null for an active account. An account without a fence has never registered a credential. */
    private @Nullable WebAuthnRejectionReason fenceRefusal(@NonNull WebAuthnStoreSnapshot snapshot,
            @NonNull WebAuthnStoreKey key, @NonNull Clock clock) throws WebAuthnRecordException {
        if (!(snapshot.getEntry(key) instanceof WebAuthnStoreEntry.Present present))
            return WebAuthnRejectionReason.CREDENTIAL_UNKNOWN;
        return this.fences.decode(key, present.getSealedBytes(), clock).isActive()
                ? null : WebAuthnRejectionReason.ACCOUNT_DISABLED;
    }

    private @NonNull WebAuthnResponseJson response(@NonNull WebAuthnCeremonyState pending) {
        return new WebAuthnResponseJson(new WebAuthnClientData(this.relyingPartyId,
                pending.allowedOrigins(), this.settings.getMaximumClientDataJsonBytes()),
                this.settings.getMaximumResponseBodyBytes(),
                this.settings.getMaximumClientDataJsonBytes(),
                this.settings.getMaximumAttestationObjectBytes(),
                this.settings.getMaximumAuthenticatorDataBytes());
    }

    private @NonNull Set<@NonNull WebAuthnStoreKey> completeKeys(byte @NonNull [] ceremonyId,
            byte @NonNull [] credentialId, byte @NonNull [] handle) {
        return Set.of(WebAuthnStoreKey.forCeremony(this.namespace, this.relyingPartyId, ceremonyId),
                this.namespaceClock.key(),
                WebAuthnStoreKey.forCredential(this.namespace, this.relyingPartyId, credentialId),
                WebAuthnStoreKey.forAccountCredentialIndex(this.namespace, this.relyingPartyId, handle),
                WebAuthnStoreKey.forAccountFence(this.namespace, this.relyingPartyId, handle));
    }

    private void requireEstablishedRoot(@NonNull WebAuthnStoreSnapshot snapshot, @NonNull Instant observedAt,
            @NonNull Clock clock)
            throws WebAuthnRecordException {
        WebAuthnStoreWrite.Mutation mutation = this.namespaceClock.prepare(
                snapshot, observedAt, clock).mutation();
        if (mutation != null) throw new WebAuthnRecordException();
    }

    private static @NonNull Clock admittedClock(@NonNull WebAuthnStoreSnapshot snapshot) throws WebAuthnRecordException {
        if (!(snapshot.getTimeObservation() instanceof StoreTimeObservation.Healthy healthy)) throw new WebAuthnRecordException();
        return Clock.fixed(healthy.getObservedAt(), ZoneOffset.UTC);
    }

    @Immutable
    static final class RegistrationInspection {
        private final @NonNull WebAuthnCeremonyState pending;
        private final WebAuthnResponseJson.@NonNull Registration registration;
        private final @NonNull Set<@NonNull WebAuthnStoreKey> keys;
        private RegistrationInspection(@NonNull WebAuthnCeremonyState pending,
                WebAuthnResponseJson.@NonNull Registration registration,
                @NonNull Set<@NonNull WebAuthnStoreKey> keys) {
            this.pending = pending;
            this.registration = registration;
            this.keys = keys;
        }
        @NonNull WebAuthnCeremonyState pending() { return this.pending; }
        @NonNull Set<@NonNull WebAuthnStoreKey> expandedKeys() { return this.keys; }
        @NonNull Instant expiresAt() { return this.pending.expiresAt(); }
        byte @NonNull [] approvedHandle() { return requireNonNull(this.pending.expectedHandle()); }
        byte @NonNull [] credentialId() { return this.registration.data().credentialId(); }
        byte @NonNull [] aaguid() { return this.registration.data().aaguid(); }
        boolean userVerified() { return this.registration.data().userVerified(); }
        boolean backupEligible() { return this.registration.data().backupEligible(); }
        boolean backedUp() { return this.registration.data().backedUp(); }
        WebAuthnCeremonyState.@NonNull Kind kind() { return this.pending.kind(); }
        @Override public @NonNull String toString() { return "RegistrationInspection{<unverified>}"; }
    }

    @Immutable
    static final class AuthenticationInspection {
        private final @NonNull WebAuthnCeremonyState pending;
        private final WebAuthnResponseJson.@NonNull Assertion assertion;
        private final byte @NonNull [] userHandle;
        private final byte @Nullable [] firstFactorId;
        private final @NonNull Set<@NonNull WebAuthnStoreKey> keys;
        private AuthenticationInspection(@NonNull WebAuthnCeremonyState pending,
                WebAuthnResponseJson.@NonNull Assertion assertion, byte @NonNull [] userHandle,
                byte @Nullable [] firstFactorId, @NonNull Set<@NonNull WebAuthnStoreKey> keys) {
            this.pending = pending;
            this.assertion = assertion;
            this.userHandle = userHandle.clone();
            this.firstFactorId = firstFactorId == null ? null : firstFactorId.clone();
            this.keys = keys;
        }
        @NonNull WebAuthnCeremonyState pending() { return this.pending; }
        @NonNull Set<@NonNull WebAuthnStoreKey> expandedKeys() { return this.keys; }
        @NonNull Instant expiresAt() { return this.pending.expiresAt(); }
        /** The account of the ceremony if it has one, otherwise the account that the response names. */
        byte @NonNull [] userHandle() { return this.userHandle.clone(); }
        byte @NonNull [] credentialId() { return this.assertion.credentialId(); }
        boolean userVerified() { return this.assertion.flags().userVerified(); }
        boolean backupEligible() { return this.assertion.flags().backupEligible(); }
        boolean backedUp() { return this.assertion.flags().backedUp(); }
        WebAuthnCeremonyState.@NonNull Kind kind() { return this.pending.kind(); }
        @Override public @NonNull String toString() { return "AuthenticationInspection{<unverified>}"; }
    }

    @Immutable
    static final class Preparation {
        enum Status { CANDIDATE, REJECTED, UNAVAILABLE }
        private static final @NonNull Preparation UNAVAILABLE =
                new Preparation(Status.UNAVAILABLE, null, null, false);
        private final @NonNull Status status;
        private final @Nullable WebAuthnRejectionReason reason;
        private final @Nullable WebAuthnStoreWrite write;
        private final boolean userVerificationEstablished;
        private Preparation(@NonNull Status status, @Nullable WebAuthnRejectionReason reason,
                @Nullable WebAuthnStoreWrite write, boolean userVerificationEstablished) {
            this.status = status;
            this.reason = reason;
            this.write = write;
            this.userVerificationEstablished = userVerificationEstablished;
        }
        private static @NonNull Preparation candidate(@NonNull WebAuthnStoreWrite write,
                @NonNull WebAuthnCredentialState credential) {
            return new Preparation(Status.CANDIDATE, null, write, credential.userVerificationEstablished());
        }
        private static @NonNull Preparation rejected(@NonNull WebAuthnRejectionReason reason) {
            return new Preparation(Status.REJECTED, requireNonNull(reason), null, false);
        }
        private static @NonNull Preparation unavailable() { return UNAVAILABLE; }
        @NonNull Status status() { return this.status; }
        /** Present only for REJECTED. */
        @Nullable WebAuthnRejectionReason reason() { return this.reason; }
        @NonNull Optional<@NonNull WebAuthnStoreWrite> write() { return Optional.ofNullable(this.write); }
        /** What the credential record says, not what this response showed. Meaningful only for CANDIDATE. */
        boolean userVerificationEstablished() { return this.userVerificationEstablished; }
        @Override public @NonNull String toString() { return "Preparation{" + this.status + ", no proof}"; }
    }
}
