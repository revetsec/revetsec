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

import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnStoreSnapshot;
import com.revetsec.webauthn.WebAuthnStoreWrite;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * A bounded two-read completion attempt, retried only after a confirmed no-effect conflict.
 * Store commitment is factual even when output cannot pass final admission. Only a fresh stable-root
 * checkpoint under the original time/budget/permit bounds can release a verified fact.
 */
final class WebAuthnCompletionRunner {
    private final @NonNull WebAuthnStoreCoordinator coordinator;
    private final @NonNull WebAuthnCompletionPlanner planner;
    private final @NonNull WebAuthnRecoveryGate recoveryGate;

    WebAuthnCompletionRunner(@NonNull WebAuthnStoreCoordinator coordinator,
            @NonNull WebAuthnCompletionPlanner planner, @NonNull Clock clock,
            @NonNull WebAuthnRecoveryGate recoveryGate) {
        this.coordinator = requireNonNull(coordinator);
        this.planner = requireNonNull(planner);
        requireNonNull(clock);
        this.recoveryGate = requireNonNull(recoveryGate);
    }

    @NonNull Outcome completeRegistration(byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        return completeRegistrationFact(ceremonyId, browserBinding, responseBody).outcome();
    }

    @NonNull Completion completeRegistrationFact(byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        requireNonNull(ceremonyId);
        requireNonNull(browserBinding);
        requireNonNull(responseBody);
        var attempt = this.coordinator.begin();
        return withAdmission(attempt, () -> completeRegistrationAdmitted(
                attempt, ceremonyId, browserBinding, responseBody));
    }

    private @NonNull Completion completeRegistrationAdmitted(
            WebAuthnStoreCoordinator.@NonNull Attempt attempt, byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        var first = attempt.read(this.planner.firstKeys(ceremonyId));
        if (!first.isAvailable()) return Completion.failure(Outcome.UNAVAILABLE);
        WebAuthnStoreSnapshot firstSnapshot = first.getSnapshot();
        WebAuthnCompletionPlanner.RegistrationInspection inspected;
        try {
            inspected = this.planner.inspectRegistration(firstSnapshot, ceremonyId,
                    browserBinding, responseBody, attempt.authorityClock());
        } catch (WebAuthnResponseException failure) {
            return Completion.rejected(failure.reason());
        } catch (WebAuthnRecordException failure) {
            return Completion.failure(Outcome.UNAVAILABLE);
        }
        if (!attempt.pinCeremony(inspected.pending()))
            return Completion.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        var expanded = attempt.readExpanded(inspected.expandedKeys());
        if (!expanded.isAvailable()) return Completion.failure(Outcome.UNAVAILABLE);
        WebAuthnStoreSnapshot snapshot = expanded.getSnapshot();
        WebAuthnCompletionPlanner.Preparation preparation;
        try {
            preparation = this.planner.prepareRegistration(inspected, snapshot, attempt.authorityClock());
        } catch (WebAuthnResponseException failure) {
            return Completion.rejected(failure.reason());
        } catch (WebAuthnRecordException failure) {
            return Completion.failure(Outcome.UNAVAILABLE);
        }
        return finish(attempt, preparation, inspected.expiresAt(), () -> new VerifiedFact(
                inspected.kind(), inspected.approvedHandle(), inspected.credentialId(),
                inspected.aaguid(), inspected.backupEligible(), inspected.backedUp(), inspected.userVerified(),
                preparation.userVerificationEstablished(), attempt.committedAt()));
    }

    @NonNull Outcome completeAuthentication(byte @NonNull [] ceremonyId,
            byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        return completeAuthenticationFact(WebAuthnCeremonyState.Kind.DISCOVERABLE_AUTHENTICATION, null, null, null,
                ceremonyId, browserBinding, responseBody).outcome();
    }

    @NonNull Completion completeAuthenticationFact(WebAuthnCeremonyState.@NonNull Kind kind,
            byte @Nullable [] expectedHandle, @Nullable String expectedPurpose, byte @Nullable [] firstFactorId,
            byte @NonNull [] ceremonyId, byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        requireNonNull(kind);
        requireNonNull(ceremonyId);
        requireNonNull(browserBinding);
        requireNonNull(responseBody);
        var attempt = this.coordinator.begin();
        return withAdmission(attempt, () -> completeAuthenticationAdmitted(attempt, kind, expectedHandle,
                expectedPurpose, firstFactorId, ceremonyId, browserBinding, responseBody));
    }

    private @NonNull Completion completeAuthenticationAdmitted(
            WebAuthnStoreCoordinator.@NonNull Attempt attempt, WebAuthnCeremonyState.@NonNull Kind kind,
            byte @Nullable [] expectedHandle, @Nullable String expectedPurpose, byte @Nullable [] firstFactorId,
            byte @NonNull [] ceremonyId, byte @NonNull [] browserBinding, byte @NonNull [] responseBody) {
        var first = attempt.read(this.planner.firstKeys(ceremonyId));
        if (!first.isAvailable()) return Completion.failure(Outcome.UNAVAILABLE);
        WebAuthnStoreSnapshot firstSnapshot = first.getSnapshot();
        WebAuthnCompletionPlanner.AuthenticationInspection inspected;
        try {
            inspected = this.planner.inspectAuthentication(kind, expectedHandle, expectedPurpose, firstFactorId,
                    firstSnapshot, ceremonyId, browserBinding, responseBody, attempt.authorityClock());
        } catch (WebAuthnResponseException failure) {
            return Completion.rejected(failure.reason());
        } catch (WebAuthnRecordException failure) {
            return Completion.failure(Outcome.UNAVAILABLE);
        }
        if (!attempt.pinCeremony(inspected.pending()))
            return Completion.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        var expanded = attempt.readExpanded(inspected.expandedKeys());
        if (!expanded.isAvailable()) return Completion.failure(Outcome.UNAVAILABLE);
        WebAuthnStoreSnapshot snapshot = expanded.getSnapshot();
        WebAuthnCompletionPlanner.Preparation preparation;
        try {
            preparation = this.planner.prepareAuthentication(inspected, snapshot, attempt.authorityClock());
        } catch (WebAuthnRecordException failure) {
            return Completion.failure(Outcome.UNAVAILABLE);
        }
        return finish(attempt, preparation, inspected.expiresAt(), () -> new VerifiedFact(
                inspected.kind(), inspected.userHandle(), inspected.credentialId(),
                null, inspected.backupEligible(), inspected.backedUp(), inspected.userVerified(),
                preparation.userVerificationEstablished(), attempt.committedAt()));
    }

    /** The permit covers preparation, commitment, final admission and release eligibility. */
    private @NonNull Completion withAdmission(WebAuthnStoreCoordinator.@NonNull Attempt attempt,
            @NonNull Supplier<@NonNull Completion> operation) {
        Duration budget=attempt.remainingBudget();
        if(budget==null)return Completion.failure(Outcome.UNAVAILABLE);
        WebAuthnRecoveryGate.Permit permit;
        try{permit=this.recoveryGate.acquire(budget);}
        catch(VirtualMachineError fatal){throw fatal;}
        catch(Throwable failure){WebAuthnStoreCoordinator.preserveInterrupt(failure);return Completion.failure(Outcome.UNAVAILABLE);}
        if(permit==null)return Completion.failure(Outcome.UNAVAILABLE);
        attempt.admit(permit);
        Completion result=Completion.failure(Outcome.UNAVAILABLE);
        Instant upper=null;
        try{
            if(attempt.remainingBudget()!=null && isCurrent(permit)){
                do{result=operation.get();}while(attempt.retryAfterConflict());
                if(normal(result)){
                    upper=result.outcome()==Outcome.COMMITTED_NO_PROOF?attempt.releaseBefore():null;
                    if(!attempt.finalAdmission(upper))result=failed(attempt);
                }
                if(attempt.remainingBudget()==null || !isCurrent(permit))result=failed(attempt);
            }
        }catch(VirtualMachineError fatal){closePermit(permit);throw fatal;}
        catch(Throwable failure){WebAuthnStoreCoordinator.preserveInterrupt(failure);result=failed(attempt);}
        if(!closePermit(permit))result=failed(attempt);
        if(normal(result) && !attempt.releaseAllowed(upper))result=failed(attempt);
        return result;
    }
    private static boolean normal(@NonNull Completion result){
        return result.outcome()!=Outcome.UNAVAILABLE && result.outcome()!=Outcome.INDETERMINATE
                && result.outcome()!=Outcome.RECONCILIATION_REQUIRED;
    }
    private static @NonNull Completion failed(WebAuthnStoreCoordinator.@NonNull Attempt attempt){
        return Completion.failure(switch(attempt.failed()){
            case INDETERMINATE -> Outcome.INDETERMINATE;
            case RECONCILIATION_REQUIRED -> Outcome.RECONCILIATION_REQUIRED;
            default -> Outcome.UNAVAILABLE;
        });
    }

    private static boolean isCurrent(WebAuthnRecoveryGate.@NonNull Permit permit) {
        try {
            return Boolean.TRUE.equals(permit.isCurrent());
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable failure) {
            WebAuthnStoreCoordinator.preserveInterrupt(failure);
            return false;
        }
    }

    private static boolean closePermit(WebAuthnRecoveryGate.@NonNull Permit permit) {
        try {
            permit.close();
            return true;
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable failure) {
            WebAuthnStoreCoordinator.preserveInterrupt(failure);
            return false;
        }
    }

    /** The fact is created only after a confirmed commit. */
    private @NonNull Completion finish(WebAuthnStoreCoordinator.@NonNull Attempt attempt,
            WebAuthnCompletionPlanner.@NonNull Preparation preparation,@NonNull Instant expiresAt,
            @NonNull Supplier<@NonNull VerifiedFact> fact) {
        return switch(preparation.status()){
            case CANDIDATE -> {
                Instant action=attempt.actionUpper();
                Instant upper=expiresAt.isBefore(action)?expiresAt:action;
                yield switch(attempt.commit(preparation.write().orElseThrow().getMutations(),upper)){
                    case COMMITTED -> Completion.verified(fact.get());
                    case INDETERMINATE -> Completion.failure(Outcome.INDETERMINATE);
                    case RECONCILIATION_REQUIRED -> Completion.failure(Outcome.RECONCILIATION_REQUIRED);
                    case TIME_EXPIRED -> expiresAt.isAfter(action) ? Completion.failure(Outcome.UNAVAILABLE)
                            : Completion.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
                    case CAPACITY -> Completion.failure(Outcome.CAPACITY);
                    case CONFLICT,UNAVAILABLE -> Completion.failure(Outcome.UNAVAILABLE);
                };
            }
            case REJECTED -> Completion.rejected(requireNonNull(preparation.reason()));
            case UNAVAILABLE -> Completion.failure(Outcome.UNAVAILABLE);
        };
    }

    enum Outcome { COMMITTED_NO_PROOF, REJECTED, CAPACITY, UNAVAILABLE, INDETERMINATE, RECONCILIATION_REQUIRED }

    /** Internal fact released only after a timely confirmed write and a current admission permit. */
    @Immutable
    static final class VerifiedFact {
        private final WebAuthnCeremonyState.@NonNull Kind kind;
        private final byte @NonNull [] userHandle;
        private final byte @NonNull [] credentialId;
        private final byte @Nullable [] aaguid;
        private final boolean backupEligible;
        private final boolean backedUp;
        private final boolean userVerified;
        private final boolean userVerificationEstablished;
        private final @NonNull Instant committedAt;
        private VerifiedFact(WebAuthnCeremonyState.@NonNull Kind kind, byte @NonNull [] userHandle,
                byte @NonNull [] credentialId, byte @Nullable [] aaguid, boolean backupEligible,
                boolean backedUp, boolean userVerified, boolean userVerificationEstablished, @NonNull Instant committedAt) {
            this.kind = requireNonNull(kind);
            this.userHandle = requireNonNull(userHandle).clone();
            this.credentialId = requireNonNull(credentialId).clone();
            if (aaguid != null && aaguid.length != 16) throw new IllegalArgumentException("Invalid AAGUID");
            this.aaguid = aaguid == null ? null : aaguid.clone();
            this.backupEligible = backupEligible;
            this.backedUp = backedUp;
            this.userVerified = userVerified;
            this.userVerificationEstablished = userVerificationEstablished;
            this.committedAt = requireNonNull(committedAt);
        }
        WebAuthnCeremonyState.@NonNull Kind kind() { return this.kind; }
        byte @NonNull [] userHandle() { return this.userHandle.clone(); }
        byte @NonNull [] credentialId() { return this.credentialId.clone(); }
        byte @Nullable [] aaguid() { return this.aaguid == null ? null : this.aaguid.clone(); }
        boolean backupEligible() { return this.backupEligible; }
        boolean backedUp() { return this.backedUp; }
        /** Whether this response showed user verification. */
        boolean userVerified() { return this.userVerified; }
        /** Whether the credential record says so, which a passkey sign-in alone never changes. */
        boolean userVerificationEstablished() { return this.userVerificationEstablished; }
        @NonNull Instant committedAt() { return this.committedAt; }
        @Override public @NonNull String toString() { return "VerifiedFact{identity=<redacted>}"; }
    }

    /** No fact is reachable on a failed or uncertain outcome. */
    @Immutable
    static final class Completion {
        private final @NonNull Outcome outcome;
        private final @Nullable WebAuthnRejectionReason reason;
        private final @Nullable VerifiedFact fact;
        private Completion(@NonNull Outcome outcome, @Nullable WebAuthnRejectionReason reason,
                @Nullable VerifiedFact fact) {
            this.outcome = requireNonNull(outcome);
            this.reason = reason;
            this.fact = fact;
        }
        private static @NonNull Completion verified(@NonNull VerifiedFact fact) {
            return new Completion(Outcome.COMMITTED_NO_PROOF, null, requireNonNull(fact));
        }
        private static @NonNull Completion rejected(@NonNull WebAuthnRejectionReason reason) {
            return new Completion(Outcome.REJECTED, requireNonNull(reason), null);
        }
        private static @NonNull Completion failure(@NonNull Outcome outcome) {
            if (outcome == Outcome.COMMITTED_NO_PROOF || outcome == Outcome.REJECTED)
                throw new IllegalArgumentException("Outcome requires a fact or a reason");
            return new Completion(outcome, null, null);
        }
        @NonNull Outcome outcome() { return this.outcome; }
        /** Present only for REJECTED. */
        @Nullable WebAuthnRejectionReason reason() { return this.reason; }
        @NonNull Optional<@NonNull VerifiedFact> fact() { return Optional.ofNullable(this.fact); }
        @Override public @NonNull String toString() { return "Completion{" + this.outcome + ", identity=<redacted>}"; }
    }
}
