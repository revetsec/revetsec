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
package com.revetsec.password;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import static java.util.Objects.requireNonNull;

/** Explicit in-memory, process-local admission for expensive password work. Share one instance
 * across every hasher in a process; each JVM needs its own gate to bound that JVM's CPU and memory.
 * Its temporary counters are discarded on restart and are never shared across nodes.
 * Admission waits interruptibly for short reservation-counter updates. By default a full gate
 * refuses at once; {@link #fromInMemoryLimits(Integer, Integer, Duration, Integer)} lets a bounded
 * number of calls wait a bounded time, first come, first served, on their own threads. The gate
 * never starts worker threads; exhausted capacity yields an operation result.
 * Password preparation, hashing and application callbacks run outside the accounting lock.
 * One permit covers normalization/encoding, pepper lookup and KDF cleanup; it is not released
 * between those phases. Input length caps do not guarantee a normalization wall-time bound.
 * Applications separately own shared per-account/edge attempt admission and durable credential storage.
 * @since 1.0.0 */
@ThreadSafe
public final class PasswordWorkGate {
    private final int maximumConcurrentCalls;
    private final int maximumMemoryKiB;
    private final @NonNull Duration maximumWait;
    private final int maximumWaitingCalls;
    private final @NonNull ReentrantLock lock = new ReentrantLock();
    private final @NonNull ArrayDeque<@NonNull Waiter> waiting = new ArrayDeque<>();
    private int activeCalls;
    private int reservedMemoryKiB;

    private PasswordWorkGate(int maximumConcurrentCalls, int maximumMemoryKiB, @NonNull Duration maximumWait,
            int maximumWaitingCalls) {
        if (maximumConcurrentCalls < 1 || maximumConcurrentCalls > 256
                || maximumMemoryKiB < 19_456 || maximumMemoryKiB > 4_194_304) {
            throw new IllegalArgumentException("Invalid password work limits");
        }
        this.maximumConcurrentCalls = maximumConcurrentCalls;
        this.maximumMemoryKiB = maximumMemoryKiB;
        this.maximumWait = maximumWait;
        this.maximumWaitingCalls = maximumWaitingCalls;
    }

    /** Creates a bounded in-memory work gate that refuses a call at once when it is full. Reuse the
     * returned instance across all hashers in that JVM. Separate calls create independent gates; this factory supplies no
     * default concurrency or memory budget and performs no distributed attempt throttling.
     * @param maximumConcurrentCalls maximum simultaneous password operations, from 1 through 256
     * @param maximumMemoryKiB aggregate Argon2id memory reservation in KiB, from 19,456 through 4,194,304
     * @return the gate
     * @throws IllegalArgumentException if either limit is outside its supported range
     * @since 1.0.0 */
    public static @NonNull PasswordWorkGate fromInMemoryLimits(@NonNull Integer maximumConcurrentCalls,
            @NonNull Integer maximumMemoryKiB) {
        return new PasswordWorkGate(requireNonNull(maximumConcurrentCalls), requireNonNull(maximumMemoryKiB),
                Duration.ZERO, 0);
    }

    /** Creates a bounded in-memory work gate whose calls wait for capacity when it is full. Reuse the
     * returned instance across all hashers in that JVM, as with {@link #fromInMemoryLimits(Integer, Integer)}.
     * <p>
     * Waiting calls are admitted in arrival order, so small requests do not overtake a large one. A call
     * that still finds no capacity after {@code maximumWait}, or that arrives when
     * {@code maximumWaitingCalls} calls already wait, is refused with
     * {@link PasswordUnavailableReason#WORK_CAPACITY}. A call that needs more memory than
     * {@code maximumMemoryKiB} is refused at once. Interruption ends the wait, keeps the thread's
     * interrupt flag and gives {@link PasswordUnavailableReason#INTERRUPTED}.
     * <p>
     * A waiting call holds its thread and the submitted password. Waiting absorbs a short burst of
     * logins; it does not help against a flood, so limit attempts before calling the hasher.
     * @param maximumConcurrentCalls maximum simultaneous password operations, from 1 through 256
     * @param maximumMemoryKiB aggregate Argon2id memory reservation in KiB, from 19,456 through 4,194,304
     * @param maximumWait longest time one call waits for capacity, from 1 millisecond through 30 seconds
     * @param maximumWaitingCalls maximum calls waiting at the same time, from 1 through 1,024
     * @return the gate
     * @throws IllegalArgumentException if a limit is outside its supported range
     * @since 1.2.0 */
    public static @NonNull PasswordWorkGate fromInMemoryLimits(@NonNull Integer maximumConcurrentCalls,
            @NonNull Integer maximumMemoryKiB, @NonNull Duration maximumWait,
            @NonNull Integer maximumWaitingCalls) {
        requireNonNull(maximumWait);
        requireNonNull(maximumWaitingCalls);
        if (maximumWait.compareTo(Duration.ofMillis(1)) < 0 || maximumWait.compareTo(Duration.ofSeconds(30)) > 0
                || maximumWaitingCalls < 1 || maximumWaitingCalls > 1_024) {
            throw new IllegalArgumentException("Invalid password work wait limits");
        }
        return new PasswordWorkGate(requireNonNull(maximumConcurrentCalls), requireNonNull(maximumMemoryKiB),
                maximumWait, maximumWaitingCalls);
    }

    /** Returns the concurrency limit for admitted password operations.
     * @return the maximum simultaneous password operations
     * @since 1.0.0 */
    public @NonNull Integer getMaximumConcurrentCalls() { return maximumConcurrentCalls; }

    /** Returns the shared memory reservation limit.
     * @return the aggregate Argon2id memory reservation in KiB
     * @since 1.0.0 */
    public @NonNull Integer getMaximumMemoryKiB() { return maximumMemoryKiB; }

    /** Returns the longest time one call waits for capacity.
     * @return the maximum wait, or zero if a full gate refuses at once
     * @since 1.2.0 */
    public @NonNull Duration getMaximumWait() { return maximumWait; }

    /** Returns the limit for calls waiting at the same time.
     * @return the maximum waiting calls, or zero if a full gate refuses at once
     * @since 1.2.0 */
    public @NonNull Integer getMaximumWaitingCalls() { return maximumWaitingCalls; }

    /** Returns null if the gate refuses the call or the thread is interrupted. An interrupted thread keeps its
     * interrupt flag, also when interruption and admission coincide and it still receives a permit to close. */
    @Nullable Permit tryAcquire(int memoryKiB) {
        try {
            lock.lockInterruptibly();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
        try {
            if (memoryKiB < 0 || memoryKiB > maximumMemoryKiB) return null;
            if (waiting.isEmpty() && fits(memoryKiB)) reserve(memoryKiB);
            else if (waiting.size() >= maximumWaitingCalls || !awaitTurn(memoryKiB)) return null;
            return new Permit(this, memoryKiB);
        } finally {
            lock.unlock();
        }
    }

    private void release(int memoryKiB) {
        lock.lock();
        try {
            activeCalls--;
            reservedMemoryKiB -= memoryKiB;
            admitWaiting();
        } finally {
            lock.unlock();
        }
    }

    // The methods below run with the lock held.

    private boolean fits(int memoryKiB) {
        return activeCalls < maximumConcurrentCalls && reservedMemoryKiB <= maximumMemoryKiB - memoryKiB;
    }

    private void reserve(int memoryKiB) {
        activeCalls++;
        reservedMemoryKiB += memoryKiB;
    }

    /** Admits calls from the front of the line while they fit. Their capacity is reserved here, so a newcomer
     * cannot take it before the waiting thread wakes. */
    private void admitWaiting() {
        while (!waiting.isEmpty() && fits(waiting.getFirst().memoryKiB)) {
            Waiter next = waiting.removeFirst();
            reserve(next.memoryKiB);
            next.admitted = true;
            next.turn.signal();
        }
    }

    /** Waits in line and returns whether capacity was reserved for this call. However the wait ends, a reservation
     * already made is kept, and a call that leaves the line lets those behind it move up. */
    private boolean awaitTurn(int memoryKiB) {
        Waiter self = new Waiter(memoryKiB, lock.newCondition());
        waiting.addLast(self);
        try {
            long remainingNanos = maximumWait.toNanos();
            while (!self.admitted && remainingNanos > 0) remainingNanos = self.turn.awaitNanos(remainingNanos);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (!self.admitted) {
                waiting.remove(self);
                admitWaiting();
            }
        }
        return self.admitted;
    }

    @NotThreadSafe
    private static final class Waiter {
        private final int memoryKiB;
        private final @NonNull Condition turn;
        private boolean admitted;

        private Waiter(int memoryKiB, @NonNull Condition turn) {
            this.memoryKiB = memoryKiB;
            this.turn = turn;
        }
    }

    @ThreadSafe
    static final class Permit implements AutoCloseable {
        private final @NonNull PasswordWorkGate gate;
        private final int memoryKiB;
        private final @NonNull AtomicBoolean closed = new AtomicBoolean();

        private Permit(@NonNull PasswordWorkGate gate, int memoryKiB) {
            this.gate = gate;
            this.memoryKiB = memoryKiB;
        }

        @Override public void close() {
            if (closed.compareAndSet(false, true)) gate.release(memoryKiB);
        }
    }
}
