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

package com.revetsec.examples.delegation;

import org.jspecify.annotations.NonNull;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.oidc.DelegatedRefreshCleanupStore;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static java.nio.file.StandardCopyOption.*;
import static java.nio.file.StandardOpenOption.*;

/**
 * A single family and its account in an application-owned directory on one local filesystem.
 * The stable lock file is never replaced. All writers use it. Never use a network share or restore
 * an earlier image. A directory is provisioned once for a new account binding.
 * @since 1.3.0
 */
@javax.annotation.concurrent.ThreadSafe
public final class FileFamily implements DelegatedRefreshStore, DelegatedRefreshCleanupStore {
	// Closing a different channel to the same file can release this JVM's locks.
	// Serialize local views before opening the stable lock file. A bounded number
	// of stripes avoids retaining a lock or a path for every retired family.
	private static final Semaphore[] LOCAL = new Semaphore[64];
	static {
		for (int i = 0; i < LOCAL.length; i++) LOCAL[i] = new Semaphore(1, true);
	}
	private static final Duration ADMIN_LIMIT = Duration.ofSeconds(30);
	private final Path directory;
	private final String family;
	private final Clock clock;

	/** Opens a view of the same isolated family directory.
	 * @since 1.3.0
	 */
	public FileFamily(@NonNull Path directory, @NonNull String family, @NonNull Clock clock) {
		this.directory = directory;
		this.family = family;
		this.clock = clock;
	}

	/** Creates the initial account record in a new private directory.
	 * @since 1.3.0
	 */
	public void provision(long generation) throws IOException {
		Files.createDirectory(this.directory);
		Files.createFile(this.directory.resolve("lock"));
		var state = new State();
		state.account = generation;
		write(state);
	}

	private static final class State {
		long account;
		boolean active = true;
		long closed = -1;
		boolean claimed;
		String receipt = "";
		Snapshot row;
		boolean dirty;
	}

	private @NonNull State load() throws IOException {
		Path file = this.directory.resolve("state");
		if (Files.size(file) > 18_000) throw new IllegalArgumentException();
		try (var input = new DataInputStream(new ByteArrayInputStream(Files.readAllBytes(file)))) {
			if (input.readInt() != 2 || !input.readUTF().equals(this.family)) throw new IllegalArgumentException();
			var state = new State();
			state.account = input.readLong();
			state.active = input.readBoolean();
			state.closed = input.readLong();
			state.claimed = input.readBoolean();
			state.receipt = input.readUTF();
			if (!state.receipt.isEmpty()) Status.valueOf(state.receipt);
			if (input.readBoolean()) {
				long revision = input.readLong(), generation = input.readLong();
				int count = input.readInt();
				if (count < 1 || count > 16_384 || count != input.available()) throw new IllegalArgumentException();
				state.row = Snapshot.withFamilyId(this.family).revision(revision).accountGeneration(generation)
						.protectedData(input.readNBytes(count)).build();
			}
			if (input.read() != -1 || state.account < 0 || state.closed < -1) throw new IllegalArgumentException();
			return state;
		}
	}

	private void write(@NonNull State state) throws IOException {
		var bytes = new ByteArrayOutputStream();
		try (var out = new DataOutputStream(bytes)) {
			out.writeInt(2);
			out.writeUTF(this.family);
			out.writeLong(state.account);
			out.writeBoolean(state.active);
			out.writeLong(state.closed);
			out.writeBoolean(state.claimed);
			out.writeUTF(state.receipt);
			out.writeBoolean(state.row != null);
			if (state.row != null) {
				out.writeLong(state.row.getRevision());
				out.writeLong(state.row.getAccountGeneration());
				byte[] data = state.row.getProtectedData();
				out.writeInt(data.length);
				out.write(data);
			}
		}
		var pending = Files.createTempFile(this.directory, "pending-", ".bin");
		try {
			try (var file = FileChannel.open(pending, WRITE)) {
				var buffer = ByteBuffer.wrap(bytes.toByteArray());
				while (buffer.hasRemaining()) file.write(buffer);
				file.force(true);
			}
			Files.move(pending, this.directory.resolve("state"), ATOMIC_MOVE, REPLACE_EXISTING);
			try (var dir = FileChannel.open(this.directory, READ)) { dir.force(true); }
		} finally { Files.deleteIfExists(pending); }
	}

	private static long timeLeft(long start, long limit) throws Unavailable {
		long left = limit - (System.nanoTime() - start);
		if (left <= 0 || Thread.currentThread().isInterrupted()) throw new Unavailable();
		return left;
	}

	private static @NonNull FileLock acquire(@NonNull FileChannel channel, long start, long limit)
			throws IOException, InterruptedException {
		while (true) {
			timeLeft(start, limit);
			try {
				var lock = channel.tryLock();
				if (lock != null) return lock;
			} catch (OverlappingFileLockException busy) {
				// Another local user of the file also counts against this budget.
			}
			TimeUnit.NANOSECONDS.sleep(Math.min(timeLeft(start, limit), TimeUnit.MILLISECONDS.toNanos(2)));
		}
	}

	private <T> @NonNull T transaction(@NonNull Duration remaining,
			@NonNull Function<@NonNull State, @NonNull T> operation) throws IOException {
		long start = System.nanoTime();
		if (remaining.isNegative() || remaining.isZero()) throw new Unavailable();
		long limit = remaining.compareTo(Duration.ofNanos(Long.MAX_VALUE)) > 0 ? Long.MAX_VALUE : remaining.toNanos();
		Path path = this.directory.resolve("lock").toRealPath();
		var local = LOCAL[Math.floorMod(path.hashCode(), LOCAL.length)];
		try {
			if (!local.tryAcquire(timeLeft(start, limit), TimeUnit.NANOSECONDS)) throw new Unavailable();
			try (var file = FileChannel.open(path, WRITE); var lock = acquire(file, start, limit)) {
				if (!lock.isValid()) throw new Unavailable();
				timeLeft(start, limit);
				State state = load();
				T answer = operation.apply(state);
				timeLeft(start, limit);
				// Once writing starts, a failure may mean the replacement took effect.
				if (state.dirty) write(state);
				return answer;
			} finally { local.release(); }
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw new Unavailable();
		}
	}

	private static final class Unavailable extends IOException {}

	/** Closes the current family and changes the account generation.
	 * @since 1.3.0
	 */
	public void advanceAccount(boolean active) throws IOException {
		transaction(ADMIN_LIMIT, state -> {
			if (state.row != null && state.closed < 0) state.closed = Math.incrementExact(state.row.getRevision());
			state.account = Math.incrementExact(state.account);
			state.active = active;
			state.dirty = true;
			return true;
		});
	}

	/** Records closure and returns the revision for cleanup.
	 * @since 1.3.0
	 */
	public long close() throws IOException {
		return transaction(ADMIN_LIMIT, state -> {
			if (state.closed < 0) {
				state.closed = Math.incrementExact(state.row.getRevision());
				state.dirty = true;
			}
			return state.closed;
		});
	}

	@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) {
		if (!this.family.equals(id)) return ReadResult.missingInstance();
		try {
			return transaction(remaining, state -> {
				if (!state.active || state.closed >= 0) return ReadResult.closedInstance();
				if (state.row == null) return ReadResult.missingInstance();
				if (state.row.getAccountGeneration() != state.account) return ReadResult.closedInstance();
				return ReadResult.fromSnapshot(state.row, this.clock.instant());
			});
		} catch (NoSuchFileException | java.io.EOFException | IllegalArgumentException invalid) { return ReadResult.invalidInstance(); }
		catch (IOException unavailable) { return ReadResult.unavailableInstance(); }
	}

	@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
		try {
			return transaction(remaining, state -> {
				Snapshot next = change.getReplacement();
				if (this.family.equals(next.getFamilyId()) && state.closed == next.getRevision()
						&& !state.claimed && state.row != null) {
					var replacement = change.cleanupForClosedSource(state.row);
					if (replacement.isPresent()) {
						state.row = replacement.get();
						state.dirty = true;
						return ChangeStatus.CLEANUP_QUEUED;
					}
				}
				if (!this.family.equals(next.getFamilyId()) || !state.active || state.closed >= 0
						|| state.account != next.getAccountGeneration()) return ChangeStatus.CONFLICT;
				if (state.row == null) {
					if (change.getExpectedRevision().isPresent() || next.getRevision() != 0) return ChangeStatus.CONFLICT;
				} else if (!change.getExpectedRevision().filter(state.row.getRevision()::equals).isPresent()
						|| state.row.getAccountGeneration() != state.account
						|| next.getRevision() != Math.incrementExact(state.row.getRevision())) return ChangeStatus.CONFLICT;
				Instant now = this.clock.instant();
				if (now.isBefore(change.getValidFrom().orElse(Instant.MIN)) || !now.isBefore(change.getValidBefore().orElse(Instant.MAX)))
					return ChangeStatus.CONFLICT;
				state.row = next;
				if (change.isClosingFamily()) state.closed = next.getRevision();
				state.dirty = true;
				return ChangeStatus.APPLIED;
			});
		} catch (Unavailable busy) { return ChangeStatus.UNAVAILABLE; }
		catch (IOException failure) { return ChangeStatus.INDETERMINATE; }
	}
	// After closure only this queue can consume the protected payload. One file represents one
	// immutable registration and family. A lost claim is reconciled out of band, never redelivered.
	@Override public @NonNull ReadResult claim(@NonNull String id, @NonNull Long revision, @NonNull Duration remaining) {
		if (!this.family.equals(id) || revision < 0) return ReadResult.missingInstance();
		if (remaining.isNegative() || remaining.isZero()) return ReadResult.unavailableInstance();
		try {
			return transaction(remaining, state -> {
				if (state.closed != revision || state.row == null || state.claimed) return ReadResult.missingInstance();
				var job = ReadResult.fromSnapshot(state.row, this.clock.instant());
				state.claimed = true;
				state.receipt = "";
				state.dirty = true;
				return job;
			});
		} catch (Unavailable busy) { return ReadResult.unavailableInstance(); }
		catch (IOException failure) { throw new java.io.UncheckedIOException(failure); }
	}

	@Override public @NonNull Boolean recordDisposition(@NonNull String id, @NonNull Long revision, @NonNull Status status, @NonNull Duration remaining) {
		if (!this.family.equals(id) || remaining.isNegative() || remaining.isZero()) return false;
		try {
			return transaction(remaining, state -> {
				if (!state.claimed || state.closed != revision || !state.receipt.isEmpty()) return false;
				state.receipt = status.name();
				if (status == Status.UNAVAILABLE) state.claimed = false;
				else state.row = null;
				state.dirty = true;
				return true;
			});
		} catch (IOException failure) { return false; }
	}
}
