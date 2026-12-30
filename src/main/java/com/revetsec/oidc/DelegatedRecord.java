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

package com.revetsec.oidc;

import com.revetsec.StateSealer;
import com.revetsec.internal.crypto.SealedStateAccess;
import com.revetsec.internal.crypto.SealedStateType;
import com.revetsec.internal.crypto.UnsealException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** Authenticated versioned row. No credential reaches the store outside its dedicated seal. */
record DelegatedRecord(@NonNull String policy, long generation, @NonNull State state, @NonNull String reason,
		@NonNull String attempt, @Nullable Instant until, int sends, int recoveries, boolean recovery,
		@NonNull String refresh, @NonNull String key, @NonNull String reference, @NonNull String ceiling,
		@NonNull String access, @Nullable Instant expiry, @NonNull String scopes) {
	enum State { READY, PUBLISHED, PREPARING, SUBMITTING, VERIFY_LATER, HELD, UNCERTAIN, CLOSED }
	static final @NonNull Duration LIFE = Duration.ofDays(400);

	DelegatedRecord {
		boolean pending = state == State.PREPARING || state == State.SUBMITTING;
		if (generation < 0 || policy.isEmpty() || recoveries < 0 || recoveries > 1
				|| pending != (until != null) || pending != !attempt.isEmpty()
				|| (state == State.SUBMITTING ? sends < 1 || sends > 2 : sends != 0)
				|| (!pending && recovery) || (recovery && reference.isEmpty())
				|| (state == State.VERIFY_LATER && (reference.isEmpty() || recoveries != 0))
				|| (state != State.CLOSED && state != State.UNCERTAIN && refresh.isEmpty())
				|| (state != State.READY && state != State.PUBLISHED && !access.isEmpty()) || access.isEmpty() != (expiry == null)
				|| (state == State.PUBLISHED && expiry == null) || ((state == State.READY || state == State.PUBLISHED) && !reason.isEmpty())) throw new IllegalArgumentException("Invalid delegated state.");
	}

	@NonNull DelegatedRecord confirmed() {
		if (this.state != State.PUBLISHED) throw new IllegalStateException();
		return new DelegatedRecord(this.policy, this.generation, State.READY, "", "", null, 0, this.recoveries, false,
				this.refresh, this.key, this.reference, this.ceiling, this.access, this.expiry, this.scopes);
	}

	@NonNull DelegatedRecord prepare(@NonNull Instant deadline) {
		if (this.recovery || (this.state != State.READY && this.state != State.VERIFY_LATER && this.state != State.PREPARING))
			throw new IllegalStateException();
		return new DelegatedRecord(this.policy, this.generation, State.PREPARING, this.reason,
				UUID.randomUUID().toString(), deadline, 0, this.recoveries, this.state == State.VERIFY_LATER || this.recovery,
				this.refresh, this.key, this.reference, this.ceiling, "", null, "");
	}

	@NonNull DelegatedRecord admit() {
		if (this.state != State.PREPARING && this.state != State.SUBMITTING) throw new IllegalStateException();
		return new DelegatedRecord(this.policy, this.generation, State.SUBMITTING, this.reason,
				this.attempt, this.until, this.sends + 1, this.recoveries + (this.recovery && this.sends == 0 ? 1 : 0),
				this.recovery, this.refresh, this.key, this.reference, this.ceiling, "", null, "");
	}

	@NonNull DelegatedRecord stop(@NonNull State next, @NonNull String category, @NonNull String replacement) {
		return new DelegatedRecord(this.policy, this.generation, next, category, "", null, 0, this.recoveries, false,
				replacement, next == State.CLOSED || next == State.UNCERTAIN ? "" : this.key,
				next == State.CLOSED || next == State.UNCERTAIN ? "" : this.reference, this.ceiling, "", null, "");
	}

	private static @NonNull String context(@NonNull String id, long revision, long account) {
		return "family/v1/" + revision + "/" + account + "/" + OidcSessionReference.digest(id);
	}

	@NonNull String plaintext() {
		// Length prefixes allow opaque refresh credentials and preserve every scope distinction.
		var data = new StringBuilder("D1");
		for (String part : List.of(this.policy, Long.toString(this.generation), this.state.name(), this.reason,
				this.attempt, this.until == null ? "" : this.until.toString(), Integer.toString(this.sends),
				Integer.toString(this.recoveries), this.recovery ? "1" : "0", this.refresh,
				this.key.isEmpty() ? "Bearer" : "DPoP", this.key, this.reference, this.ceiling, this.access,
				this.expiry == null ? "" : this.expiry.toString(), this.scopes)) {
			if (part.length() > 16_384) throw new IllegalArgumentException("Oversized delegated credential.");
			data.append(part.length()).append(':').append(part);
		}
		return data.toString();
	}

	DelegatedRefreshStore.@NonNull Change change(@NonNull StateSealer sealer, @NonNull String id, long revision,
			long account, @Nullable Instant from, @Nullable Instant before) {
		String value = SealedStateAccess.get().sealForLifetime(sealer, SealedStateType.DELEGATED_REFRESH, plaintext(), context(id, revision, account), LIFE);
		var snapshot = DelegatedRefreshStore.Snapshot.withFamilyId(id).revision(revision).accountGeneration(account)
				.protectedData(value.getBytes(StandardCharsets.US_ASCII)).build();
		return new DelegatedRefreshStore.Change(snapshot, from, before, this.state == State.CLOSED);
	}

	static @NonNull DelegatedRecord open(@NonNull StateSealer sealer, DelegatedRefreshStore.@NonNull Snapshot snapshot) {
		String value = new String(snapshot.getProtectedData(), StandardCharsets.US_ASCII);
		String binding = context(snapshot.getFamilyId(), snapshot.getRevision(), snapshot.getAccountGeneration());
		String data;
		try { data = SealedStateAccess.get().unsealUsingConfiguredClock(sealer, SealedStateType.DELEGATED_REFRESH, value, binding); }
		catch (UnsealException invalid) { throw new IllegalArgumentException("Invalid refresh state."); }
		if (!data.startsWith("D1")) throw new IllegalArgumentException();
		int at = 2;
		String[] part = new String[17];
		for (int i = 0; i < part.length; i++) {
			int colon = data.indexOf(':', at);
			if (colon <= at || colon - at > 5) throw new IllegalArgumentException();
			int size = Integer.parseInt(data.substring(at, colon));
			at = colon + 1;
			part[i] = data.substring(at, at + size);
			at += size;
		}
		var row = new DelegatedRecord(part[0], Long.parseLong(part[1]), State.valueOf(part[2]), part[3], part[4],
				part[5].isEmpty() ? null : Instant.parse(part[5]), Integer.parseInt(part[6]), Integer.parseInt(part[7]),
				part[8].equals("1"), part[9], part[11], part[12], part[13], part[14],
				part[15].isEmpty() ? null : Instant.parse(part[15]), part[16]);
		if (!data.equals(row.plaintext())) throw new IllegalArgumentException();
		return row;
	}

	@Override public @NonNull String toString() { return "DelegatedRecord{<redacted>}"; }
}
