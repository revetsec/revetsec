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

package com.revetsec.oauth.server;

import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.DpopReplayCache;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import java.net.URI;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;

import static com.revetsec.oauth.server.OAuthServerAdmissionFailure.Reason.*;
import static com.revetsec.oauth.server.OAuthServerClientAdmission.failure;

/** Request-local verification. Only this request may retain a mark across store conflicts. */
@NotThreadSafe
final class OAuthIssuerProof {
	private final @NonNull OAuthIssuerDpopPolicy policy;
	private final @NonNull String compact;
	private final @NonNull URI origin;
	private final @NonNull String path;
	private final @NonNull String method;
	private final boolean loopback;
	private final @Nullable BearerToken credential;
	private OidcTransactionAccess.@Nullable Proof checked;
	private boolean marked;

	OAuthIssuerProof(@NonNull OAuthIssuerDpopPolicy policy, @NonNull String compact, @NonNull URI origin,
			@NonNull String path, @NonNull String method, boolean loopback, @Nullable BearerToken credential) {
		this.policy = policy;
		this.compact = compact;
		this.origin = origin;
		this.path = path;
		this.method = method;
		this.loopback = loopback;
		this.credential = credential;
	}

	private OidcTransactionAccess.@NonNull Proof checked() {
		try {
			if (this.checked == null) {
				if (this.compact.isEmpty() || this.compact.length() > this.policy.maximum) throw failure(INVALID_DPOP_PROOF);
				this.checked = OidcTransactionAccess.get().verifyProof(this.compact, this.method, this.origin, this.path,
						this.loopback, this.policy.maximum, this.credential);
			}
			return this.checked;
		} catch (AccessTokenValidationException invalid) {
			if (this.credential != null) throw invalid;
			throw failure(INVALID_DPOP_PROOF);
		}
	}

	@NonNull String thumbprint() { return checked().thumbprint(); }

	private @NonNull Duration current(@NonNull Instant now) {
		Duration age = Duration.between(checked().issuedAt(), now);
		if (age.abs().compareTo(this.policy.window) > 0) throw failure(INVALID_DPOP_PROOF);
		return age;
	}

	void requireBinding(@Nullable String expected, OAuthStoreCoordinator.@NonNull Session session) {
		current(session.effectiveNow());
		if (expected != null && !OAuthAuthorizationRecord.equalDigest(expected, thumbprint())) throw failure(INVALID_GRANT);
	}

	void mark(OAuthStoreCoordinator.@NonNull Session session, @NonNull Deadline deadline) {
		Duration age = current(session.authorityNow());
		if (!this.marked) {
			Duration retention = this.policy.window.multipliedBy(2).minus(age).plusNanos(1);
			Duration budget = OAuthServerClientAdmission.remaining(deadline);
			DpopReplayCache.MarkResult mark;
			try {
				mark = this.policy.cache.markIfAbsent(checked().replayKey(), retention, budget);
			} catch (VirtualMachineError fatal) { throw fatal; }
			catch (Throwable unavailable) {
				if (unavailable instanceof InterruptedException) Thread.currentThread().interrupt();
				throw failure(INFRASTRUCTURE);
			}
			OAuthServerClientAdmission.remaining(deadline);
			if (mark == DpopReplayCache.MarkResult.ALREADY_PRESENT) throw failure(INVALID_DPOP_PROOF);
			if (mark != DpopReplayCache.MarkResult.MARKED) throw failure(INFRASTRUCTURE);
			this.marked = true;
			current(session.authorityNow());
		}
		try {
			session.requireProofBefore(checked().issuedAt().plus(this.policy.window).plusNanos(1));
		} catch (DateTimeException | ArithmeticException invalid) { throw failure(INVALID_DPOP_PROOF); }
	}

	@Override public @NonNull String toString() { return "OAuthIssuerProof{<redacted>}"; }
}
