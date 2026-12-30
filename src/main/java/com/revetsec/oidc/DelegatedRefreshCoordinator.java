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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.StateSealer;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.oauth.OidcTransactionAccess;
import com.revetsec.oauth.AccessToken;
import com.revetsec.oauth.DpopKey;
import com.revetsec.oauth.DpopKeyParseResult;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthRevocationResult;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.TokenResponse;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;

import com.revetsec.oidc.DelegatedRefreshCleanupStore.Status;
import com.revetsec.oidc.DelegatedRefreshResult.Reason;
import com.revetsec.oidc.DelegatedRefreshStore.Change;
import com.revetsec.oidc.DelegatedRefreshStore.ChangeStatus;
import com.revetsec.oidc.DelegatedRefreshStore.ReadResult;
import com.revetsec.oidc.DelegatedRefreshStore.Snapshot;
import static com.revetsec.oidc.DelegatedRecord.State.*;
import static com.revetsec.oidc.DelegatedRefreshResult.*;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.BUDGET;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.CONFLICT;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.GENERATION_MISMATCH;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.INVALID_GRANT;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.INVALID_RESPONSE;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.INVALID_STORAGE;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.MISSING;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.POLICY_MISMATCH;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.RECOVERY_LIMIT;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.REFUSED;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.UNAVAILABLE;
import static com.revetsec.oidc.DelegatedRefreshResult.Reason.VERIFICATION;
import static java.util.Objects.requireNonNull;

/**
 * Coordinates one rotating grant across sessions. Every user of that grant must use the same
 * family, policy and authoritative store. Never refresh the same credential separately. The application
 * checks authorization before invoking the coordinator and immediately before acting on access.
 * <p>
 * A lost reply can require reauthentication. A durable send admission is never reclaimed for
 * another attempt. Keep the storage sealer and all opening keys available and maintain idle records
 * before 400 days. Use a new family after a policy change or application closure.
 * <p>
 * After admission, a timeout, HTTP 429, server failure or unreadable response can leave the family
 * uncertain. Do not retry the credential. A recognized invalid_grant closes the family. Other final
 * endpoint refusals put it on hold, including invalid client authentication. Only an unverified
 * OpenID Connect replacement may carry a resumable revision. It permits one recovery refresh
 * over the life of the family. Ordinary callers cannot resume it.
 * <p>
 * A new access credential is published in a non-rotatable revision. The store must acknowledge
 * a second conditional write confirming sufficient lifetime before the caller receives access.
 * Read the store again after an ambiguous acknowledgement. Never resubmit on that basis.
 * @since 1.3.0
 */
@ThreadSafe
public final class DelegatedRefreshCoordinator {
	private final @NonNull OAuthClient client;
	private final @Nullable OidcClient oidc;
	private final @NonNull StateSealer sealer;
	private final @NonNull DelegatedRefreshStore store;
	private final @NonNull String policy;
	private final @NonNull TokenRequestOptions options;
	private final @NonNull Clock clock;
	private final @NonNull Duration minimum;
	private final boolean bound;

	private DelegatedRefreshCoordinator(@NonNull Builder b) {
		this.client = b.client;
		this.oidc = b.oidc;
		this.clock = b.clock;
		this.minimum = b.minimum;
		if (b.sealer == null || b.store == null || b.policy == null || b.options == null)
			throw new IllegalStateException("A store, sealer, policy ID and request options are required.");
		this.sealer = b.sealer;
		this.store = b.store;
		this.options = b.options;
		var profile = OidcTransactionAccess.get().familyPolicy(this.client, this.options);
		this.bound = Boolean.parseBoolean(profile.get(4));
		StringBuilder key = new StringBuilder();
		for (String value : profile) append(key, value);
		append(key, this.oidc == null ? "OAuth" : "OIDC/" + this.oidc.assurancePolicy());
		append(key, b.policy);
		append(key, this.minimum.toString());
		append(key, scopes(this.options.getScopes()));
		append(key, Integer.toString(this.options.getResources().size()));
		this.options.getResources().forEach(uri -> append(key, uri.toString()));
		new TreeMap<>(this.options.getAdditionalParameters()).forEach((name, value) -> {
			append(key, name);
			append(key, value);
		});
		this.policy = OidcSessionReference.digest(key.toString());
	}

	private static void append(@NonNull StringBuilder out, @NonNull String value) {
		if (!java.nio.charset.StandardCharsets.UTF_8.newEncoder().canEncode(value))
			throw new IllegalArgumentException("Invalid policy text.");
		out.append(value.length()).append(':').append(value);
	}

	private static @NonNull String scopes(@NonNull Optional<@NonNull Set<@NonNull String>> scopes) {
		return scopes.map(set -> "+" + String.join(" ", set.stream().sorted().toList())).orElse("-");
	}

	private static @NonNull Set<@NonNull String> parse(@NonNull String encoded) {
		if (encoded.equals("-") || encoded.equals("+")) return Set.of();
		if (!encoded.startsWith("+")) throw new IllegalArgumentException();
		return Set.of(encoded.substring(1).split(" ", -1));
	}

	private boolean permitted(@NonNull String ceiling, @NonNull String granted) {
		Set<String> requested = this.options.getScopes().orElse(Set.of());
		return parse(ceiling).containsAll(requested) && parse(ceiling).containsAll(parse(granted))
				&& parse(granted).containsAll(requested);
	}

	private static @NonNull Deadline deadline(@NonNull Duration remaining) {
		if (remaining.isNegative() || remaining.isZero()) throw new IllegalArgumentException("A positive budget is required.");
		return Deadline.fromNow(remaining);
	}

	private static void check(@NonNull String id, long value) {
		if (id.isEmpty() || id.length() > 256 || !id.chars().allMatch(c -> c > 32 && c < 127) || value < 0)
			throw new IllegalArgumentException("Invalid family identifier or counter.");
	}

	private static boolean active(@NonNull Deadline deadline) {
		return !deadline.isExpired() && !Thread.currentThread().isInterrupted();
	}

	private static @NonNull RecoveryRequired held(@NonNull Reason reason) {
		return fromRecoveryRequired(reason, Optional.empty());
	}

	private static @NonNull String layer(@NonNull String id, long account, @NonNull String purpose) {
		return "delegated/" + purpose + "/" + account + "/" + OidcSessionReference.digest(id);
	}

	private @NonNull String sealKey(@NonNull String id, long account, @Nullable DpopKey key) {
		return key == null ? "" : key.toSealedForm(this.sealer, layer(id, account, "key"), DelegatedRecord.LIFE);
	}

	private @NonNull String sealReference(@NonNull String id, long account, @Nullable OidcSessionReference original) {
		return original == null ? "" : original.toSealedForm(this.sealer, layer(id, account, "session"), DelegatedRecord.LIFE);
	}

	private record Credentials(@NonNull RefreshToken refresh, @Nullable OidcSessionReference reference) {
		@Override public @NonNull String toString() { return "Credentials{<redacted>}"; }
	}

	private @NonNull Credentials restore(@NonNull Snapshot snapshot, @NonNull DelegatedRecord row) {
		String id = snapshot.getFamilyId();
		long account = snapshot.getAccountGeneration();
		if (row.key().isEmpty() == this.bound || row.reference().isEmpty() != (this.oidc == null)) throw new IllegalArgumentException();
		DpopKey key = null;
		if (this.bound) {
			if (!(DpopKey.fromSealedFormResult(row.key(), this.sealer, layer(id, account, "key")) instanceof DpopKeyParseResult.Succeeded loaded))
				throw new IllegalArgumentException();
			key = loaded.getKey();
		}
		OidcSessionReference reference = null;
		if (this.oidc != null) {
			if (!(OidcSessionReference.fromSealedFormResult(row.reference(), this.sealer, layer(id, account, "session"))
					instanceof OidcSessionReferenceParseResult.Succeeded loaded)) throw new IllegalArgumentException();
			reference = loaded.getReference();
			this.oidc.checkReference(reference);
		}
		return new Credentials(key == null ? RefreshToken.fromValue(row.refresh()) : RefreshToken.fromValue(row.refresh(), key), reference);
	}

	private @NonNull DelegatedRecord renewed(@NonNull Snapshot snapshot, @NonNull DelegatedRecord row, @NonNull Credentials restored) {
		String id = snapshot.getFamilyId();
		long account = snapshot.getAccountGeneration();
		return new DelegatedRecord(row.policy(), row.generation(), row.state(), row.reason(), row.attempt(), row.until(),
				row.sends(), row.recoveries(), row.recovery(), row.refresh(),
				sealKey(id, account, restored.refresh().getDpopKey().orElse(null)), sealReference(id, account, restored.reference()),
				row.ceiling(), row.access(), row.expiry(), row.scopes());
	}

	private boolean fresh(@NonNull Instant expiry) {
		return this.clock.instant().plus(this.minimum).isBefore(expiry);
	}

	private @NonNull AccessToken access(@NonNull DelegatedRecord row, @NonNull Credentials restored) {
		if (!permitted(row.ceiling(), row.scopes())) throw new IllegalArgumentException();
		return OidcTransactionAccess.get().restoreAccess(row.access(), requireNonNull(row.expiry()), restored.refresh().getDpopKey().orElse(null));
	}

	private @NonNull DelegatedRecord ready(@NonNull String id, long account, long generation, int recoveries,
			@NonNull TokenResponse tokens, @NonNull RefreshToken refresh, @Nullable OidcSessionReference original,
			@NonNull String ceiling) {
		AccessToken access = tokens.getAccessToken();
		DpopKey key = refresh.getDpopKey().orElse(null);
		if ((key != null) != this.bound || !access.getTokenType().equalsIgnoreCase(this.bound ? "DPoP" : "Bearer")
				|| !refresh.getDpopKey().map(DpopKey::getThumbprint).equals(access.getDpopKey().map(DpopKey::getThumbprint)))
			throw new IllegalArgumentException();
		String granted = scopes(tokens.getGrantedScopes());
		Instant expiry = tokens.getExpiresAt().orElseThrow();
		if (!permitted(ceiling, granted) || !fresh(expiry)) throw new IllegalArgumentException();
		OidcTransactionAccess.get().restoreAccess(access.getValue(), expiry, key);
		return new DelegatedRecord(this.policy, generation, generation == 0 ? READY : PUBLISHED, "", "", null, 0, recoveries, false,
				refresh.getValue(), sealKey(id, account, key), sealReference(id, account, original), ceiling, access.getValue(), expiry, granted);
	}

	/** Prepares an insert from one completed login of this OIDC client.
	 * @param familyId trusted unique identifier
	 * @param accountGeneration current account generation
	 * @param login successful interactive login
	 * @return a conditional insert or a fixed refusal
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull DelegatedRefreshSeedResult prepareSeedResult(@NonNull String familyId,
			@NonNull Long accountGeneration, @NonNull OidcAuthentication login) {
		requireNonNull(login);
		if (this.oidc == null || !this.oidc.ownsLogin(login))
			return DelegatedRefreshSeedResult.fromRejected(DelegatedRefreshSeedResult.Reason.WRONG_PROFILE);
		return seed(familyId, accountGeneration, login.getTokens(), login.getSessionReference());
	}

	/** Prepares an insert from an authorized OAuth grant. Verify the initiating registration, resource,
	 * authorized scopes and tenant against application state before calling. A token response alone cannot do so.
	 * @param familyId trusted unique identifier
	 * @param accountGeneration current account generation
	 * @param login checked token response
	 * @return a conditional insert or a fixed refusal
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull DelegatedRefreshSeedResult prepareSeedResult(@NonNull String familyId,
			@NonNull Long accountGeneration, @NonNull TokenResponse login) {
		requireNonNull(login);
		if (this.oidc != null) return DelegatedRefreshSeedResult.fromRejected(DelegatedRefreshSeedResult.Reason.WRONG_PROFILE);
		return seed(familyId, accountGeneration, login, null);
	}

	private @NonNull DelegatedRefreshSeedResult seed(@NonNull String id, long account, @NonNull TokenResponse login,
			@Nullable OidcSessionReference original) {
		check(id, account);
		if (login.getRefreshToken().isEmpty()) return DelegatedRefreshSeedResult.fromRejected(DelegatedRefreshSeedResult.Reason.MISSING_REFRESH_TOKEN);
		DelegatedRecord row;
		try {
			row = ready(id, account, 0, 0, login, login.getRefreshToken().orElseThrow(), original, scopes(login.getGrantedScopes()));
		} catch (RuntimeException invalid) { return DelegatedRefreshSeedResult.fromRejected(DelegatedRefreshSeedResult.Reason.INELIGIBLE); }
		try {
			// A seed must fit future preparation as well as today's credential.
			var preparing = row.prepare(this.clock.instant().plusSeconds(60));
			preparing.admit().change(this.sealer, id, 2, account, null, preparing.until());
			return DelegatedRefreshSeedResult.fromPrepared(row.change(this.sealer, id, 0, account, null, requireNonNull(row.expiry()).minus(this.minimum)));
		} catch (RuntimeException invalid) { return DelegatedRefreshSeedResult.fromRejected(DelegatedRefreshSeedResult.Reason.STORAGE); }
	}

	private @NonNull ReadResult read(@NonNull String id, @NonNull Deadline budget) {
		if (!active(budget)) return ReadResult.unavailableInstance();
		try {
			var result = this.store.read(id, budget.remaining());
			if (!active(budget) || result == null) return ReadResult.unavailableInstance();
			if (result instanceof ReadResult.Found found && !found.getSnapshot().getFamilyId().equals(id))
				return ReadResult.invalidInstance();
			return result;
		} catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable failure) {
			if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
			return ReadResult.unavailableInstance();
		}
	}

	private @NonNull ChangeStatus write(@NonNull Change change, @NonNull Deadline budget) {
		if (!active(budget)) return ChangeStatus.UNAVAILABLE;
		try {
			ChangeStatus status = this.store.compareAndSet(change, budget.remaining());
			return status == null || !active(budget) ? ChangeStatus.INDETERMINATE : status;
		} catch (VirtualMachineError fatal) { throw fatal; }
		catch (Throwable failure) {
			if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
			return ChangeStatus.INDETERMINATE;
		}
	}

	private @NonNull Change change(@NonNull Snapshot snapshot, @NonNull DelegatedRecord replacement,
			@Nullable Instant from, @Nullable Instant before) {
		return replacement.change(this.sealer, snapshot.getFamilyId(), Math.incrementExact(snapshot.getRevision()),
				snapshot.getAccountGeneration(), from, before);
	}

	/** Returns committed access when eligible, or coordinates a single renewal attempt.
	 * @param familyId current trusted family
	 * @param observedGeneration last known credential generation
	 * @param remaining positive caller budget
	 * @return an acquisition outcome, never a refresh credential
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull DelegatedRefreshResult getAccessTokenResult(@NonNull String familyId,
			@NonNull Long observedGeneration, @NonNull Duration remaining) {
		return acquire(familyId, observedGeneration, false, deadline(remaining));
	}

	/** Attempts one explicitly authorized recovery at the exact eligible revision.
	 * @param familyId current trusted family
	 * @param recoveryRevision approved recovery revision
	 * @param remaining positive caller budget
	 * @return the recovery outcome
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull DelegatedRefreshResult resumeResult(@NonNull String familyId,
			@NonNull Long recoveryRevision, @NonNull Duration remaining) {
		return acquire(familyId, recoveryRevision, true, deadline(remaining));
	}

	private static @NonNull DelegatedRefreshResult unreadable(@NonNull ReadResult result, @NonNull Deadline budget) {
		if (!active(budget)) return fromUnavailable(BUDGET);
		if (result instanceof ReadResult.Closed) return fromReauthenticationRequired(Reason.CLOSED);
		if (result instanceof ReadResult.Missing) return fromReauthenticationRequired(MISSING);
		if (result instanceof ReadResult.Invalid) return held(INVALID_STORAGE);
		return fromUnavailable(UNAVAILABLE);
	}

	// A null result permits further inspection, never a send on its own.
	private @Nullable DelegatedRefreshResult precondition(@NonNull Snapshot snapshot, @NonNull DelegatedRecord row,
			long expected, boolean resume) {
		if (row.state() == CLOSED) return fromReauthenticationRequired(Reason.CLOSED);
		if (!this.policy.equals(row.policy())) return held(POLICY_MISMATCH);
		if (!resume && expected > row.generation()) return held(GENERATION_MISMATCH);
		if (resume && (snapshot.getRevision() != expected || row.state() != VERIFY_LATER))
			return held(CONFLICT);
		if (row.state() == UNCERTAIN) return held(Reason.UNCERTAIN);
		if (row.state() == HELD) return held(Reason.valueOf(row.reason()));
		return null;
	}

	private @Nullable DelegatedRefreshResult available(ReadResult.@NonNull Found found, @NonNull DelegatedRecord row,
			@NonNull Credentials credentials, boolean resume, @NonNull Deadline budget) {
		Instant now = found.getStoreTime();
		if (!active(budget)) return fromUnavailable(BUDGET);
		if (row.state() == VERIFY_LATER && !resume)
			return fromRecoveryRequired(VERIFICATION, Optional.of(found.getSnapshot().getRevision()));
		Instant accessExpiry = row.expiry();
		if (row.state() == READY && accessExpiry != null) {
			var token = access(row, credentials);
			if (fresh(accessExpiry) && now.plus(this.minimum).isBefore(accessExpiry))
				return active(budget) ? fromReady(row.generation(), token) : fromUnavailable(BUDGET);
		}
		Instant lower = row.until();
		if (lower != null && now.isBefore(lower)) {
			Duration wait = Duration.between(now, lower);
			return fromInProgress(wait.compareTo(Duration.ofSeconds(1)) > 0 ? Duration.ofSeconds(1) : wait);
		}
		return null;
	}

	private static boolean consistent(@NonNull Snapshot previous, @NonNull Snapshot current) {
		if (!previous.getAccountGeneration().equals(current.getAccountGeneration())) return false;
		if (current.getRevision() < previous.getRevision()) return false;
		return current.getRevision() > previous.getRevision()
				|| java.util.Arrays.equals(previous.getProtectedData(), current.getProtectedData());
	}

	private @NonNull DelegatedRefreshResult acquire(@NonNull String id, long expected, boolean resume, @NonNull Deadline budget) {
		check(id, expected);
		Snapshot publication = null;
		for (int i = 0; i < 3; i++) {
			ReadResult read = read(id, budget);
			if (!(read instanceof ReadResult.Found found)) return unreadable(read, budget);
			Snapshot snapshot = found.getSnapshot();
			Instant now = found.getStoreTime();
			try {
				DelegatedRecord row = DelegatedRecord.open(this.sealer, snapshot);
				if (publication != null && !consistent(publication, snapshot)) return held(INVALID_STORAGE);
				var outcome = precondition(snapshot, row, expected, resume);
				if (outcome != null) return outcome;
				Credentials credentials = restore(snapshot, row);
				outcome = available(found, row, credentials, resume, budget);
				if (outcome != null) return outcome;
				if (row.state() == PUBLISHED) {
					var confirmation = confirmLifetime(snapshot, row, credentials, now, budget);
					if (confirmation != null) return confirmation;
					publication = snapshot;
					expected = row.generation();
					continue;
				}
				Instant lower = row.until();
				if (lower != null && (row.state() == SUBMITTING || row.recovery())) {
					boolean sent = row.state() == SUBMITTING;
					var next = sent ? row.stop(UNCERTAIN, Reason.UNCERTAIN.name(), row.refresh())
							: row.stop(VERIFY_LATER, VERIFICATION.name(), row.refresh());
					var status = write(change(snapshot, next, lower, null), budget);
					if (status == ChangeStatus.CONFLICT) continue;
					if (sent) return held(Reason.UNCERTAIN);
					if (status == ChangeStatus.APPLIED) continue;
					return fromUnavailable(UNAVAILABLE);
				}
				Duration remaining = budget.remaining();
				if (remaining.isNegative() || remaining.isZero()) return fromUnavailable(BUDGET);
				Instant until = now.plus(remaining.compareTo(Duration.ofSeconds(60)) > 0 ? Duration.ofSeconds(60) : remaining);
				var prepared = renewed(snapshot, row, credentials).prepare(until);
				var claim = change(snapshot, prepared, lower, until);
				// Preflight the complete admission before claiming or visiting a provider.
				change(claim.getReplacement(), prepared.admit(), now, until);
				ChangeStatus status = write(claim, budget);
				if (status == ChangeStatus.CONFLICT && !resume) continue;
				if (status == ChangeStatus.CONFLICT) return held(CONFLICT);
				if (status != ChangeStatus.APPLIED) return fromUnavailable(UNAVAILABLE);
				return new Owner(claim.getReplacement(), prepared, credentials, now, budget).run();
			} catch (RuntimeException invalid) { return held(INVALID_STORAGE); }
		}
		return fromUnavailable(CONFLICT);
	}

	/** A single-use object belonging to one invocation. No monitor or store transaction spans HTTP. */
	@NotThreadSafe
	private final class Owner implements OidcTransactionAccess.RefreshAdmission {
		private @NonNull Snapshot current;
		private @NonNull DelegatedRecord row;
		private final @NonNull Credentials credentials;
		private final @NonNull Instant from;
		private final @NonNull Instant until;
		private final @NonNull Deadline budget;
		private final @NonNull Deadline provider;
		private boolean ambiguous;
		private boolean published;

		private Owner(@NonNull Snapshot current, @NonNull DelegatedRecord row, @NonNull Credentials credentials,
				@NonNull Instant now, @NonNull Deadline budget) {
			this.current = current;
			this.row = row;
			this.credentials = credentials;
			this.from = now;
			this.until = requireNonNull(row.until());
			this.budget = budget;
			long nanos = Math.max(0, budget.remainingNanos());
			long allowed = Math.min(Duration.ofSeconds(60).toNanos(), nanos);
			this.provider = budget.boundedBy(Duration.ofNanos(allowed - Math.min(allowed / 8, 500_000_000)));
		}

		@Override public void admit() {
			if (!active(this.provider)) throw new IllegalStateException();
			DelegatedRecord admitted = this.row.admit();
			Change proposal = change(this.current, admitted, this.from, this.until);
			ChangeStatus status = write(proposal, this.provider);
			if (status != ChangeStatus.APPLIED) {
				this.ambiguous = status == ChangeStatus.INDETERMINATE;
				throw new IllegalStateException();
			}
			this.current = proposal.getReplacement();
			this.row = admitted;
		}

		@Override public <T> @Nullable T submit(@NonNull Supplier<@NonNull T> send) {
			if (!active(this.provider) || this.row.state() != SUBMITTING) throw new IllegalStateException();
			return send.get();
		}

		private @NonNull DelegatedRefreshResult run() {
			try {
				if (oidc == null) {
					var result = OidcTransactionAccess.get().delegated(client, this.credentials.refresh(), options, this.provider, this);
					if (result instanceof OAuthTokenRequestResult.Succeeded issued) {
						TokenResponse tokens = issued.getTokens();
						return complete(tokens, tokens.getRefreshToken().orElse(this.credentials.refresh()), null);
					}
					return endpoint(((OAuthTokenRequestResult.Rejected) result).getError());
				}
				var result = oidc.delegatedRefresh(this.credentials.refresh(), requireNonNull(this.credentials.reference()), options, this.provider, this);
				if (result instanceof OidcRefreshResult.Succeeded success) {
					var refresh = success.getRefresh();
					return complete(refresh.getTokens(), refresh.getRefreshToken(), refresh.getSessionReference());
				}
				if (result instanceof OidcRefreshResult.Unverified pending) {
					if (this.row.recoveries() != 0) return stop(CLOSED, RECOVERY_LIMIT, pending.getRefreshToken().getValue());
					return stop(VERIFY_LATER, VERIFICATION, pending.getRefreshToken().getValue());
				}
				if (result instanceof OidcRefreshResult.Rejected rejection)
					return stop(CLOSED, INVALID_RESPONSE, rejection.getRefreshTokenToRevoke().map(RefreshToken::getValue).orElse(""));
				return endpoint(((OidcRefreshResult.RejectedEndpoint) result).getError());
			} catch (VirtualMachineError fatal) { throw fatal; }
			catch (Throwable failure) {
				if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
				if (this.published || this.ambiguous) return held(Reason.UNCERTAIN);
				if (this.row.state() == SUBMITTING) return stop(UNCERTAIN, Reason.UNCERTAIN, this.row.refresh());
				// No send admission. A failed recovery preparation must remain on hold.
				try {
					var original = this.row.stop(this.row.recovery() ? VERIFY_LATER : READY,
							this.row.recovery() ? VERIFICATION.name() : "", this.row.refresh());
					write(change(this.current, original, this.from, this.until), this.budget);
				} catch (RuntimeException ignored) { /* Leave a reclaimable preparation. */ }
				return fromUnavailable(active(this.budget) ? UNAVAILABLE : BUDGET);
			}
		}

		private @NonNull DelegatedRefreshResult endpoint(@NonNull OAuthEndpointError error) {
			return error == OAuthEndpointError.INVALID_GRANT ? stop(CLOSED, INVALID_GRANT, "") : stop(HELD, REFUSED, this.row.refresh());
		}

		private @NonNull ChangeStatus publish(@NonNull Change proposal, @NonNull String replacement) {
			if (!replacement.isEmpty() && !replacement.equals(this.row.refresh())) {
				var job = this.row.stop(CLOSED, Reason.CLOSED.name(), replacement);
				proposal = proposal.withCleanup(this.current, change(this.current, job, null, null).getReplacement());
			}
			this.published = true;
			var status = write(proposal, this.budget);
			if (status == ChangeStatus.UNAVAILABLE && active(this.budget)) status = write(proposal, this.budget);
			return status;
		}

		private @NonNull DelegatedRefreshResult stop(DelegatedRecord.@NonNull State state, @NonNull Reason reason, @NonNull String value) {
			try {
				var replacement = this.row.stop(state, reason.name(), value);
				Change proposal = change(this.current, replacement, this.from, this.until);
				var status = publish(proposal, value);
				if (status == ChangeStatus.CLEANUP_QUEUED) return fromReauthenticationRequired(Reason.CLOSED);
				if (status != ChangeStatus.APPLIED) return held(status == ChangeStatus.REFUSED ? INVALID_STORAGE : Reason.UNCERTAIN);
				if (state == CLOSED) return fromReauthenticationRequired(reason);
				if (state != VERIFY_LATER) return held(reason);
				return confirm(proposal.getReplacement(), replacement);
			} catch (RuntimeException invalid) { return held(INVALID_STORAGE); }
		}

		private @NonNull DelegatedRefreshResult complete(@NonNull TokenResponse tokens, @NonNull RefreshToken latest,
				@Nullable OidcSessionReference reference) {
			DelegatedRecord successor;
			try {
				successor = ready(this.current.getFamilyId(), this.current.getAccountGeneration(),
						Math.incrementExact(this.row.generation()), this.row.recoveries(), tokens, latest, reference, this.row.ceiling());
			} catch (RuntimeException invalid) { return stop(HELD, INVALID_RESPONSE, latest.getValue()); }
			Change proposal;
			try {
				Instant last = requireNonNull(successor.expiry()).minus(minimum);
				proposal = change(this.current, successor, this.from, last.isBefore(this.until) ? last : this.until);
			} catch (RuntimeException full) { return stop(HELD, INVALID_STORAGE, latest.getValue()); }
			var status = publish(proposal, latest.getValue());
			if (status == ChangeStatus.CLEANUP_QUEUED) return fromReauthenticationRequired(Reason.CLOSED);
			if (status == ChangeStatus.APPLIED) return confirm(proposal.getReplacement(), successor);
			if (status == ChangeStatus.REFUSED || status == ChangeStatus.CONFLICT)
				return stop(HELD, status == ChangeStatus.REFUSED ? INVALID_STORAGE : INVALID_RESPONSE, latest.getValue());
			return held(Reason.UNCERTAIN);
		}

		private @NonNull DelegatedRefreshResult confirm(@NonNull Snapshot expected, @NonNull DelegatedRecord successor) {
			ReadResult read = read(expected.getFamilyId(), this.budget);
			if (!(read instanceof ReadResult.Found found)) return unreadable(read, this.budget);
			var snapshot = found.getSnapshot();
			if (!consistent(expected, snapshot)) return held(INVALID_STORAGE);
			if (expected.getRevision().equals(snapshot.getRevision())) {
				var recovered = restore(snapshot, successor);
				if (!active(this.budget)) return fromUnavailable(BUDGET);
				if (successor.state() == VERIFY_LATER) return fromRecoveryRequired(VERIFICATION, Optional.of(snapshot.getRevision()));
				var confirmation = confirmLifetime(snapshot, successor, recovered, found.getStoreTime(), this.budget);
				if (confirmation != null) return confirmation;
			}
			// Another caller may have confirmed or closed the family. Inspect once, without
			// ever claiming another lease, writing a transition or contacting the provider.
			read = read(expected.getFamilyId(), this.budget);
			if (!(read instanceof ReadResult.Found latest)) return unreadable(read, this.budget);
			var current = latest.getSnapshot();
			if (!consistent(snapshot, current)) return held(INVALID_STORAGE);
			var row = DelegatedRecord.open(sealer, current);
			var outcome = precondition(current, row, successor.generation(), false);
			if (outcome != null) return outcome;
			outcome = available(latest, row, restore(current, row), false, this.budget);
			return outcome != null ? outcome : fromUnavailable(CONFLICT);
		}
	}

	// Publication alone cannot authorize another rotation. An interrupted confirmation leaves
	// PUBLISHED, so the next reader can repeat the lifetime check without contacting the issuer.
	// Only a definite conflict returns null and permits a bounded reread.
	private @Nullable DelegatedRefreshResult confirmLifetime(@NonNull Snapshot snapshot, @NonNull DelegatedRecord row,
			@NonNull Credentials credentials, @NonNull Instant now, @NonNull Deadline budget) {
		var token = access(row, credentials);
		Instant end = requireNonNull(row.expiry());
		Instant last = end.minus(this.minimum);
		boolean usable = fresh(end) && now.isBefore(last);
		var next = usable ? row.confirmed() : row.stop(HELD, INVALID_RESPONSE.name(), row.refresh());
		var proposal = change(snapshot, next, now, usable ? last : null);
		var status = write(proposal, budget);
		if (status == ChangeStatus.UNAVAILABLE && active(budget)) status = write(proposal, budget);
		if (status == ChangeStatus.CONFLICT) return null;
		if (status == ChangeStatus.UNAVAILABLE) return fromUnavailable(active(budget) ? UNAVAILABLE : BUDGET);
		if (status != ChangeStatus.APPLIED) return held(Reason.UNCERTAIN);
		if (!usable) return held(INVALID_RESPONSE);
		if (!fresh(end)) return held(Reason.UNCERTAIN);
		if (!active(budget)) return fromUnavailable(BUDGET);
		return fromReady(row.generation(), token);
	}

	/** Idle maintenance outcomes. None grants access.
	 * @since 1.3.0
	 */
	@javax.annotation.concurrent.Immutable public enum ResealStatus {
		/** Every required layer was renewed. */ RESEALED,
		/** The revision changed or an operation is live. */ CONFLICT,
		/** No open family. */ CLOSED,
		/** State requires reconciliation or login. */ RECOVERY_REQUIRED,
		/** No confirmed result. */ UNAVAILABLE
	}

	/** Renews all protected layers of one quiescent family at exactly the requested revision.
	 * @param familyId trusted family identifier
	 * @param revision exact current revision
	 * @param remaining positive maintenance budget
	 * @return maintenance disposition
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull ResealStatus resealResult(@NonNull String familyId, @NonNull Long revision, @NonNull Duration remaining) {
		check(familyId, revision);
		Deadline budget = deadline(remaining);
		var read = read(familyId, budget);
		if (read instanceof ReadResult.Closed || read instanceof ReadResult.Missing) return ResealStatus.CLOSED;
		if (read instanceof ReadResult.Invalid) return ResealStatus.RECOVERY_REQUIRED;
		if (!(read instanceof ReadResult.Found found)) return ResealStatus.UNAVAILABLE;
		var snapshot = found.getSnapshot();
		if (!revision.equals(snapshot.getRevision())) return ResealStatus.CONFLICT;
		try {
			var row = DelegatedRecord.open(this.sealer, snapshot);
			if (row.state() == PREPARING || row.state() == SUBMITTING) return ResealStatus.CONFLICT;
			if (!this.policy.equals(row.policy()) || (row.state() != READY && row.state() != VERIFY_LATER))
				return ResealStatus.RECOVERY_REQUIRED;
			var replacement = renewed(snapshot, row, restore(snapshot, row));
			return switch (write(change(snapshot, replacement, found.getStoreTime(), null), budget)) {
				case APPLIED -> ResealStatus.RESEALED;
				case CONFLICT -> ResealStatus.CONFLICT;
				default -> ResealStatus.UNAVAILABLE;
			};
		} catch (RuntimeException invalid) { return ResealStatus.RECOVERY_REQUIRED; }
	}

	/** Uses one claimed job for revocation only. The trusted queue must check closure, source,
	 * account generation, eligibility and the original immutable registration together. Reconcile
	 * any lost reply separately. A provider acceptance does not establish revocation.
	 * @param familyId original family identifier
	 * @param closedRevision exact closed revision
	 * @param cleanupStore one-use queue for this registration
	 * @param remaining positive cleanup budget
	 * @return the cleanup disposition
	 * @since 1.3.0
	 */
	@CheckReturnValue public @NonNull Status revokeClosedFamilyResult(@NonNull String familyId, @NonNull Long closedRevision,
			@NonNull DelegatedRefreshCleanupStore cleanupStore, @NonNull Duration remaining) {
		check(familyId, closedRevision);
		requireNonNull(cleanupStore);
		var budget = deadline(remaining);
		if (!active(budget)) return Status.UNAVAILABLE;
		ReadResult job;
		try { job = cleanupStore.claim(familyId, closedRevision, budget.remaining()); }
		catch (RuntimeException unavailable) { return Status.UNCERTAIN; }
		if (job instanceof ReadResult.Unavailable) return Status.UNAVAILABLE;
		if (job == null || !active(budget)) return Status.UNCERTAIN;
		if (!(job instanceof ReadResult.Found found)) return Status.INELIGIBLE;
		Status status = Status.INELIGIBLE;
		var admitted = new java.util.concurrent.atomic.AtomicBoolean();
		com.revetsec.internal.http.HttpExchange.Submission admission = new com.revetsec.internal.http.HttpExchange.Submission() {
			@Override public <T> @Nullable T submit(@NonNull Supplier<@NonNull T> send) {
				if (!active(budget) || !admitted.compareAndSet(false, true)) throw new IllegalStateException();
				return send.get();
			}
		};
		try {
			var snapshot = found.getSnapshot();
			var row = DelegatedRecord.open(this.sealer, snapshot);
			boolean source = row.state() == CLOSED ? closedRevision.equals(snapshot.getRevision())
					: snapshot.getRevision() == closedRevision - 1;
			if (familyId.equals(snapshot.getFamilyId()) && source && row.policy().equals(this.policy)
					&& !row.refresh().isEmpty() && active(budget)) {
				status = Status.UNAVAILABLE;
				status = OidcTransactionAccess.get().revoke(this.client, row.refresh(), budget, admission) instanceof OAuthRevocationResult.Succeeded
						? Status.ACCEPTED : Status.REJECTED;
			}
		} catch (RuntimeException failure) { if (admitted.get()) status = Status.UNCERTAIN; }
		try {
			if (!active(budget) || !cleanupStore.recordDisposition(familyId, closedRevision, status, budget.remaining())
					|| !active(budget)) return Status.UNCERTAIN;
			return status;
		} catch (RuntimeException failure) { return Status.UNCERTAIN; }
	}

	/** Starts a coordinator for one plain OAuth registration.
	 * @param client trusted OAuth client
	 * @return a fresh builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder withOAuthClient(@NonNull OAuthClient client) {
		return new Builder(requireNonNull(client), null);
	}

	/** Starts a coordinator for one OpenID Connect registration.
	 * @param client trusted OIDC client
	 * @return a fresh builder
	 * @since 1.3.0
	 */
	@CheckReturnValue public static @NonNull Builder withOidcClient(@NonNull OidcClient client) {
		return new Builder(client.delegatedClient(), client);
	}

	/** Returns a redacted description.
	 * @return fixed description
	 * @since 1.3.0
	 */
	@Override public @NonNull String toString() { return "DelegatedRefreshCoordinator{<redacted>}"; }

	/** Mutable configuration. Use one immutable policy across all participants in a family.
	 * A change to client authentication method, proof mode, refresh options, minimum remaining lifetime
	 * or OpenID Connect verification policy can cause {@code POLICY_MISMATCH}. Keep the prior policy
	 * available to retire its families and use a new login under a new policy. Validate new client
	 * credentials before rollout. A final authentication refusal places the affected family on hold.
	 * @since 1.3.0
	 */
	@NotThreadSafe @CheckReturnValue
	public static final class Builder {
		private final @NonNull OAuthClient client;
		private final @Nullable OidcClient oidc;
		private @Nullable DelegatedRefreshStore store;
		private @Nullable StateSealer sealer;
		private @Nullable String policy;
		private @Nullable TokenRequestOptions options;
		private @NonNull Clock clock = Clock.systemUTC();
		private @NonNull Duration minimum = Duration.ZERO;

		private Builder(@NonNull OAuthClient client, @Nullable OidcClient oidc) {
			this.client = client;
			this.oidc = oidc;
		}

		/** Sets the authoritative family store.
		 * @param value store or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder store(@Nullable DelegatedRefreshStore value) { this.store = value; return this; }

		/** Sets the dedicated storage sealer. Measure complete records including nested seals.
		 * @param value storage sealer or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder stateSealer(@Nullable StateSealer value) { this.sealer = value; return this; }

		/** Identifies immutable application policy including tenant, registration, assurance and version.
		 * Use distinct values for distinct authorities or policies. The ID also protects cleanup routing.
		 * Never assign a retired ID to a new registration.
		 * @param value trusted identifier of up to 256 characters or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder policyId(@Nullable String value) {
			if (value != null && (value.isBlank() || value.length() > 256)) throw new IllegalArgumentException("Invalid policy identifier.");
			this.policy = value;
			return this;
		}

		/** Sets the exact refresh request. Supply every required resource explicitly.
		 * @param value request options or null to clear
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder requestOptions(@Nullable TokenRequestOptions value) { this.options = value; return this; }

		/** Sets the clock used for access eligibility. Keep it aligned with the provider and store.
		 * @param value clock or null for system UTC
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder clock(@Nullable Clock value) { this.clock = value == null ? Clock.systemUTC() : value; return this; }

		/** Requires more than this much lifetime on release. This value is part of the stored policy.
		 * Changing it requires a fresh family.
		 * @param value nonnegative minimum or null for zero
		 * @return this builder
		 * @since 1.3.0
		 */
		public @NonNull Builder minimumRemainingLifetime(@Nullable Duration value) {
			if (value != null && value.isNegative()) throw new IllegalArgumentException("Invalid minimum lifetime.");
			this.minimum = value == null ? Duration.ZERO : value;
			return this;
		}

		/** Checks local configuration without making any requests.
		 * @return the coordinator
		 * @since 1.3.0
		 */
		public @NonNull DelegatedRefreshCoordinator build() { return new DelegatedRefreshCoordinator(this); }
	}
}
