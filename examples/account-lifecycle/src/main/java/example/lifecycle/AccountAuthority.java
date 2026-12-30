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

package example.lifecycle;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.scim.ScimResource;
import com.revetsec.oauth.server.OAuthIssuerCallerResult;
import java.time.Clock;
import java.time.Duration;
import java.util.*;
import com.revetsec.oauth.server.OAuthAuthorizationServer;

/**
 * One serialized application database for this demo. Sessions, jobs and family fences share
 * the same commit boundary. A worker may stop while the database remains live.
 */
final class AccountAuthority implements DelegatedRefreshStore {
	record Account(@NonNull String tenant, @NonNull String id) { @Override public @NonNull String toString() { return "Account{<redacted>}"; } }
	record User(@NonNull ScimResource document, long version, long generation, boolean active) {}
	record Ticket(@NonNull Account account, long generation) {}
	record Job(@NonNull Ticket owner, @NonNull String grant) { @Override public @NonNull String toString() { return "Job{<redacted>}"; } }
	enum Receipt { PENDING, IN_FLIGHT, UNCERTAIN, CONFIRMED }
	private final Clock clock;
	private final OAuthAuthorizationServer issuer;
	private final Map<Account, User> users = new HashMap<>();
	private final Map<String, Ticket> sessions = new HashMap<>();
	private final Map<String, Ticket> families = new HashMap<>();
	private final Map<String, Snapshot> rows = new HashMap<>();
	private final Map<Ticket, Set<String>> grants = new HashMap<>();
	private final Map<Job, Receipt> jobs = new LinkedHashMap<>();
	private final Set<String> closed = new HashSet<>();
	private boolean available = true;

	AccountAuthority(@NonNull Clock clock, @NonNull OAuthAuthorizationServer issuer) {
		this.clock = clock;
		this.issuer = issuer;
	}

	// Restart from the last committed application snapshot while preserving every uncertain receipt.
	synchronized @NonNull AccountAuthority checkpoint() {
		var saved = new AccountAuthority(this.clock, this.issuer);
		saved.users.putAll(this.users);
		saved.sessions.putAll(this.sessions);
		saved.families.putAll(this.families);
		saved.rows.putAll(this.rows);
		this.grants.forEach((owner, values) -> saved.grants.put(owner, new HashSet<>(values)));
		saved.jobs.putAll(this.jobs);
		saved.closed.addAll(this.closed);
		saved.available = this.available;
		return saved;
	}

	synchronized void available(boolean value) { this.available = value; }
	synchronized boolean available() { return this.available; }
	synchronized @Nullable User user(@NonNull Account account) { return this.users.get(account); }
	synchronized boolean clean(@NonNull Account account) {
		return this.jobs.entrySet().stream().noneMatch(e -> e.getKey().owner.account.equals(account) && e.getValue() != Receipt.CONFIRMED);
	}

	// Invoked under the same monitor as the SCIM version check and response preparation.
	synchronized void publish(@NonNull Account account, @NonNull User next) {
		var previous = this.users.get(account);
		if (!this.available || next.active && !clean(account)) throw new IllegalStateException();
		if (previous != null && previous.active && !next.active) {
			var old = new Ticket(account, previous.generation);
			this.sessions.values().removeIf(old::equals);
			this.families.forEach((id, owner) -> { if (owner.equals(old)) this.closed.add(id); });
			for (String grant : this.grants.getOrDefault(old, Set.of()))
				this.jobs.putIfAbsent(new Job(old, grant), Receipt.PENDING);
		}
		this.users.put(account, next);
	}

	synchronized @NonNull Ticket beginLogin(@NonNull Account account) {
		var state = this.users.get(account);
		if (!this.available || state == null || !state.active) throw new IllegalStateException("Admission closed");
		return new Ticket(account, state.generation);
	}

	private boolean current(@Nullable Ticket ticket) {
		if (ticket == null || !this.available) return false;
		var user = this.users.get(ticket.account);
		return user != null && user.active && user.generation == ticket.generation;
	}

	synchronized boolean publishLogin(@NonNull Ticket ticket, @NonNull String session, OAuthIssuerCallerResult.@NonNull User caller) {
		// This application accepts results from its single local issuer.
		var access = caller.getAccessToken();
		var subject = ticket.account.tenant + "/" + ticket.account.id;
		if (!access.getSubject().filter(subject::equals).isPresent()
				|| !access.getClientId().filter("web"::equals).isPresent()
				|| !access.getAudiences().contains(LifecycleDirectory.RESOURCE) || !access.getScopes().contains("read"))
			return false;
		String grant = caller.getGrantValue();
		if (!current(ticket)) {
			// A successful callback can finish after the suspension transaction captured the grant list.
			var account = this.users.get(ticket.account);
			if (this.available && account != null && account.generation > ticket.generation)
				this.jobs.putIfAbsent(new Job(ticket, grant), Receipt.PENDING);
			return false;
		}
		if (this.sessions.containsKey(session) || access.getExpiresAt().filter(this.clock.instant()::isBefore).isEmpty())
			return false;
		this.grants.computeIfAbsent(ticket, ignored -> new HashSet<>()).add(grant);
		this.sessions.put(session, ticket);
		return true;
	}

	synchronized boolean admitted(@NonNull String session) { return current(this.sessions.get(session)); }
	synchronized void logout(@NonNull String session) { this.sessions.remove(session); }

	synchronized boolean seed(@NonNull String session, @NonNull Change insert) {
		Ticket owner = this.sessions.get(session);
		var row = insert.getReplacement();
		String id = row.getFamilyId();
		if (!current(owner) || owner.generation != row.getAccountGeneration() || insert.getExpectedRevision().isPresent()
				|| this.families.containsKey(id) || this.closed.contains(id) || !timely(insert)) return false;
		this.rows.put(id, row);
		this.families.put(id, owner);
		return true;
	}

	private boolean timely(@NonNull Change change) {
		var now = this.clock.instant();
		return change.getValidFrom().filter(now::isBefore).isEmpty()
				&& change.getValidBefore().filter(t -> !now.isBefore(t)).isEmpty();
	}

	@Override public synchronized @NonNull ReadResult read(@NonNull String family, @NonNull Duration budget) {
		if (!this.available || budget.isNegative() || budget.isZero()) return ReadResult.unavailableInstance();
		if (!this.families.containsKey(family)) return ReadResult.missingInstance();
		if (!current(this.families.get(family)) || this.closed.contains(family)) return ReadResult.closedInstance();
		return ReadResult.fromSnapshot(this.rows.get(family), this.clock.instant());
	}

	@Override public synchronized @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
		if (!this.available || remaining.isNegative() || remaining.isZero()) return ChangeStatus.UNAVAILABLE;
		var next = change.getReplacement();
		var id = next.getFamilyId();
		var previous = this.rows.get(id);
		if (!current(this.families.get(id)) || this.closed.contains(id) || previous == null
				|| !previous.getAccountGeneration().equals(next.getAccountGeneration())
				|| !change.getExpectedRevision().equals(Optional.of(previous.getRevision()))
				|| !timely(change)) return ChangeStatus.CONFLICT;
		this.rows.put(id, next);
		if (change.isClosingFamily()) this.closed.add(id);
		return ChangeStatus.APPLIED;
	}

	synchronized @NonNull Optional<@NonNull Job> claim() {
		if (!this.available) return Optional.empty();
		for (var entry : this.jobs.entrySet()) if (entry.getValue() == Receipt.PENDING) {
			entry.setValue(Receipt.IN_FLIGHT);
			return Optional.of(entry.getKey());
		}
		return Optional.empty();
	}

	synchronized @Nullable Receipt receipt(@NonNull Job job) { return this.jobs.get(job); }

	// A recovery worker runs only after the previous worker has stopped. This local issuer
	// implements revokeGrant as an authoritative read plus a conditional termination or a
	// no-op barrier for the same grant. An inactive access token is insufficient evidence.
	void reconcile(@NonNull Job job) {
		synchronized (this) {
			var receipt = this.jobs.get(job);
			var account = this.users.get(job.owner.account);
			if (!this.available || account == null || account.generation <= job.owner.generation
					|| (receipt != Receipt.IN_FLIGHT && receipt != Receipt.UNCERTAIN)) return;
			this.jobs.put(job, Receipt.IN_FLIGHT);
		}
		resolve(job);
	}

	private void resolve(@NonNull Job job) {
		Receipt outcome;
		try {
			this.issuer.revokeGrant(job.grant);
			outcome = Receipt.CONFIRMED;
		} catch (RuntimeException unknown) { outcome = Receipt.UNCERTAIN; }
		synchronized (this) {
			if (this.available) this.jobs.replace(job, Receipt.IN_FLIGHT, outcome);
		}
	}

	void cleanup() {
		claim().ifPresent(this::resolve);
	}
}
