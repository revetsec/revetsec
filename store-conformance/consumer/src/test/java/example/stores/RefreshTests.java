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

package example.stores;

import com.revetsec.examples.delegation.MemoryFamilies;

import org.jspecify.annotations.NonNull;
import com.revetsec.conformance.store.DelegatedRefreshControlledStoreConformanceTests;
import com.revetsec.oidc.DelegatedRefreshStore;
import java.time.*;
import java.util.concurrent.atomic.AtomicReference;
import static com.revetsec.oidc.DelegatedRefreshStore.ChangeStatus;

final class RefreshTests extends RefreshFixture {
	private MemoryFamilies storage;
	@Override protected @NonNull MemoryFamilies view() { return this.storage; }
	@Override protected void provisionFamily(@NonNull String id, @NonNull Long account) { this.storage = new MemoryFamilies(this.clock, account); }
	@Override protected void advanceAccountGeneration(@NonNull String id) { this.storage.advanceAccount(true); }
	@Override protected void suspendAccount(@NonNull String id) { this.storage.advanceAccount(false); }
	@Override protected void closeFamily(@NonNull String id) { this.storage.close(id); }
}

/** Fault injection is confined to the test fixture. */
abstract class RefreshFixture extends DelegatedRefreshControlledStoreConformanceTests {
	private final AtomicReference<Instant> time = new AtomicReference<>(initialTime());
	final Clock clock = ((InstantSource) this.time::get).withZone(ZoneOffset.UTC);
	private final AtomicReference<ChangeStatus> next = new AtomicReference<>();

	protected abstract @NonNull DelegatedRefreshStore view();
	@Override protected com.revetsec.oidc.@NonNull DelegatedRefreshCleanupStore cleanupStore() {
		return (com.revetsec.oidc.DelegatedRefreshCleanupStore) view();
	}
	@Override protected @NonNull DelegatedRefreshStore newStore() { return wrap(); }
	@Override protected @NonNull DelegatedRefreshStore secondView(@NonNull DelegatedRefreshStore first) { return wrap(); }
	@Override protected void advanceStoreTimeTo(@NonNull Instant to) { this.time.set(to); }
	@Override protected void loseNextWriteAcknowledgement() { this.next.set(ChangeStatus.INDETERMINATE); }
	@Override protected void refuseNextChange() { this.next.set(ChangeStatus.REFUSED); }
	@Override protected void failNextChange() { this.next.set(ChangeStatus.UNAVAILABLE); }

	private @NonNull DelegatedRefreshStore wrap() {
		return new DelegatedRefreshStore() {
			@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration left) { return view().read(id, left); }
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration left) {
				var fault = next.getAndSet(null);
				if (fault == ChangeStatus.UNAVAILABLE || fault == ChangeStatus.REFUSED) return fault;
				var status = view().compareAndSet(change, left);
				return fault == null ? status : fault;
			}
		};
	}
}
