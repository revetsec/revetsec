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
import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.ThreadSafe;
import javax.annotation.concurrent.Immutable;
import java.time.Duration;

/**
 * Application queue for irreversible, one-use revocation of a separately closed family.
 * Check the exact tombstone, account, registration and deadline before returning the protected
 * job. Never release an open or winning family's credentials. A claim reserves a job exclusively.
 * Only a recorded UNAVAILABLE before admission can release that reservation.
 * @since 1.3.0
 */
@ThreadSafe
public interface DelegatedRefreshCleanupStore {
	/** Atomically claims a single eligible job, without consulting the live refresh path.
	 * @param familyId closed family
	 * @param closedRevision exact tombstone revision
	 * @param remaining positive claim budget
	 * @return the claimed protected source snapshot or a fixed refusal or outage
	 * @since 1.3.0
	 */
	@CheckReturnValue DelegatedRefreshStore.@NonNull ReadResult claim(@NonNull String familyId, @NonNull Long closedRevision,
			@NonNull Duration remaining);

	/** Records the disposition. Release the reservation only for UNAVAILABLE (definitely no
	 * submission). Consume all other jobs permanently. Reconcile an unanswered claim separately.
	 * @param familyId original family
	 * @param closedRevision exact tombstone revision
	 * @param status attempted disposition
	 * @param remaining positive recording budget
	 * @return true only on definite durable acknowledgement
	 * @since 1.3.0
	 */
	@CheckReturnValue @NonNull Boolean recordDisposition(@NonNull String familyId, @NonNull Long closedRevision,
			@NonNull Status status, @NonNull Duration remaining);

	/** Revocation results. Acceptance alone does not establish remote state.
	 * @since 1.3.0
	 */
	@Immutable enum Status {
		/** Provider accepted the request. */ ACCEPTED,
		/** Provider refused revocation. */ REJECTED,
		/** Unable to start. */ UNAVAILABLE,
		/** No eligible job. */ INELIGIBLE,
		/** Possible effect, reconcile separately. */ UNCERTAIN
	}
}
