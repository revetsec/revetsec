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

package com.revetsec.oauth;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/** A cache holds only public scope identifiers and opaque nonce strings. */
@ThreadSafe
final class DpopNonces {
	private final int capacity;
	private final @NonNull ReentrantLock lock = new ReentrantLock();
	private final @NonNull Map<@NonNull String, @NonNull String> values = new LinkedHashMap<>();
	private @Nullable String tokenOrigin;
	private @Nullable String parOrigin;

	DpopNonces(int capacity) { this.capacity = capacity; }

	@Nullable String lookup(@NonNull String scope) {
		this.lock.lock();
		try { return this.values.get(scope); }
		finally { this.lock.unlock(); }
	}

	void clear() {
		this.lock.lock();
		try { this.values.clear(); }
		finally { this.lock.unlock(); }
	}

	void update(@NonNull String scope, @NonNull String nonce) {
		this.lock.lock();
		try {
			this.values.remove(scope);
			this.values.put(scope, nonce);
			if (this.values.size() > this.capacity) this.values.remove(this.values.keySet().iterator().next());
		} finally { this.lock.unlock(); }
	}

	void select(@NonNull URI token, @Nullable URI par) {
		this.lock.lock();
		try {
			this.tokenOrigin = DpopProofWriter.origin(token);
			this.parOrigin = par == null ? null : DpopProofWriter.origin(par);
			this.values.keySet().removeIf(key -> !key.equals(this.tokenOrigin) && !key.equals(this.parOrigin));
		} finally { this.lock.unlock(); }
	}

	@Nullable String accept(@NonNull String scope, @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers) {
		String value = read(headers);
		if (value == null || value.isEmpty()) return null;
		this.lock.lock();
		try {
			if (scope.equals(this.tokenOrigin) || scope.equals(this.parOrigin)) update(scope, value);
		} finally { this.lock.unlock(); }
		return value;
	}

	// Absent is null. Invalid or ambiguous is the empty string, which is never a valid nonce.
	static @Nullable String read(@NonNull Map<? extends @Nullable String, @NonNull List<@NonNull String>> headers) {
		String found = null;
		for (var field : headers.entrySet()) {
			if (!"DPoP-Nonce".equalsIgnoreCase(field.getKey())) continue;
			List<String> values = field.getValue();
			if (found != null || values.size() != 1 || !DpopProofWriter.validNonce(values.get(0))) return "";
			found = values.get(0);
		}
		return found;
	}
}
