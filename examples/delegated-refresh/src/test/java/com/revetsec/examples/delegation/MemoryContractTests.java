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

final class MemoryContractTests extends PilotContracts {
	private MemoryFamilies storage;
	@Override protected @NonNull MemoryFamilies view() { return this.storage; }
	@Override protected void provisionFamily(@NonNull String id, @NonNull Long account) { this.storage = new MemoryFamilies(this.clock, account); }
	@Override protected void advanceAccountGeneration(@NonNull String id) { this.storage.advanceAccount(true); }
	@Override protected void suspendAccount(@NonNull String id) { this.storage.advanceAccount(false); }
	@Override protected void closeFamily(@NonNull String id) { this.storage.close(id); }
}
