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

import com.revetsec.examples.delegation.FileFamily;

import org.jspecify.annotations.NonNull;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;

final class FileRefreshTests extends RefreshFixture {
	@TempDir Path root;
	private String family;
	@Override protected @NonNull FileFamily view() { return new FileFamily(this.root.resolve("authority"), this.family, this.clock); }
	@Override protected void provisionFamily(@NonNull String id, @NonNull Long generation) throws Exception {
		this.family = id;
		view().provision(generation);
	}
	@Override protected void advanceAccountGeneration(@NonNull String id) throws Exception { view().advanceAccount(true); }
	@Override protected void suspendAccount(@NonNull String id) throws Exception { view().advanceAccount(false); }
	@Override protected void closeFamily(@NonNull String id) throws Exception { view().close(); }
}
