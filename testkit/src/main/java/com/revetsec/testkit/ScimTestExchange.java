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

package com.revetsec.testkit;

import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.ThreadSafe;

/**
 * Dispatches one in-process request to an application route under test-controlled credentials.
 * Preserve all field occurrences and raw path, query and personal data. Never follow a redirect.
 * @since 1.3.0
 */
@FunctionalInterface @ThreadSafe
public interface ScimTestExchange {
	/** Applies the application's route once. Propagate any adapter failure.
	 * @param request complete request without credentials
	 * @return raw response, including failures
	 * @since 1.3.0
	 */
	@NonNull ScimTestResponse exchange(@NonNull ScimTestRequest request);
}
